/**
 * @file cluster_manager.cpp
 * @brief 集群管理器实现
 */

#include "cluster_manager.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <nlohmann/json.hpp>
#include <sys/stat.h>

#include "config_manager.h"
#include "password_utils.h"
#include "thread_pool.h"

#ifdef SSHJUMP_USE_FOLLY
#include <folly/executors/CPUThreadPoolExecutor.h>
#endif

namespace sshjump {

namespace fs = std::filesystem;

namespace {

constexpr int kConnectTimeoutMs = 5000;
constexpr int kDefaultTunnelAcceptTimeoutMs = 7000;
constexpr int kDefaultReverseTunnelPortStart = 38000;
constexpr int kDefaultReverseTunnelPortEnd = 38199;
constexpr int kDefaultReverseTunnelRetries = 3;
constexpr int kDefaultForwardTaskThreads = 4;
constexpr int kDefaultBridgeIdleTimeoutSeconds = 300;
constexpr int kSendTimeoutMs = 5000;
constexpr int kSecureMessageClockSkewSeconds = 300;
constexpr int kSecureNonceTtlSeconds = 600;
constexpr int kCallbackAuthTimeoutMs = 3000;
constexpr int kBridgePollIntervalMs = 1000;
constexpr int kTlsHandshakeTimeoutSeconds = 10;
constexpr int kPendingRegisterTimeoutSeconds = 60;
constexpr uint32_t kMaxAgentMessageSize = 10 * 1024 * 1024;
constexpr uint32_t kMaxCallbackAuthFrameSize = 4096;
std::atomic<int> gForwardTaskThreads{kDefaultForwardTaskThreads};
std::atomic<int> gBridgeIdleTimeoutSeconds{kDefaultBridgeIdleTimeoutSeconds};

bool isWildcardAddress(const std::string& address) {
  return address.empty() || address == "0.0.0.0" || address == "::";
}

bool isLoopbackTargetHost(const std::string& host) {
  if (host == "::1" || host == "localhost" || host == "localhost.localdomain") {
    return true;
  }
  // 拒绝整个 127.0.0.0/8 回环段
  if (host.size() >= 4 && host.substr(0, 4) == "127.") {
    return true;
  }
  return false;
}

std::string generateRandomHexToken(size_t numBytes) {
  if (numBytes == 0) {
    return "";
  }

  std::vector<uint8_t> bytes(numBytes, 0);
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
    return "";
  }
  return bytesToHex(bytes.data(), bytes.size());
}

std::string sockaddrToIp(const struct sockaddr* addr) {
  if (addr == nullptr) {
    return "";
  }

  char ipBuf[INET6_ADDRSTRLEN] = {0};
  if (addr->sa_family == AF_INET) {
    const auto* v4 = reinterpret_cast<const struct sockaddr_in*>(addr);
    if (inet_ntop(AF_INET, &v4->sin_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
      return ipBuf;
    }
    return "";
  }

  if (addr->sa_family == AF_INET6) {
    const auto* v6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
    if (inet_ntop(AF_INET6, &v6->sin6_addr, ipBuf, sizeof(ipBuf)) != nullptr) {
      return ipBuf;
    }
  }

  return "";
}

std::string getSocketLocalIp(int fd) {
  if (fd < 0) {
    return "";
  }

  struct sockaddr_storage localAddr;
  socklen_t localLen = sizeof(localAddr);
  memset(&localAddr, 0, sizeof(localAddr));
  if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&localAddr),
                  &localLen) != 0) {
    return "";
  }

  return sockaddrToIp(reinterpret_cast<struct sockaddr*>(&localAddr));
}

// 获取对端 IP，用于反向隧道回调连接的身份校验。
std::string getSocketPeerIp(int fd) {
  if (fd < 0) {
    return "";
  }

  struct sockaddr_storage peerAddr;
  socklen_t peerLen = sizeof(peerAddr);
  memset(&peerAddr, 0, sizeof(peerAddr));
  if (getpeername(fd, reinterpret_cast<struct sockaddr*>(&peerAddr),
                  &peerLen) != 0) {
    return "";
  }

  return sockaddrToIp(reinterpret_cast<struct sockaddr*>(&peerAddr));
}

int createTcpListener(const std::string& bindHost, int bindPort,
                      int* actualPort) {
  if (actualPort != nullptr) {
    *actualPort = 0;
  }

  if (bindPort <= 0 || bindPort > 65535) {
    return -1;
  }

  struct addrinfo hints;
  struct addrinfo* result = nullptr;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;

  const std::string service = std::to_string(bindPort);
  const char* node = bindHost.empty() ? nullptr : bindHost.c_str();
  const int gaiRet = getaddrinfo(node, service.c_str(), &hints, &result);
  if (gaiRet != 0 || result == nullptr) {
    LOG_WARN("Failed to resolve listener address " +
             (bindHost.empty() ? std::string("*") : bindHost) + ":" + service +
             " - " + std::string(gai_strerror(gaiRet)));
    return -1;
  }

  int listenFd = -1;
  for (auto* ai = result; ai != nullptr; ai = ai->ai_next) {
    listenFd =
        socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
    if (listenFd < 0) {
      continue;
    }

    setReuseAddr(listenFd);
#ifdef IPV6_V6ONLY
    if (ai->ai_family == AF_INET6) {
      int v6only = 0;
      setsockopt(listenFd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }
#endif

    if (bind(listenFd, ai->ai_addr, ai->ai_addrlen) != 0) {
      closeSocket(listenFd);
      continue;
    }

    // backlog=4：反向隧道在认证超时窗口内循环 accept，
    // 需要容忍少量抢占/并发连接排队。
    if (listen(listenFd, 4) != 0) {
      closeSocket(listenFd);
      continue;
    }

    struct sockaddr_storage boundAddr;
    socklen_t boundLen = sizeof(boundAddr);
    if (getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&boundAddr),
                    &boundLen) == 0) {
      if (boundAddr.ss_family == AF_INET) {
        const auto* v4 =
            reinterpret_cast<const struct sockaddr_in*>(&boundAddr);
        if (actualPort != nullptr) {
          *actualPort = ntohs(v4->sin_port);
        }
      } else if (boundAddr.ss_family == AF_INET6) {
        const auto* v6 =
            reinterpret_cast<const struct sockaddr_in6*>(&boundAddr);
        if (actualPort != nullptr) {
          *actualPort = ntohs(v6->sin6_port);
        }
      }
    }

    if (actualPort != nullptr && *actualPort == 0) {
      *actualPort = bindPort;
    }
    break;
  }

  freeaddrinfo(result);
  return listenFd;
}

bool sendAllWithTimeout(int fd, const uint8_t* data, size_t len,
                        int timeoutMs) {
  if (fd < 0 || data == nullptr) {
    return false;
  }

  size_t totalSent = 0;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

  while (totalSent < len) {
    const ssize_t n = send(fd, data + totalSent, len - totalSent, MSG_NOSIGNAL);
    if (n > 0) {
      totalSent += static_cast<size_t>(n);
      continue;
    }

    if (n < 0 && errno == EINTR) {
      continue;
    }

    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        return false;
      }

      const int waitMs = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      struct pollfd pfd{fd, POLLOUT, 0};
      const int ret = poll(&pfd, 1, waitMs);
      if (ret <= 0) {
        return false;
      }
      continue;
    }

    return false;
  }

  return true;
}

bool readExactWithTimeout(int fd, void* buffer, size_t len, int timeoutMs) {
  if (fd < 0 || buffer == nullptr) {
    return false;
  }

  auto* out = reinterpret_cast<uint8_t*>(buffer);
  size_t totalRead = 0;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

  while (totalRead < len) {
    const ssize_t n = recv(fd, out + totalRead, len - totalRead, 0);
    if (n > 0) {
      totalRead += static_cast<size_t>(n);
      continue;
    }

    if (n == 0) {
      return false;
    }

    if (errno == EINTR) {
      continue;
    }

    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        return false;
      }
      const int waitMs = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      struct pollfd pfd{fd, POLLIN, 0};
      if (poll(&pfd, 1, waitMs) <= 0) {
        return false;
      }
      continue;
    }

    return false;
  }

  return true;
}

bool buildSecurePayload(const std::string& plaintext, const std::string& token,
                        std::string& payload) {
  payload.clear();

  std::string saltHex;
  std::string ivHex;
  std::string ciphertextHex;
  std::string tagHex;
  if (!encryptWithTokenAesGcm(plaintext, token, saltHex, ivHex, ciphertextHex,
                              tagHex)) {
    return false;
  }

  nlohmann::json wire;
  wire["secure"] = {{"alg", "AES-256-GCM"},
                    {"salt", saltHex},
                    {"iv", ivHex},
                    {"ciphertext", ciphertextHex},
                    {"tag", tagHex}};
  payload = wire.dump();
  return true;
}

bool decryptSecurePayload(const std::string& payload, const std::string& token,
                          std::string& plaintext) {
  plaintext.clear();

  nlohmann::json wire;
  try {
    wire = nlohmann::json::parse(payload);
  } catch (const std::exception&) {
    return false;
  }

  if (!wire.is_object() || !wire.contains("secure") ||
      !wire["secure"].is_object()) {
    return false;
  }

  const auto& secure = wire["secure"];
  return decryptWithTokenAesGcm(trimString(secure.value("salt", "")),
                                trimString(secure.value("iv", "")),
                                trimString(secure.value("ciphertext", "")),
                                trimString(secure.value("tag", "")), token,
                                plaintext);
}

bool validateTimestampWindow(int64_t timestampSeconds) {
  if (timestampSeconds <= 0) {
    return false;
  }

  const auto now = std::chrono::system_clock::now();
  const int64_t nowSeconds =
      std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
          .count();
  return timestampSeconds >= (nowSeconds - kSecureMessageClockSkewSeconds) &&
         timestampSeconds <= (nowSeconds + kSecureMessageClockSkewSeconds);
}

bool validateAndRememberNonce(
    std::unordered_map<std::string, std::chrono::steady_clock::time_point>&
        nonceCache,
    const std::string& cacheKey, int ttlSeconds) {
  const std::string trimmedKey = trimString(cacheKey);
  if (trimmedKey.empty()) {
    return false;
  }

  const int effectiveTtl = std::max(60, ttlSeconds);
  const auto now = std::chrono::steady_clock::now();
  const auto expireBefore = now - std::chrono::seconds(effectiveTtl);

  for (auto it = nonceCache.begin(); it != nonceCache.end();) {
    if (it->second < expireBefore) {
      it = nonceCache.erase(it);
    } else {
      ++it;
    }
  }

  if (nonceCache.find(trimmedKey) != nonceCache.end()) {
    return false;
  }

  nonceCache[trimmedKey] = now;
  return true;
}

bool sendFramedJson(int fd, const nlohmann::json& frame, int timeoutMs) {
  if (fd < 0 || !frame.is_object()) {
    return false;
  }

  const std::string payload = frame.dump();
  if (payload.empty() || payload.size() > kMaxCallbackAuthFrameSize) {
    return false;
  }

  const uint32_t len = htonl(static_cast<uint32_t>(payload.size()));
  if (!sendAllWithTimeout(fd, reinterpret_cast<const uint8_t*>(&len),
                          sizeof(len), timeoutMs)) {
    return false;
  }
  return sendAllWithTimeout(
      fd, reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
      timeoutMs);
}

bool receiveFramedJson(int fd, int timeoutMs, nlohmann::json& frame) {
  frame = nlohmann::json();

  uint32_t rawLen = 0;
  if (!readExactWithTimeout(fd, &rawLen, sizeof(rawLen), timeoutMs)) {
    return false;
  }

  const uint32_t payloadLen = ntohl(rawLen);
  if (payloadLen == 0 || payloadLen > kMaxCallbackAuthFrameSize) {
    return false;
  }

  std::string payload(payloadLen, '\0');
  if (!readExactWithTimeout(fd, payload.data(), payload.size(), timeoutMs)) {
    return false;
  }

  try {
    frame = nlohmann::json::parse(payload);
  } catch (const std::exception&) {
    return false;
  }

  return frame.is_object();
}

int connectTcpWithTimeout(const std::string& host, int port, int timeoutMs) {
  if (host.empty() || port <= 0 || port > 65535) {
    return -1;
  }

  struct addrinfo hints;
  struct addrinfo* result = nullptr;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  const std::string service = std::to_string(port);
  const int gaiRet =
      getaddrinfo(host.c_str(), service.c_str(), &hints, &result);
  if (gaiRet != 0 || result == nullptr) {
    LOG_ERROR("Failed to resolve address " + host + ":" + service + " - " +
              std::string(gai_strerror(gaiRet)));
    return -1;
  }

  int sockFd = -1;
  for (auto* ai = result; ai != nullptr; ai = ai->ai_next) {
    sockFd =
        socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
    if (sockFd < 0) {
      continue;
    }

    setTcpNoDelay(sockFd);
    if (setNonBlocking(sockFd) < 0) {
      closeSocket(sockFd);
      continue;
    }

    int ret = ::connect(sockFd, ai->ai_addr, ai->ai_addrlen);
    if (ret < 0 && errno != EINPROGRESS) {
      closeSocket(sockFd);
      continue;
    }

    if (ret < 0) {
      struct pollfd pfd{sockFd, POLLOUT, 0};
      ret = poll(&pfd, 1, timeoutMs);
      if (ret <= 0) {
        closeSocket(sockFd);
        continue;
      }

      int error = 0;
      socklen_t len = sizeof(error);
      if (getsockopt(sockFd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 ||
          error != 0) {
        closeSocket(sockFd);
        continue;
      }
    }

    // 连接成功后恢复阻塞模式，便于后续 libssh 握手
    int flags = fcntl(sockFd, F_GETFL, 0);
    if (flags >= 0) {
      fcntl(sockFd, F_SETFL, flags & ~O_NONBLOCK);
    }

    break;
  }

  freeaddrinfo(result);
  return sockFd;
}

void bridgeSocketPair(int leftFd, int rightFd) {
  if (leftFd < 0 || rightFd < 0) {
    return;
  }

  setNonBlocking(leftFd);
  setNonBlocking(rightFd);

  char buffer[DEFAULT_BUFFER_SIZE];
  const auto idleTimeout =
      std::chrono::seconds(std::max(1, gBridgeIdleTimeoutSeconds.load()));
  auto lastDataAt = std::chrono::steady_clock::now();

  // 半关闭状态：一侧 EOF 后向对端 shutdown(SHUT_WR) 传播，
  // 继续转发另一方向直至其也 EOF，避免截断在途数据。
  bool leftEof = false;
  bool rightEof = false;

  while (!leftEof || !rightEof) {
    struct pollfd pfds[2];
    pfds[0].fd = leftFd;
    pfds[0].events = leftEof ? 0 : POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = rightFd;
    pfds[1].events = rightEof ? 0 : POLLIN;
    pfds[1].revents = 0;

    const int ret = poll(pfds, 2, kBridgePollIntervalMs);
    if (ret < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    if (ret == 0) {
      if (std::chrono::steady_clock::now() - lastDataAt >= idleTimeout) {
        LOG_WARN("Bridge idle timeout (" +
                 std::to_string(idleTimeout.count()) +
                 "s), closing socket pair");
        break;
      }
      continue;
    }

    // 硬错误（未 EOF 一侧）：直接结束整个桥接
    if (!leftEof && (pfds[0].revents & (POLLERR | POLLNVAL)) != 0) {
      break;
    }
    if (!rightEof && (pfds[1].revents & (POLLERR | POLLNVAL)) != 0) {
      break;
    }

    bool dataFlowed = false;

    // POLLHUP 可能伴随未读完的数据，因此与 POLLIN 一样先 recv 再判 EOF
    if (!leftEof && (pfds[0].revents & (POLLIN | POLLHUP)) != 0) {
      const ssize_t n = recv(leftFd, buffer, sizeof(buffer), 0);
      if (n > 0) {
        if (!sendAllWithTimeout(rightFd,
                                reinterpret_cast<const uint8_t*>(buffer),
                                static_cast<size_t>(n), kSendTimeoutMs)) {
          break;
        }
        dataFlowed = true;
      } else if (n == 0) {
        // 左侧 EOF：向右侧传播半关闭，右侧数据仍继续转发
        leftEof = true;
        shutdown(rightFd, SHUT_WR);
      } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
        break;
      }
    }

    if (!rightEof && (pfds[1].revents & (POLLIN | POLLHUP)) != 0) {
      const ssize_t n = recv(rightFd, buffer, sizeof(buffer), 0);
      if (n > 0) {
        if (!sendAllWithTimeout(leftFd,
                                reinterpret_cast<const uint8_t*>(buffer),
                                static_cast<size_t>(n), kSendTimeoutMs)) {
          break;
        }
        dataFlowed = true;
      } else if (n == 0) {
        // 右侧 EOF：向左侧传播半关闭，左侧数据仍继续转发
        rightEof = true;
        shutdown(leftFd, SHUT_WR);
      } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
        break;
      }
    }

    if (dataFlowed) {
      lastDataAt = std::chrono::steady_clock::now();
    }
  }
}

void submitForwardTask(std::function<void()> task) {
#ifdef SSHJUMP_USE_FOLLY
  // 惰性创建/重建 executor：setForwardRuntimeOptions 修改线程数后，
  // 下一个任务会按当前配置重建（旧 executor 随引用释放而析构）。
  static std::mutex executorMutex;
  static std::shared_ptr<folly::CPUThreadPoolExecutor> executor;
  static int executorThreads = 0;
  std::shared_ptr<folly::CPUThreadPoolExecutor> ex;
  {
    std::lock_guard<std::mutex> lock(executorMutex);
    const int threadCount = std::max(1, gForwardTaskThreads.load());
    if (!executor || executorThreads != threadCount) {
      executor = std::make_shared<folly::CPUThreadPoolExecutor>(threadCount);
      executorThreads = threadCount;
      LOG_INFO(
          "Forward task executor initialized with Folly CPUThreadPoolExecutor, "
          "threads=" + std::to_string(threadCount));
    }
    ex = executor;
  }
  ex->add(std::move(task));
#else
  static std::mutex executorMutex;
  static std::shared_ptr<ThreadPool> executor;
  static int executorThreads = 0;
  std::shared_ptr<ThreadPool> ex;
  {
    std::lock_guard<std::mutex> lock(executorMutex);
    const int threadCount = std::max(1, gForwardTaskThreads.load());
    if (!executor || executorThreads != threadCount) {
      auto pool = std::make_shared<ThreadPool>(threadCount);
      pool->start();
      executor = std::move(pool);
      executorThreads = threadCount;
      LOG_INFO("Forward task executor initialized with internal ThreadPool, "
               "threads=" + std::to_string(threadCount));
    }
    ex = executor;
  }
  ex->submit(std::move(task));
#endif
}

}  // namespace

// ============================================
// AgentMessage 实现
// ============================================

std::vector<uint8_t> AgentMessage::serialize() const {
  std::vector<uint8_t> data;
  data.reserve(9 + payload.length());

  // Magic (4 bytes)
  data.push_back((magic >> 24) & 0xFF);
  data.push_back((magic >> 16) & 0xFF);
  data.push_back((magic >> 8) & 0xFF);
  data.push_back(magic & 0xFF);

  // Type (1 byte)
  data.push_back(static_cast<uint8_t>(type));

  // Length (4 bytes)
  data.push_back((length >> 24) & 0xFF);
  data.push_back((length >> 16) & 0xFF);
  data.push_back((length >> 8) & 0xFF);
  data.push_back(length & 0xFF);

  // Payload
  data.insert(data.end(), payload.begin(), payload.end());

  return data;
}

bool AgentMessage::deserialize(const uint8_t* data, size_t len,
                               AgentMessage& msg) {
  if (len < 9) {
    return false;
  }

  // Magic
  msg.magic = (static_cast<uint32_t>(data[0]) << 24) |
              (static_cast<uint32_t>(data[1]) << 16) |
              (static_cast<uint32_t>(data[2]) << 8) |
              static_cast<uint32_t>(data[3]);
  if (msg.magic != MAGIC_NUMBER) {
    return false;
  }

  // Type
  msg.type = static_cast<AgentMessageType>(data[4]);

  // Length
  msg.length = (static_cast<uint32_t>(data[5]) << 24) |
               (static_cast<uint32_t>(data[6]) << 16) |
               (static_cast<uint32_t>(data[7]) << 8) |
               static_cast<uint32_t>(data[8]);

  if (len < 9 + msg.length) {
    return false;
  }

  // Payload
  msg.payload.assign(reinterpret_cast<const char*>(data + 9), msg.length);

  return true;
}

AgentMessage AgentMessage::create(AgentMessageType type,
                                  const std::string& payload) {
  AgentMessage msg;
  msg.magic = MAGIC_NUMBER;
  msg.type = type;
  msg.length = payload.length();
  msg.payload = payload;
  return msg;
}

// ============================================
// AgentConnection 实现
// ============================================

AgentConnection::AgentConnection(int fd, ClusterManager* manager,
                                 std::unique_ptr<TlsTransport> tls)
    : fd_(fd)
    , tls_(std::move(tls))
    , tlsHandshaking_(tls_ != nullptr)
    , manager_(manager) {}

AgentConnection::~AgentConnection() { close(); }

bool AgentConnection::initialize() const {
  setNonBlocking(fd_);
  return true;
}

int AgentConnection::driveTlsHandshake() {
  bool needModifyEvents = false;
  bool enabledSnapshot = false;
  int fdSnapshot = -1;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    fdSnapshot = fd_;
    if (fdSnapshot < 0 || !tls_) {
      return -1;
    }

    const auto result = tls_->handshake();
    if (result == TlsTransport::HandshakeResult::Error) {
      LOG_WARN("TLS handshake failed on fd " + std::to_string(fdSnapshot));
      return -1;
    }

    if (result == TlsTransport::HandshakeResult::Complete) {
      tlsHandshaking_ = false;
      LOG_INFO("TLS handshake completed on fd " + std::to_string(fdSnapshot));
      // 握手完成后恢复纯读事件订阅（写缓冲此时为空）
      if (writeEventEnabled_) {
        writeEventEnabled_ = false;
        needModifyEvents = true;
        enabledSnapshot = false;
      }
    } else {
      // WantRead 只需读事件；WantWrite 需额外订阅写事件
      const bool needWrite = (result == TlsTransport::HandshakeResult::WantWrite);
      if (writeEventEnabled_ != needWrite) {
        writeEventEnabled_ = needWrite;
        needModifyEvents = true;
        enabledSnapshot = needWrite;
      }
    }
  }

  if (needModifyEvents && manager_ != nullptr) {
    manager_->setConnectionWriteInterest(fdSnapshot, enabledSnapshot);
  }
  return 0;
}

int AgentConnection::onRead() {
  // TLS 握手未完成时先推进握手（非阻塞，避免阻塞事件循环线程）
  if (tlsHandshaking_) {
    if (driveTlsHandshake() < 0) {
      return -1;
    }
    if (tlsHandshaking_) {
      return 0;
    }
  }

  bool retryWrite = false;

  // 读取数据阶段加锁，防止 close() 并发关闭 fd/tls_；
  // 解析/处理阶段释放锁，避免 sendResponse 等重入导致死锁。
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ < 0) {
      return -1;
    }

    if (tls_) {
      // TLS 模式下，如果上次写操作因需要读事件而挂起，则在本回调中重试。
      if (writeNeedsRetry_) {
        writeNeedsRetry_ = false;
        retryWrite = true;
      }

      char buffer[DEFAULT_BUFFER_SIZE];
      while (true) {
        TlsTransport::IoResult result;
        int n = tls_->read(buffer, sizeof(buffer), result);
        if (n > 0) {
          readBuffer_.append(buffer, static_cast<size_t>(n));
          continue;
        }

        if (result == TlsTransport::IoResult::Closed) {
          return -1;
        }
        if (result == TlsTransport::IoResult::WantRead) {
          break;
        }
        if (result == TlsTransport::IoResult::WantWrite) {
          // SSL 需要写，注册写事件
          if (manager_ != nullptr) {
            manager_->setConnectionWriteInterest(fd_, true);
          }
          break;
        }

        return -1;
      }
    } else {
      char buffer[DEFAULT_BUFFER_SIZE];
      while (true) {
        ssize_t n = recv(fd_, buffer, sizeof(buffer), 0);
        if (n > 0) {
          readBuffer_.append(buffer, static_cast<size_t>(n));
          continue;
        }

        if (n == 0) {
          return -1;
        }

        if (errno == EINTR) {
          continue;
        }

        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          break;
        }

        return -1;
      }
    }
  }

  // 尝试解析消息（ET 模式下必须持续解析直到数据不足）
  while (readBuffer_.readableBytes() >= 9) {
    const auto* data =
        reinterpret_cast<const uint8_t*>(readBuffer_.readableData());
    const uint32_t magic = (static_cast<uint32_t>(data[0]) << 24) |
                           (static_cast<uint32_t>(data[1]) << 16) |
                           (static_cast<uint32_t>(data[2]) << 8) |
                           static_cast<uint32_t>(data[3]);
    if (magic != MAGIC_NUMBER) {
      LOG_WARN("Invalid agent message magic on fd " + std::to_string(fd_));
      return -1;
    }

    const uint32_t payloadLen = (static_cast<uint32_t>(data[5]) << 24) |
                                (static_cast<uint32_t>(data[6]) << 16) |
                                (static_cast<uint32_t>(data[7]) << 8) |
                                static_cast<uint32_t>(data[8]);
    if (payloadLen > kMaxAgentMessageSize) {
      LOG_WARN("Agent message too large on fd " + std::to_string(fd_) +
               ", len=" + std::to_string(payloadLen));
      return -1;
    }

    const size_t frameSize = 9U + static_cast<size_t>(payloadLen);
    if (readBuffer_.readableBytes() < frameSize) {
      break;
    }

    AgentMessage msg;
    if (!AgentMessage::deserialize(data, frameSize, msg)) {
      LOG_WARN("Failed to deserialize agent message on fd " +
               std::to_string(fd_));
      return -1;
    }

    handleMessage(msg);
    readBuffer_.retrieve(frameSize);
  }

  if (retryWrite) {
    return onWrite();
  }

  return 0;
}

int AgentConnection::onWrite() {
  // TLS 握手未完成时先推进握手
  if (tlsHandshaking_) {
    if (driveTlsHandshake() < 0) {
      return -1;
    }
    if (tlsHandshaking_) {
      return 0;
    }
  }

  bool needEnableWrite = false;
  bool needModifyEvents = false;
  int fdSnapshot = -1;

  {
    std::lock_guard<std::mutex> lock(mutex_);

    if (fd_ < 0) {
      return -1;
    }
    fdSnapshot = fd_;
    if (tls_) {
      while (writeBuffer_.readableBytes() > 0) {
        TlsTransport::IoResult result;
        int n = tls_->write(writeBuffer_.readableData(),
                            static_cast<int>(writeBuffer_.readableBytes()),
                            result);
        if (n > 0) {
          writeBuffer_.retrieve(static_cast<size_t>(n));
          continue;
        }

        if (result == TlsTransport::IoResult::WantWrite) {
          needEnableWrite = true;
          break;
        }
        if (result == TlsTransport::IoResult::WantRead) {
          // SSL 写需要读事件，保持写兴趣并在读事件到达时重试
          writeNeedsRetry_ = true;
          needEnableWrite = true;
          break;
        }

        return -1;
      }
    } else {
      while (writeBuffer_.readableBytes() > 0) {
        ssize_t n = send(fd_, writeBuffer_.readableData(),
                         writeBuffer_.readableBytes(), MSG_NOSIGNAL);
        if (n > 0) {
          writeBuffer_.retrieve(static_cast<size_t>(n));
          continue;
        }

        if (n < 0 && errno == EINTR) {
          continue;
        }

        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
          needEnableWrite = true;
          break;
        }

        return -1;
      }
    }

    if (writeEventEnabled_ != needEnableWrite) {
      writeEventEnabled_ = needEnableWrite;
      needModifyEvents = true;
    }
  }

  if (needModifyEvents && manager_ != nullptr) {
    manager_->setConnectionWriteInterest(fdSnapshot, needEnableWrite);
  }

  return 0;
}

void AgentConnection::onError() {
  LOG_ERROR("Agent connection error: " + agentId_);
  close();
}

void AgentConnection::onClose() {
  LOG_INFO("Agent connection closed: " + agentId_);
  close();
}

void AgentConnection::handleMessage(const AgentMessage& msg) {
  switch (msg.type) {
    case AgentMessageType::REGISTER:
      handleRegister(msg.payload);
      break;
    case AgentMessageType::HEARTBEAT:
      handleHeartbeat(msg.payload);
      break;
    case AgentMessageType::UNREGISTER:
      handleUnregister(msg.payload);
      break;
    case AgentMessageType::COMMAND:
      handleCommand(msg.payload);
      break;
    default:
      LOG_WARN("Unknown message type: " +
               std::to_string(static_cast<int>(msg.type)));
      break;
  }
}

void AgentConnection::handleRegister(const std::string& payload) {
  using json = nlohmann::json;

  json registerJson;
  std::string responseToken;
  try {
    json raw = json::parse(payload);
    if (!raw.is_object() || !raw.contains("secure")) {
      sendResponse(false, "Secure register payload required");
      return;
    }

    const std::string agentIdHint = trimString(raw.value("agentId", ""));
    const auto& secure = raw["secure"];
    if (!secure.is_object()) {
      sendResponse(false, "Invalid secure register payload");
      return;
    }

    std::string decrypted;
    std::string tokenUsed;
    if (manager_ == nullptr ||
        !manager_->decryptAgentPayload(
            agentIdHint, trimString(secure.value("salt", "")),
            trimString(secure.value("iv", "")),
            trimString(secure.value("ciphertext", "")),
            trimString(secure.value("tag", "")), decrypted, &tokenUsed)) {
      sendResponse(false, "Unauthorized");
      return;
    }
    responseToken = tokenUsed;

    registerJson = json::parse(decrypted);
    // 安全校验：解密后的 agentId 必须与 hint 一致（防止 shared token 路径下
    // Agent A 用自己的 token 注册成 Agent B 的身份，劫持发往 B 的转发请求）。
    const std::string decryptedAgentId =
        trimString(registerJson.value("agentId", ""));
    if (!agentIdHint.empty() && !decryptedAgentId.empty() &&
        decryptedAgentId != agentIdHint) {
      LOG_WARN("Decrypted agentId (" + decryptedAgentId +
               ") does not match hint (" + agentIdHint + "), rejecting");
      sendResponse(false, "Unauthorized");
      return;
    }
    if (registerJson.value("authToken", "").empty()) {
      registerJson["authToken"] = tokenUsed;
    }
  } catch (const std::exception&) {
    sendResponse(false, "Invalid register payload");
    return;
  }

  AgentInfo info;
  info.agentId = trimString(registerJson.value("agentId", ""));
  info.hostname = trimString(registerJson.value("hostname", ""));
  info.ipAddress = trimString(registerJson.value("ipAddress", ""));
  info.authToken = trimString(registerJson.value("authToken", ""));

  if (info.agentId.empty()) {
    LOG_WARN("Invalid register payload: missing agentId");
    if (!responseToken.empty()) {
      sendSecureResponse(false, "Missing agentId", responseToken);
    } else {
      sendResponse(false, "Missing agentId");
    }
    return;
  }

  const int64_t requestTs = registerJson.value("ts", static_cast<int64_t>(0));
  if (!validateTimestampWindow(requestTs)) {
    LOG_WARN("Invalid register payload: timestamp rejected for agent " +
             info.agentId);
    sendSecureResponse(false, "Request expired", responseToken);
    return;
  }

  const std::string nonce = trimString(registerJson.value("nonce", ""));
  if (manager_ == nullptr ||
      !manager_->validateAndRememberRegisterNonce(info.agentId, nonce,
                                                  kSecureNonceTtlSeconds)) {
    LOG_WARN("Invalid register payload: replay detected for agent " +
             info.agentId);
    sendSecureResponse(false, "Replay detected", responseToken);
    return;
  }

  if (registerJson.contains("services") &&
      registerJson["services"].is_array()) {
    for (const auto& item : registerJson["services"]) {
      if (!item.is_object()) {
        continue;
      }
      ServiceInfo svc;
      svc.name = trimString(item.value("name", ""));
      svc.type = trimString(item.value("type", ""));
      svc.port = item.value("port", 22);
      if (svc.port <= 0 || svc.port > 65535) {
        svc.port = 22;
      }
      svc.description = trimString(item.value("description", ""));
      info.services.push_back(std::move(svc));
    }
  }

  // 设置连接 fd 并注册
  info.controlFd = fd_;
  if (manager_->registerAgent(info, fd_)) {
    agentId_ = info.agentId;
    LOG_INFO("Agent registered: " + agentId_ + " (" + info.hostname +
             "), services: " + std::to_string(info.services.size()));
    sendSecureResponse(true, "Registered successfully", responseToken);
  } else {
    LOG_WARN("Agent registration failed: " + info.agentId);
    sendSecureResponse(false, "Registration failed", responseToken);
  }
}

void AgentConnection::handleHeartbeat(const std::string& /*payload*/) {
  if (agentId_.empty() || manager_ == nullptr || !manager_->getAgent(agentId_)) {
    sendResponse(false, "Not registered");
    return;
  }

  manager_->updateHeartbeat(agentId_);
  auto agent = manager_->getAgent(agentId_);
  if (!agent || agent->authToken.empty()) {
    sendResponse(true, "Heartbeat received");
    return;
  }

  sendSecureResponse(true, "Heartbeat received", agent->authToken);
}

void AgentConnection::handleUnregister(const std::string& /*payload*/) {
  std::string responseToken;
  if (!agentId_.empty() && manager_ != nullptr) {
    auto agent = manager_->getAgent(agentId_);
    if (agent) {
      responseToken = agent->authToken;
    }
  }
  if (!agentId_.empty()) {
    manager_->unregisterAgent(agentId_);
  }
  if (!responseToken.empty()) {
    sendSecureResponse(true, "Unregistered successfully", responseToken);
  } else {
    sendResponse(true, "Unregistered successfully");
  }
}

void AgentConnection::handleCommand(const std::string& payload) {
  using json = nlohmann::json;

  json rawReq;
  try {
    rawReq = json::parse(payload);
  } catch (const std::exception&) {
    sendResponse(false, "Invalid command payload");
    return;
  }

  json req;
  try {
    if (!rawReq.is_object() || !rawReq.contains("secure")) {
      sendResponse(false, "Secure command payload required");
      return;
    }

    const auto& secure = rawReq["secure"];
    if (!secure.is_object()) {
      sendResponse(false, "Invalid secure payload");
      return;
    }

    std::string decrypted;
    if (manager_ == nullptr || !manager_->decryptAdminPayload(
                         trimString(secure.value("salt", "")),
                         trimString(secure.value("iv", "")),
                         trimString(secure.value("ciphertext", "")),
                         trimString(secure.value("tag", "")), decrypted)) {
      sendResponse(false, "Unauthorized");
      return;
    }

    req = json::parse(decrypted);
  } catch (const std::exception&) {
    sendResponse(false, "Invalid command payload");
    return;
  }

  // 时间戳为必填字段。缺失或超出 ±300s 窗口均拒绝，防止缺字段绕过窗口校验后
  // 仅靠 nonce 缓存（600s TTL）防御重放——一旦 nonce 过期即可重放。
  const int64_t requestTs = req.value("ts", static_cast<int64_t>(0));
  if (requestTs <= 0) {
    sendResponse(false, "Missing ts");
    return;
  }
  const auto now = std::chrono::system_clock::now();
  const int64_t nowTs =
      std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
          .count();
  if (requestTs < (nowTs - 300) || requestTs > (nowTs + 300)) {
    sendResponse(false, "Request expired");
    return;
  }

  const std::string nonce = trimString(req.value("nonce", ""));
  if (nonce.empty()) {
    sendResponse(false, "Missing nonce");
    return;
  }
  if (manager_ == nullptr || !manager_->validateAndRememberAdminNonce(nonce, 600)) {
    sendResponse(false, "Replay detected");
    return;
  }

  // 管理命令的响应也使用 admin token 加密返回
  responseToken_ = manager_->getAdminToken();

  const std::string op = trimString(req.value("op", ""));
  if (op.empty()) {
    sendResponse(false, "Missing op");
    return;
  }

  auto nodeToJson = [this](const AgentTokenConfig& cfg) -> json {
    json item;
    item["agentId"] = cfg.agentId;
    item["ipAddress"] = cfg.ipAddress;
    item["hostname"] = cfg.hostname;
    item["hasToken"] = !cfg.token.empty();
    item["online"] = false;

    if (manager_ != nullptr) {
      auto agent = manager_->getAgent(cfg.agentId);
      if (agent) {
        item["online"] = agent->isOnline;
        item["runtimeIpAddress"] = agent->ipAddress;
        item["runtimeHostname"] = agent->hostname;
      }
    }
    return item;
  };

  auto userToJson = [](const UserAuthInfo& user) -> json {
    json item;
    item["username"] = user.username;
    item["enabled"] = user.enabled;
    item["mustChangePassword"] = user.mustChangePassword;
    item["hasPublicKey"] = !user.publicKey.empty();
    item["passwordHashType"] = user.isPbkdf2Hash() ? "PBKDF2" : "SHA256";
    return item;
  };

  if (op == "list_nodes") {
    const auto nodes = manager_->listConfiguredAgents();
    json resp;
    resp["nodes"] = json::array();
    for (const auto& node : nodes) {
      resp["nodes"].push_back(nodeToJson(node));
    }
    sendResponse(true, resp.dump());
    return;
  }

  if (op == "list_users") {
    auto users = ConfigManager::getInstance().listUsers();
    json resp;
    resp["users"] = json::array();
    for (const auto& user : users) {
      resp["users"].push_back(userToJson(user));
    }
    sendResponse(true, resp.dump());
    return;
  }

  if (op == "get_user" || op == "create_user" || op == "update_user" ||
      op == "delete_user") {
    const std::string username = trimString(req.value("username", ""));
    if (username.empty()) {
      sendResponse(false, "Missing username");
      return;
    }

    auto& configManager = ConfigManager::getInstance();

    if (op == "get_user") {
      auto user = configManager.getUser(username);
      if (!user) {
        sendResponse(false, "User not found");
        return;
      }
      sendResponse(true, userToJson(*user).dump());
      return;
    }

    if (op == "create_user") {
      const std::string password = req.value("password", "");
      if (password.empty()) {
        sendResponse(false, "Missing password");
        return;
      }

      UserAuthInfo user;
      user.username = username;
      user.passwordHash = security::hashPasswordPbkdf2(password);
      user.publicKey = trimString(req.value("publicKey", ""));
      user.mustChangePassword = req.value("mustChangePassword", false);
      user.enabled = req.value("enabled", true);

      if (user.passwordHash.empty()) {
        sendResponse(false, "Failed to hash password");
        return;
      }

      if (!configManager.createUser(user)) {
        sendResponse(false, "User already exists");
        return;
      }

      auto created = configManager.getUser(username);
      sendResponse(true, userToJson(created.value_or(user)).dump());
      return;
    }

    if (op == "update_user") {
      if (!configManager.getUser(username)) {
        sendResponse(false, "User not found");
        return;
      }

      const bool updated =
          configManager.updateUser(username, [&](UserAuthInfo& user) {
            if (req.contains("password")) {
              const std::string password = req.value("password", "");
              if (password.empty()) {
                return false;
              }
              user.passwordHash = security::hashPasswordPbkdf2(password);
              if (user.passwordHash.empty()) {
                return false;
              }
            }
            if (req.contains("publicKey")) {
              user.publicKey = trimString(req.value("publicKey", ""));
            }
            if (req.value("clearPublicKey", false)) {
              user.publicKey.clear();
            }
            if (req.contains("mustChangePassword")) {
              user.mustChangePassword = req.value("mustChangePassword", false);
            }
            if (req.contains("enabled")) {
              user.enabled = req.value("enabled", true);
            }
            return true;
          });

      if (!updated) {
        sendResponse(false, "Failed to update user");
        return;
      }

      auto updatedUser = configManager.getUser(username);
      if (!updatedUser) {
        sendResponse(false, "User not found");
        return;
      }
      sendResponse(true, userToJson(*updatedUser).dump());
      return;
    }

    if (!configManager.deleteUser(username)) {
      sendResponse(false, "User not found");
      return;
    }
    sendResponse(true, "Deleted");
    return;
  }

  if (op == "get_node" || op == "create_node" || op == "update_node" ||
      op == "delete_node") {
    const std::string agentId = trimString(req.value("agentId", ""));
    if (agentId.empty()) {
      sendResponse(false, "Missing agentId");
      return;
    }

    if (op == "get_node") {
      auto node = manager_->getConfiguredAgent(agentId);
      if (!node) {
        sendResponse(false, "Node not found");
        return;
      }
      sendResponse(true, nodeToJson(*node).dump());
      return;
    }

    if (op == "create_node") {
      if (manager_->getConfiguredAgent(agentId)) {
        sendResponse(false, "Node already exists");
        return;
      }

      AgentTokenConfig node;
      node.agentId = agentId;
      node.ipAddress = trimString(req.value("ipAddress", ""));
      node.token = trimString(req.value("nodeToken", ""));
      node.hostname = trimString(req.value("hostname", ""));
      if (node.hostname.empty()) {
        node.hostname = node.agentId;
      }

      if (!node.isValid()) {
        sendResponse(false, "Invalid node data");
        return;
      }

      if (!manager_->upsertConfiguredAgent(node)) {
        sendResponse(false, "Failed to create node");
        return;
      }

      sendResponse(true, nodeToJson(node).dump());
      return;
    }

    if (op == "update_node") {
      auto current = manager_->getConfiguredAgent(agentId);
      if (!current) {
        sendResponse(false, "Node not found");
        return;
      }

      if (req.contains("ipAddress")) {
        current->ipAddress = trimString(req.value("ipAddress", ""));
      }
      if (req.contains("nodeToken")) {
        current->token = trimString(req.value("nodeToken", ""));
      }
      if (req.contains("hostname")) {
        current->hostname = trimString(req.value("hostname", ""));
      }
      if (current->hostname.empty()) {
        current->hostname = current->agentId;
      }

      if (!current->isValid()) {
        sendResponse(false, "Invalid node data");
        return;
      }

      if (!manager_->upsertConfiguredAgent(*current)) {
        sendResponse(false, "Failed to update node");
        return;
      }

      sendResponse(true, nodeToJson(*current).dump());
      return;
    }

    if (!manager_->deleteConfiguredAgent(agentId)) {
      sendResponse(false, "Node not found");
      return;
    }
    sendResponse(true, "Deleted");
    return;
  }

  sendResponse(false, "Unsupported op");
}

void AgentConnection::sendResponse(bool success, const std::string& message) {
  if (!responseToken_.empty()) {
    sendSecureResponse(success, message, responseToken_);
    return;
  }

  std::string payload = success ? "OK:" + message : "ERR:" + message;
  AgentMessage msg = AgentMessage::create(AgentMessageType::RESPONSE, payload);
  auto data = msg.serialize();
  bool needEnableWrite = false;
  bool needModifyEvents = false;
  int fdSnapshot = -1;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    writeBuffer_.append(reinterpret_cast<const char*>(data.data()),
                        data.size());
    needEnableWrite = writeBuffer_.readableBytes() > 0;
    if (writeEventEnabled_ != needEnableWrite) {
      writeEventEnabled_ = needEnableWrite;
      needModifyEvents = true;
    }
    fdSnapshot = fd_;
  }

  if (needModifyEvents && manager_ != nullptr) {
    manager_->setConnectionWriteInterest(fdSnapshot, needEnableWrite);
  }

  // 立即尝试写入，降低响应延迟
  onWrite();
}

void AgentConnection::sendSecureResponse(bool success,
                                         const std::string& message,
                                         const std::string& token) {
  if (token.empty()) {
    sendResponse(success, message);
    return;
  }

  const std::string plaintext = success ? "OK:" + message : "ERR:" + message;
  std::string payload;
  if (!buildSecurePayload(plaintext, token, payload)) {
    sendResponse(success, message);
    return;
  }

  AgentMessage msg = AgentMessage::create(AgentMessageType::RESPONSE, payload);
  auto data = msg.serialize();
  bool needEnableWrite = false;
  bool needModifyEvents = false;
  int fdSnapshot = -1;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    writeBuffer_.append(reinterpret_cast<const char*>(data.data()),
                        data.size());
    needEnableWrite = writeBuffer_.readableBytes() > 0;
    if (writeEventEnabled_ != needEnableWrite) {
      writeEventEnabled_ = needEnableWrite;
      needModifyEvents = true;
    }
    fdSnapshot = fd_;
  }

  if (needModifyEvents && manager_ != nullptr) {
    manager_->setConnectionWriteInterest(fdSnapshot, needEnableWrite);
  }

  // 立即尝试写入，降低响应延迟
  onWrite();
}

void AgentConnection::close() {
  int fdToClose = -1;
  std::string agentToUnregister;
  std::unique_ptr<TlsTransport> tlsToClose;
  {
    std::lock_guard<std::mutex> lock(mutex_);

    if (fd_ < 0) {
      return;
    }
    fdToClose = fd_;
    fd_ = -1;

    tlsToClose = std::move(tls_);

    agentToUnregister = agentId_;
    agentId_.clear();
    writeEventEnabled_ = false;
    writeNeedsRetry_ = false;
  }

  // 在释放 fd 前先关闭 TLS 层
  if (tlsToClose) {
    tlsToClose->shutdown();
  }

  if (!agentToUnregister.empty() && manager_ != nullptr) {
    manager_->unregisterAgentByConnection(agentToUnregister, fdToClose);
  }
  if (manager_ != nullptr) {
    manager_->removeConnectionByFd(fdToClose);
  }
  closeSocket(fdToClose);
}

bool AgentConnection::sendMessage(const AgentMessage& msg) {
  auto data = msg.serialize();

  std::unique_lock<std::mutex> lock(mutex_);
  if (fd_ < 0) {
    return false;
  }

  if (tls_) {
    // TLS 模式下异步入队，由事件循环线程执行 SSL_write，
    // 避免在转发任务线程中阻塞并与事件循环竞争 SSL 对象。
    writeBuffer_.append(reinterpret_cast<const char*>(data.data()),
                        data.size());
    if (!writeEventEnabled_) {
      writeEventEnabled_ = true;
      if (manager_ != nullptr) {
        manager_->setConnectionWriteInterest(fd_, true);
      }
    }
    // 立即尝试写入，降低延迟（不阻塞）
    lock.unlock();
    onWrite();
    return true;
  }

  return sendAllWithTimeout(fd_, data.data(), data.size(), kSendTimeoutMs);
}

// ============================================
// ClusterManager 实现
// ============================================

ClusterManager::ClusterManager()
    : listenFd_(-1),
      port_(DEFAULT_CLUSTER_PORT),
      running_(false),
      reverseTunnelPortStart_(kDefaultReverseTunnelPortStart),
      reverseTunnelPortEnd_(kDefaultReverseTunnelPortEnd),
      reverseTunnelRetries_(kDefaultReverseTunnelRetries),
      reverseTunnelAcceptTimeoutMs_(kDefaultTunnelAcceptTimeoutMs),
      reverseTunnelPortCursor_(
          static_cast<unsigned>(kDefaultReverseTunnelPortStart)),
      forwardTaskThreads_(kDefaultForwardTaskThreads),
      bridgeIdleTimeoutSeconds_(kDefaultBridgeIdleTimeoutSeconds) {}

ClusterManager::~ClusterManager() { stop(); }

bool ClusterManager::setTlsOptions(const std::string& certFile,
                                   const std::string& keyFile,
                                   const std::string& caFile) {
  const bool certProvided = !certFile.empty();
  const bool keyProvided = !keyFile.empty();

  if (!certProvided && !keyProvided) {
    tlsCtx_.reset();
    return true;
  }

  if (certProvided != keyProvided) {
    LOG_ERROR("Cluster TLS requires both --cluster-tls-cert and --cluster-tls-key");
    return false;
  }

  auto ctx = createServerTlsContext(certFile, keyFile, caFile);
  if (!ctx) {
    LOG_ERROR("Failed to initialize cluster TLS context");
    return false;
  }

  tlsCtx_ = std::move(ctx);
  LOG_INFO("Cluster TLS enabled (cert=" + certFile + ", key=" + keyFile +
           (caFile.empty() ? ", mTLS=off)" : ", mTLS=on, ca=" + caFile + ")"));
  return true;
}

bool ClusterManager::initialize(const std::string& listenAddr, int port,
                                std::shared_ptr<IEventLoop> eventLoop) {
  listenAddr_ = listenAddr;
  port_ = port;
  eventLoop_ = std::move(eventLoop);

  // 绑定地址
  struct sockaddr_in6 addr6;
  struct sockaddr_in addr4;
  struct sockaddr* addr = nullptr;
  socklen_t addrLen = 0;
  int domain = AF_INET;

  // 先初始化内存
  memset(&addr6, 0, sizeof(addr6));
  memset(&addr4, 0, sizeof(addr4));

  // 检查地址类型并设置
  if (inet_pton(AF_INET6, listenAddr.c_str(), &addr6.sin6_addr) == 1) {
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons(port);
    addr = (struct sockaddr*)&addr6;
    addrLen = sizeof(addr6);
    domain = AF_INET6;
  } else if (inet_pton(AF_INET, listenAddr.c_str(), &addr4.sin_addr) == 1) {
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(port);
    addr = (struct sockaddr*)&addr4;
    addrLen = sizeof(addr4);
    domain = AF_INET;
  } else {
    LOG_ERROR("Invalid address: " + listenAddr);
    return false;
  }

  // 创建对应地址类型的监听 socket
  listenFd_ = socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (listenFd_ < 0) {
    LOG_ERROR("Failed to create socket: " + std::string(strerror(errno)));
    return false;
  }

  setReuseAddr(listenFd_);

  if (bind(listenFd_, addr, addrLen) < 0) {
    LOG_ERROR("Failed to bind: " + std::string(strerror(errno)));
    closeSocket(listenFd_);
    return false;
  }

  if (listen(listenFd_, DEFAULT_BACKLOG) < 0) {
    LOG_ERROR("Failed to listen: " + std::string(strerror(errno)));
    closeSocket(listenFd_);
    return false;
  }

  LOG_INFO("ClusterManager initialized on " + listenAddr + ":" +
           std::to_string(port));
  return true;
}

void ClusterManager::setReverseTunnelOptions(int portStart, int portEnd,
                                             int retries, int acceptTimeoutMs) {
  if (portStart <= 0 || portStart > 65535 || portEnd <= 0 || portEnd > 65535 ||
      portStart > portEnd) {
    LOG_WARN(
        "Invalid reverse tunnel port range provided, fallback to defaults");
    portStart = kDefaultReverseTunnelPortStart;
    portEnd = kDefaultReverseTunnelPortEnd;
  }
  if (retries <= 0) {
    LOG_WARN("Invalid reverse tunnel retries provided, fallback to default");
    retries = kDefaultReverseTunnelRetries;
  }
  if (acceptTimeoutMs <= 0) {
    LOG_WARN(
        "Invalid reverse tunnel accept timeout provided, fallback to default");
    acceptTimeoutMs = kDefaultTunnelAcceptTimeoutMs;
  }

  reverseTunnelPortStart_ = portStart;
  reverseTunnelPortEnd_ = portEnd;
  reverseTunnelRetries_ = retries;
  reverseTunnelAcceptTimeoutMs_ = acceptTimeoutMs;
  reverseTunnelPortCursor_.store(static_cast<unsigned>(portStart));

  LOG_INFO("Reverse tunnel options updated: ports=" +
           std::to_string(reverseTunnelPortStart_) + "-" +
           std::to_string(reverseTunnelPortEnd_) + ", retries=" +
           std::to_string(reverseTunnelRetries_) + ", acceptTimeoutMs=" +
           std::to_string(reverseTunnelAcceptTimeoutMs_));
}

std::tuple<int, int, int, int> ClusterManager::getReverseTunnelOptions() const {
  return std::make_tuple(reverseTunnelPortStart_, reverseTunnelPortEnd_,
                         reverseTunnelRetries_, reverseTunnelAcceptTimeoutMs_);
}

void ClusterManager::setForwardRuntimeOptions(int forwardTaskThreads,
                                              int bridgeIdleTimeoutSeconds) {
  if (forwardTaskThreads <= 0 || forwardTaskThreads > 256) {
    LOG_WARN("Invalid forward task thread count provided, fallback to default");
    forwardTaskThreads = kDefaultForwardTaskThreads;
  }
  if (bridgeIdleTimeoutSeconds <= 0 || bridgeIdleTimeoutSeconds > 86400) {
    LOG_WARN("Invalid bridge idle timeout provided, fallback to default");
    bridgeIdleTimeoutSeconds = kDefaultBridgeIdleTimeoutSeconds;
  }

  forwardTaskThreads_ = forwardTaskThreads;
  bridgeIdleTimeoutSeconds_ = bridgeIdleTimeoutSeconds;
  gForwardTaskThreads.store(forwardTaskThreads_);
  gBridgeIdleTimeoutSeconds.store(bridgeIdleTimeoutSeconds_);

  LOG_INFO("Forward runtime options updated: threads=" +
           std::to_string(forwardTaskThreads_) +
           ", bridgeIdleTimeoutSeconds=" +
           std::to_string(bridgeIdleTimeoutSeconds_));
}

std::tuple<int, int> ClusterManager::getForwardRuntimeOptions() const {
  return std::make_tuple(forwardTaskThreads_, bridgeIdleTimeoutSeconds_);
}

bool ClusterManager::start() {
  running_ = true;

  // 将监听 socket 添加到事件循环
  if (eventLoop_ && listenFd_ >= 0) {
    eventLoop_->addHandler(listenFd_, EventType::READ, shared_from_this());
    LOG_INFO("ClusterManager listening on fd: " + std::to_string(listenFd_));
  }

  // 启动定时器检查心跳
  timerThread_ = std::make_unique<TimerThread>();
  timerThread_->start();
  timerThread_->scheduleRepeat(std::chrono::seconds(30),
                               [this]() { this->checkAgentHealth(); });

  LOG_INFO("ClusterManager started");
  return true;
}

void ClusterManager::stop() {
  running_ = false;

  if (timerThread_) {
    timerThread_->stop();
    timerThread_.reset();
  }

  int listenFd = -1;
  std::vector<std::shared_ptr<AgentConnection>> connectionsToClose;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    listenFd = listenFd_;
    listenFd_ = -1;
    connectionsToClose.reserve(pendingConnections_.size() +
                               agentConnections_.size());
    for (const auto& pair : pendingConnections_) {
      if (pair.second) {
        connectionsToClose.push_back(pair.second);
      }
    }
    for (const auto& pair : agentConnections_) {
      if (pair.second) {
        connectionsToClose.push_back(pair.second);
      }
    }
    pendingConnections_.clear();
    pendingSince_.clear();
    agentConnections_.clear();
    hostnameToAgentId_.clear();
    agents_.clear();
    adminNonces_.clear();
  }

  if (eventLoop_ && listenFd >= 0) {
    eventLoop_->removeHandler(listenFd);
  }
  closeSocket(listenFd);

  // 在锁外关闭连接，避免析构回调再次进入 mutex_ 造成死锁。
  for (auto& conn : connectionsToClose) {
    if (conn) {
      conn->close();
    }
  }

  LOG_INFO("ClusterManager stopped");
}

bool ClusterManager::registerAgent(const AgentInfo& info, int controlFd) {
  std::lock_guard<std::mutex> lock(mutex_);

  // 查找预配置
  auto configIt = agentConfigs_.find(info.agentId);
  auto tokenIt = agentTokens_.find(info.agentId);

  // 验证 token
  bool tokenValid = false;
  std::string effectiveIp = info.ipAddress;
  std::string effectiveHostname = info.hostname;
  std::vector<ServiceInfo> effectiveServices = info.services;

  if (!sharedToken_.empty() && timingSafeEqual(info.authToken, sharedToken_)) {
    tokenValid = true;
    LOG_INFO("Agent " + info.agentId +
             " authenticated by shared cluster token");
  }

  if (!tokenValid && configIt != agentConfigs_.end()) {
    // 使用预配置的完整配置
    if (timingSafeEqual(configIt->second.token, info.authToken)) {
      tokenValid = true;
      // 使用预配置的 IP（关键修改）
      effectiveIp = configIt->second.ipAddress;
      // 如果预配置了主机名，也使用预配置的
      if (!configIt->second.hostname.empty()) {
        effectiveHostname = configIt->second.hostname;
      }
      // 如果预配置了服务，合并或替换
      if (!configIt->second.services.empty()) {
        effectiveServices = configIt->second.services;
      }
      LOG_INFO("Using pre-configured IP for agent " + info.agentId + ": " +
               effectiveIp);
    }
  } else if (!tokenValid && tokenIt != agentTokens_.end()) {
    // 简单格式，只验证 token
    if (timingSafeEqual(tokenIt->second, info.authToken)) {
      tokenValid = true;
      LOG_WARN("Agent " + info.agentId +
               " using simple token config, IP from agent: " + effectiveIp);
    }
  }

  if (!tokenValid) {
    LOG_WARN("Invalid token for agent: " + info.agentId);
    return false;
  }

  // 检查 IP 是否有效（不能是回环地址）
  if (effectiveIp.empty() || isLoopbackTargetHost(effectiveIp)) {
    LOG_ERROR("Invalid IP address for agent " + info.agentId + ": " +
              effectiveIp);
    LOG_ERROR("Please configure a valid IP in agent_tokens.conf");
    return false;
  }

  auto existingIt = agents_.find(info.agentId);
  if (existingIt != agents_.end() && existingIt->second) {
    if (!existingIt->second->hostname.empty()) {
      hostnameToAgentId_.erase(existingIt->second->hostname);
    }
    if (existingIt->second->controlFd >= 0 &&
        existingIt->second->controlFd != controlFd) {
      pendingConnections_.erase(existingIt->second->controlFd);
      pendingSince_.erase(existingIt->second->controlFd);
      LOG_WARN("Agent " + info.agentId +
               " re-registered with new control connection, old fd=" +
               std::to_string(existingIt->second->controlFd) +
               ", new fd=" + std::to_string(controlFd));
    }
  }

  auto agent = std::make_shared<AgentInfo>(info);
  agent->ipAddress = effectiveIp;       // 使用预配置的 IP
  agent->hostname = effectiveHostname;  // 使用有效的主机名
  agent->services = effectiveServices;  // 使用有效的服务列表
  agent->isOnline = true;
  agent->registerTime = std::chrono::steady_clock::now();
  agent->lastHeartbeat = std::chrono::steady_clock::now();
  agent->controlFd = controlFd;

  agents_[info.agentId] = agent;
  hostnameToAgentId_[agent->hostname] = info.agentId;

  if (controlFd >= 0) {
    auto pendingIt = pendingConnections_.find(controlFd);
    if (pendingIt != pendingConnections_.end()) {
      agentConnections_[info.agentId] = pendingIt->second;
      pendingConnections_.erase(pendingIt);
      pendingSince_.erase(controlFd);
    }
  }

  LOG_INFO("Agent registered: " + info.agentId + " (" + agent->hostname +
           ") at " + agent->ipAddress);
  return true;
}

void ClusterManager::unregisterAgent(const std::string& agentId) {
  unregisterAgentByConnection(agentId, -1);
}

void ClusterManager::unregisterAgentByConnection(const std::string& agentId,
                                                 int controlFd) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = agents_.find(agentId);
  if (it == agents_.end()) {
    return;
  }

  // 如果指定了 fd，则仅在 fd 匹配当前控制连接时才执行注销，避免旧连接误删新会话
  if (controlFd >= 0 && it->second->controlFd != controlFd) {
    LOG_DEBUG("Ignore stale unregister for agent " + agentId +
              ", stale fd=" + std::to_string(controlFd) +
              ", current fd=" + std::to_string(it->second->controlFd));
    return;
  }

  if (it->second->controlFd >= 0) {
    pendingConnections_.erase(it->second->controlFd);
    pendingSince_.erase(it->second->controlFd);
  }
  agentConnections_.erase(agentId);
  it->second->isOnline = false;
  hostnameToAgentId_.erase(it->second->hostname);
  agents_.erase(it);
  LOG_INFO("Agent unregistered: " + agentId);
}

void ClusterManager::updateHeartbeat(const std::string& agentId) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = agents_.find(agentId);
  if (it != agents_.end()) {
    it->second->lastHeartbeat = std::chrono::steady_clock::now();
    it->second->consecutiveFailures = 0;
  }
}

std::shared_ptr<AgentInfo> ClusterManager::getAgent(
    const std::string& agentId) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = agents_.find(agentId);
  if (it != agents_.end()) {
    return it->second;
  }

  return nullptr;
}

std::shared_ptr<AgentInfo> ClusterManager::findAgentByHostname(
    const std::string& hostname) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = hostnameToAgentId_.find(hostname);
  if (it != hostnameToAgentId_.end()) {
    return agents_[it->second];
  }

  return nullptr;
}

std::vector<std::shared_ptr<AgentInfo>> ClusterManager::getAllAgents() {
  std::lock_guard<std::mutex> lock(mutex_);

  std::vector<std::shared_ptr<AgentInfo>> result;
  result.reserve(agents_.size());
  for (const auto& pair : agents_) {
    result.push_back(pair.second);
  }

  return result;
}

size_t ClusterManager::getOnlineAgentCount() const {
  std::lock_guard<std::mutex> lock(mutex_);

  size_t count = 0;
  for (const auto& pair : agents_) {
    if (pair.second->isOnline) {
      count++;
    }
  }

  return count;
}

bool ClusterManager::verifyAgentToken(const std::string& agentId,
                                      const std::string& token) {
  if (token.empty()) {
    return false;
  }

  std::lock_guard<std::mutex> lock(mutex_);

  if (!sharedToken_.empty() && timingSafeEqual(sharedToken_, token)) {
    return true;
  }

  // 先检查完整配置
  auto configIt = agentConfigs_.find(agentId);
  if (configIt != agentConfigs_.end()) {
    return timingSafeEqual(configIt->second.token, token);
  }

  // 再检查简单 token 格式
  auto tokenIt = agentTokens_.find(agentId);
  if (tokenIt != agentTokens_.end()) {
    return timingSafeEqual(tokenIt->second, token);
  }

  return false;
}

bool ClusterManager::validateAdminToken(const std::string& token) const {
  if (token.empty()) {
    return false;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  return !adminToken_.empty() && timingSafeEqual(adminToken_, token);
}

bool ClusterManager::decryptAdminPayload(const std::string& saltHex,
                                         const std::string& ivHex,
                                         const std::string& ciphertextHex,
                                         const std::string& tagHex,
                                         std::string& plaintext) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (adminToken_.empty()) {
    return false;
  }
  return decryptWithTokenAesGcm(saltHex, ivHex, ciphertextHex, tagHex,
                                adminToken_, plaintext);
}

bool ClusterManager::decryptAgentPayload(const std::string& agentIdHint,
                                         const std::string& saltHex,
                                         const std::string& ivHex,
                                         const std::string& ciphertextHex,
                                         const std::string& tagHex,
                                         std::string& plaintext,
                                         std::string* tokenUsed) const {
  std::lock_guard<std::mutex> lock(mutex_);

  auto tryDecrypt = [&](const std::string& token) -> bool {
    if (token.empty()) {
      return false;
    }
    std::string decrypted;
    if (!decryptWithTokenAesGcm(saltHex, ivHex, ciphertextHex, tagHex, token,
                                decrypted)) {
      return false;
    }
    plaintext = std::move(decrypted);
    if (tokenUsed != nullptr) {
      *tokenUsed = token;
    }
    return true;
  };

  if (!agentIdHint.empty()) {
    auto configIt = agentConfigs_.find(agentIdHint);
    if (configIt != agentConfigs_.end() && tryDecrypt(configIt->second.token)) {
      return true;
    }

    auto simpleIt = agentTokens_.find(agentIdHint);
    if (simpleIt != agentTokens_.end() && tryDecrypt(simpleIt->second)) {
      return true;
    }
  }

  if (tryDecrypt(sharedToken_)) {
    return true;
  }

  return false;
}

std::vector<AgentTokenConfig> ClusterManager::listConfiguredAgents() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<AgentTokenConfig> nodes;
  nodes.reserve(agentConfigs_.size());
  for (const auto& pair : agentConfigs_) {
    nodes.push_back(pair.second);
  }
  std::sort(nodes.begin(), nodes.end(),
            [](const AgentTokenConfig& a, const AgentTokenConfig& b) {
              return a.agentId < b.agentId;
            });
  return nodes;
}

std::optional<AgentTokenConfig> ClusterManager::getConfiguredAgent(
    const std::string& agentId) const {
  if (agentId.empty()) {
    return std::nullopt;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  auto it = agentConfigs_.find(agentId);
  if (it == agentConfigs_.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool ClusterManager::saveAgentTokensToFile(
    const std::string& path,
    const std::unordered_map<std::string, std::string>& simpleTokens,
    const std::unordered_map<std::string, AgentTokenConfig>& agentConfigs) {
  if (path.empty()) {
    return true;
  }

  std::error_code ec;
  const fs::path filePath(path);
  const fs::path parentPath = filePath.parent_path();
  if (!parentPath.empty()) {
    fs::create_directories(parentPath, ec);
    if (ec) {
      LOG_ERROR("Failed to create agent token directory: " +
                parentPath.string() + ", err=" + ec.message());
      return false;
    }
  }

  std::vector<std::pair<std::string, std::string>> sortedSimpleTokens(
      simpleTokens.begin(), simpleTokens.end());
  std::sort(sortedSimpleTokens.begin(), sortedSimpleTokens.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });

  std::vector<AgentTokenConfig> sortedConfigs;
  sortedConfigs.reserve(agentConfigs.size());
  for (const auto& pair : agentConfigs) {
    sortedConfigs.push_back(pair.second);
  }
  std::sort(sortedConfigs.begin(), sortedConfigs.end(),
            [](const AgentTokenConfig& a, const AgentTokenConfig& b) {
              return a.agentId < b.agentId;
            });

  const fs::path tempPath =
      filePath.string() + ".tmp." + std::to_string(::getpid());
  std::ofstream file(tempPath, std::ios::out | std::ios::trunc);
  if (!file.is_open()) {
    LOG_ERROR("Failed to open agent token file for write: " +
              tempPath.string());
    return false;
  }

  file << "# SSH Jump agent tokens\n";
  file << "# Simple format: agent_id = token\n";
  file << "# Full format: [agent:<id>] with token/ip/hostname/service\n\n";

  for (const auto& item : sortedSimpleTokens) {
    if (agentConfigs.find(item.first) != agentConfigs.end()) {
      continue;
    }
    file << item.first << " = " << item.second << "\n";
  }

  if (!sortedSimpleTokens.empty() && !sortedConfigs.empty()) {
    file << "\n";
  }

  for (const auto& config : sortedConfigs) {
    file << "[agent:" << config.agentId << "]\n";
    file << "token = " << config.token << "\n";
    file << "ip = " << config.ipAddress << "\n";
    if (!config.hostname.empty()) {
      file << "hostname = " << config.hostname << "\n";
    }
    for (const auto& service : config.services) {
      file << "service = " << service.name << ":" << service.type << ":"
           << service.port;
      if (!service.description.empty()) {
        file << ":" << service.description;
      }
      file << "\n";
    }
    file << "\n";
  }
  file.close();

  if (!file) {
    fs::remove(tempPath, ec);
    LOG_ERROR("Failed to flush agent token file: " + tempPath.string());
    return false;
  }

  chmod(tempPath.c_str(), 0600);
  if (::rename(tempPath.c_str(), path.c_str()) != 0) {
    const std::string error = std::strerror(errno);
    fs::remove(tempPath, ec);
    LOG_ERROR("Failed to replace agent token file: " + path +
              ", err=" + error);
    return false;
  }
  chmod(path.c_str(), 0600);
  return true;
}

bool ClusterManager::persistAgentTokensLocked() {
  return saveAgentTokensToFile(agentTokenFilePath_, agentTokens_, agentConfigs_);
}

bool ClusterManager::upsertConfiguredAgent(const AgentTokenConfig& config) {
  if (!config.isValid()) {
    return false;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  const auto oldConfigs = agentConfigs_;
  const auto oldTokens = agentTokens_;
  agentConfigs_[config.agentId] = config;
  agentTokens_.erase(config.agentId);
  if (!persistAgentTokensLocked()) {
    agentConfigs_ = oldConfigs;
    agentTokens_ = oldTokens;
    return false;
  }
  return true;
}

bool ClusterManager::deleteConfiguredAgent(const std::string& agentId) {
  if (agentId.empty()) {
    return false;
  }

  std::shared_ptr<AgentConnection> connToClose;
  bool removed = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto oldConfigs = agentConfigs_;
    const auto oldTokens = agentTokens_;
    removed = (agentConfigs_.erase(agentId) > 0) || removed;
    removed = (agentTokens_.erase(agentId) > 0) || removed;

    if (!removed) {
      return false;
    }

    if (!persistAgentTokensLocked()) {
      agentConfigs_ = oldConfigs;
      agentTokens_ = oldTokens;
      return false;
    }

    auto connIt = agentConnections_.find(agentId);
    if (connIt != agentConnections_.end()) {
      connToClose = connIt->second;
      agentConnections_.erase(connIt);
    }

    auto agentIt = agents_.find(agentId);
    if (agentIt != agents_.end()) {
      if (agentIt->second) {
        hostnameToAgentId_.erase(agentIt->second->hostname);
        if (agentIt->second->controlFd >= 0) {
          pendingConnections_.erase(agentIt->second->controlFd);
          pendingSince_.erase(agentIt->second->controlFd);
        }
      }
      agents_.erase(agentIt);
    }
  }

  if (connToClose) {
    connToClose->close();
  }

  return removed;
}

int ClusterManager::establishForwardConnection(const std::string& agentId,
                                               int targetPort) {
  std::shared_ptr<AgentInfo> agent;
  std::shared_ptr<AgentConnection> controlConn;

  {
    std::lock_guard<std::mutex> lock(mutex_);

    auto it = agents_.find(agentId);
    if (it == agents_.end() || !it->second->isOnline) {
      LOG_ERROR("Agent not found or offline: " + agentId);
      return -1;
    }

    agent = it->second;

    auto connIt = agentConnections_.find(agentId);
    if (connIt != agentConnections_.end()) {
      controlConn = connIt->second;
    }
  }

  // 优先使用 Agent 回拨通道（适配 NAT 后主机）
  if (controlConn) {
    // 快照控制连接 fd：并发 close 后 getFd() 返回 -1，
    // getSocketLocalIp/getSocketPeerIp 对 -1 返回空串，自动回退直连。
    const int controlFd = controlConn->getFd();
    std::string connectBackHost = getSocketLocalIp(controlFd);
    if (isWildcardAddress(connectBackHost) && !isWildcardAddress(listenAddr_)) {
      connectBackHost = listenAddr_;
    }

    // Agent 控制连接的对端 IP，用于校验回拨连接确实来自该 Agent。
    const std::string expectedPeerIp = getSocketPeerIp(controlFd);

    // 若无法确定非通配的回拨地址，则跳过反向隧道：
    // (1) Agent 无法连接到 0.0.0.0；
    // (2) 在通配地址上 bind 会把回调端口短暂暴露给整个网络，
    //     任何能访问该端口的攻击者都可抢在 Agent 之前连上劫持隧道。
    const bool reverseTunnelAvailable =
        !connectBackHost.empty() && !isWildcardAddress(connectBackHost) &&
        !expectedPeerIp.empty();

    if (!reverseTunnelAvailable) {
      LOG_WARN("Skip reverse tunnel for agent " + agentId +
               ": cannot determine non-wildcard callback address"
               " (connectBackHost=" + connectBackHost +
               ", peerIp=" + expectedPeerIp + "), fallback=direct_connect");
    }

    const int configuredRange =
        reverseTunnelPortEnd_ - reverseTunnelPortStart_ + 1;
    const int portRangeSize = configuredRange > 0 ? configuredRange : 1;
    const int maxAttempts =
        reverseTunnelRetries_ > 0 ? reverseTunnelRetries_ : 1;
    bool reverseTunnelEstablished = false;
    std::string lastReverseFailure = "unknown";

    for (int attempt = 1;
         reverseTunnelAvailable && attempt <= maxAttempts; ++attempt) {
      const unsigned sequence = reverseTunnelPortCursor_.fetch_add(1);
      // 无符号算术自动处理回绕；portRangeSize 已确保 > 0。
      const unsigned offset =
          (sequence - static_cast<unsigned>(reverseTunnelPortStart_)) %
          static_cast<unsigned>(portRangeSize);
      const int preferredPort =
          reverseTunnelPortStart_ + static_cast<int>(offset);

      // bindHost 已确保非通配（reverseTunnelAvailable 校验过）
      const std::string& bindHost = connectBackHost;

      int listenFd = -1;
      int connectBackPort = 0;
      listenFd = createTcpListener(bindHost, preferredPort, &connectBackPort);
      if (listenFd < 0) {
        lastReverseFailure = "listener_bind_failed";
        LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                 std::to_string(maxAttempts) +
                 " failed to bind callback listener for agent " + agentId +
                 " on port " + std::to_string(preferredPort));
        continue;
      }

      const std::string requestId = generateUUID();
      const std::string callbackToken = generateRandomHexToken(32);
      const std::string forwardNonce = generateRandomHexToken(16);
      if (callbackToken.empty() || forwardNonce.empty()) {
        lastReverseFailure = "secure_material_generation_failed";
        LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                 std::to_string(maxAttempts) +
                 " failed to generate secure callback material for agent " +
                 agentId + ", requestId=" + requestId);
        closeSocket(listenFd);
        continue;
      }

      nlohmann::json forwardReq;
      forwardReq["requestId"] = requestId;
      forwardReq["targetHost"] = "127.0.0.1";
      forwardReq["targetPort"] = targetPort;
      forwardReq["connectBackPort"] = connectBackPort;
      forwardReq["connectBackHost"] = connectBackHost;
      forwardReq["callbackToken"] = callbackToken;
      forwardReq["ts"] = std::chrono::duration_cast<std::chrono::seconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count();
      forwardReq["nonce"] = forwardNonce;

      std::string securePayload;
      if (!buildSecurePayload(forwardReq.dump(), agent->authToken,
                              securePayload)) {
        lastReverseFailure = "secure_payload_build_failed";
        LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                 std::to_string(maxAttempts) +
                 " failed to encrypt FORWARD_REQUEST for agent " + agentId +
                 ", requestId=" + requestId);
        closeSocket(listenFd);
        continue;
      }

      const AgentMessage request = AgentMessage::create(
          AgentMessageType::FORWARD_REQUEST, securePayload);
      if (!controlConn->sendMessage(request)) {
        lastReverseFailure = "send_forward_request_failed";
        LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                 std::to_string(maxAttempts) +
                 " failed to send FORWARD_REQUEST for agent " + agentId +
                 ", requestId=" + requestId +
                 ", callbackPort=" + std::to_string(connectBackPort));
        closeSocket(listenFd);
        continue;
      }

      // 在认证超时窗口内循环 accept：跳过/关闭 token 校验失败的连接，
      // 直到拿到合法回拨连接或超时，避免被抢占连接直接浪费一次尝试。
      const auto acceptDeadline =
          std::chrono::steady_clock::now() +
          std::chrono::milliseconds(reverseTunnelAcceptTimeoutMs_);
      int tunnelFd = -1;
      std::string tunnelPeerIp;

      while (tunnelFd < 0) {
        const auto now = std::chrono::steady_clock::now();
        const int remainingMs = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                acceptDeadline - now)
                .count());
        if (remainingMs <= 0) {
          lastReverseFailure = "accept_timeout";
          LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                   std::to_string(maxAttempts) + " timed out for agent " +
                   agentId + ", requestId=" + requestId + ", callbackPort=" +
                   std::to_string(connectBackPort) + ", timeoutMs=" +
                   std::to_string(reverseTunnelAcceptTimeoutMs_));
          break;
        }

        struct pollfd pfd{listenFd, POLLIN, 0};
        const int pollRet = poll(&pfd, 1, remainingMs);
        if (pollRet == 0) {
          lastReverseFailure = "accept_timeout";
          LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                   std::to_string(maxAttempts) + " timed out for agent " +
                   agentId + ", requestId=" + requestId + ", callbackPort=" +
                   std::to_string(connectBackPort) + ", timeoutMs=" +
                   std::to_string(reverseTunnelAcceptTimeoutMs_));
          break;
        }
        if (pollRet < 0) {
          if (errno == EINTR) {
            continue;
          }
          lastReverseFailure = "accept_poll_failed";
          LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                   std::to_string(maxAttempts) + " poll failed for agent " +
                   agentId + ", requestId=" + requestId +
                   ", callbackPort=" + std::to_string(connectBackPort) +
                   ", error=" + std::string(strerror(errno)));
          break;
        }
        if ((pfd.revents & POLLIN) == 0) {
          continue;
        }

        // 捕获对端地址，校验确实来自该 Agent 控制连接的对端 IP，
        // 防止攻击者抢连回调端口劫持隧道。
        struct sockaddr_storage tunnelPeer;
        socklen_t tunnelPeerLen = sizeof(tunnelPeer);
        memset(&tunnelPeer, 0, sizeof(tunnelPeer));
        int candidateFd =
            accept4(listenFd, reinterpret_cast<struct sockaddr*>(&tunnelPeer),
                    &tunnelPeerLen, SOCK_CLOEXEC);
        if (candidateFd < 0) {
          if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
          }
          lastReverseFailure = "accept_failed";
          LOG_WARN("Reverse tunnel attempt " + std::to_string(attempt) + "/" +
                   std::to_string(maxAttempts) + " accept failed for agent " +
                   agentId + ", requestId=" + requestId +
                   ", callbackPort=" + std::to_string(connectBackPort) +
                   ", error=" + std::string(strerror(errno)));
          break;
        }

        const std::string actualPeerIp = sockaddrToIp(
            reinterpret_cast<struct sockaddr*>(&tunnelPeer));
        setNonBlocking(candidateFd);
        if (!expectedPeerIp.empty() && !actualPeerIp.empty() &&
            actualPeerIp != expectedPeerIp) {
          LOG_WARN("Reverse tunnel peer IP mismatch for agent " + agentId +
                   ", requestId=" + requestId + ", callbackPeer=" +
                   actualPeerIp + ", controlPeer=" + expectedPeerIp +
                   "; falling back to callback token validation");
        }

        nlohmann::json callbackAuth;
        if (!receiveFramedJson(candidateFd, kCallbackAuthTimeoutMs,
                               callbackAuth)) {
          LOG_ERROR("Reverse tunnel rejected: missing callback auth frame "
                    "for agent " +
                    agentId + ", requestId=" + requestId);
          closeSocket(candidateFd);
          lastReverseFailure = "callback_auth_missing";
          continue;
        }

        const std::string authRequestId =
            trimString(callbackAuth.value("requestId", ""));
        const std::string authCallbackToken =
            trimString(callbackAuth.value("callbackToken", ""));
        if (!timingSafeEqual(authRequestId, requestId) ||
            !timingSafeEqual(authCallbackToken, callbackToken)) {
          LOG_ERROR("Reverse tunnel rejected: invalid callback auth for "
                    "agent " +
                    agentId + ", requestId=" + requestId);
          closeSocket(candidateFd);
          lastReverseFailure = "callback_auth_invalid";
          continue;
        }

        tunnelFd = candidateFd;
        tunnelPeerIp = actualPeerIp;
      }

      if (tunnelFd >= 0) {
        setTcpNoDelay(tunnelFd);
        closeSocket(listenFd);
        LOG_INFO("Reverse tunnel established for agent " + agentId +
                 ", requestId=" + requestId +
                 ", attempt=" + std::to_string(attempt) +
                 ", callbackPort=" + std::to_string(connectBackPort) +
                 ", targetPort=" + std::to_string(targetPort) +
                 ", peer=" + tunnelPeerIp);
        return tunnelFd;
      }

      closeSocket(listenFd);
    }

    if (!reverseTunnelEstablished && reverseTunnelAvailable) {
      LOG_WARN("Reverse tunnel exhausted for agent " + agentId +
               ", retries=" + std::to_string(maxAttempts) + ", lastFailure=" +
               lastReverseFailure + ", fallback=direct_connect");
    }
  }

  // 回退到直连模式（兼容无 NAT 场景）
  const std::string targetIp = agent->ipAddress;
  if (targetIp.empty()) {
    LOG_ERROR("Agent has no IP address for direct connect: " + agentId);
    return -1;
  }

  int sockFd = connectTcpWithTimeout(targetIp, targetPort, kConnectTimeoutMs);
  if (sockFd < 0) {
    LOG_ERROR("Failed to establish direct forward connection to " + agentId +
              " (" + targetIp + ":" + std::to_string(targetPort) + ")");
    return -1;
  }

  LOG_INFO("Direct forward connection established to agent " + agentId +
           " at " + targetIp + ":" + std::to_string(targetPort) +
           ", fd=" + std::to_string(sockFd));
  return sockFd;
}

int ClusterManager::onRead() {
  // 有新连接到来
  acceptConnection();
  return 0;
}

void ClusterManager::onError() {
  LOG_ERROR("ClusterManager error on listen socket");
}

void ClusterManager::onClose() {
  LOG_INFO("ClusterManager listen socket closed");
}

void ClusterManager::acceptConnection() {
  while (true) {
    struct sockaddr_storage clientAddr;
    socklen_t addrLen = sizeof(clientAddr);
    int clientFd =
        accept4(listenFd_, reinterpret_cast<struct sockaddr*>(&clientAddr),
                &addrLen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (clientFd < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno != EAGAIN && errno != EWOULDBLOCK) {
        LOG_ERROR("Accept failed: " + std::string(strerror(errno)));
      }
      break;
    }

    // 在 stop() 进行中时不再接纳新连接，避免出现“已入 pendingConnections_
    // 但 stop() 已清空映射 → 随后 addHandler 在已关闭 fd 上注册”的竞态。
    if (!running_) {
      closeSocket(clientFd);
      break;
    }

    // TLS 握手不在事件循环线程内阻塞执行：连接先进入“握手中”状态，
    // 由 AgentConnection::onRead/onWrite 通过非阻塞 handshake() 推进，
    // 超时连接由 checkAgentHealth 定期清理。
    std::unique_ptr<TlsTransport> tls;
    if (tlsCtx_) {
      tls = std::make_unique<TlsTransport>();
      if (!tls->setupServer(tlsCtx_.get(), clientFd)) {
        LOG_ERROR("Failed to setup TLS for incoming agent connection");
        closeSocket(clientFd);
        continue;
      }
    }

    // 创建 Agent 连接
    auto conn = std::make_shared<AgentConnection>(clientFd, this, std::move(tls));
    conn->initialize();

    // 先注册到事件循环，再入 pendingConnections_ 映射。
    // 这样 stop() 拿到 conn 时 conn 已经在事件循环里，close() 路径上的
    // removeHandler(fd) 不会作用在未注册的 fd 上。
    std::shared_ptr<IEventLoop> eventLoop;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      eventLoop = eventLoop_;
    }

    if (eventLoop != nullptr) {
      eventLoop->addHandler(
          clientFd, EventType::READ | EventType::ERROR | EventType::HUP, conn);
    }

    {
      std::lock_guard<std::mutex> lock(mutex_);
      // stop() 可能在此期间已清空映射并标记停止；若已停止则把刚注册的
      // 连接也清掉，保持一致性。
      if (!running_) {
        if (eventLoop != nullptr) {
          eventLoop->removeHandler(clientFd);
        }
        // conn 在此处出作用域后释放，触发 AgentConnection::close()
        continue;
      }
      pendingConnections_[clientFd] = conn;
      pendingSince_[clientFd] = std::chrono::steady_clock::now();
    }

    LOG_INFO("New agent connection accepted");
  }
}

void ClusterManager::removeConnectionByFd(int fd) {
  if (fd < 0) {
    return;
  }

  if (eventLoop_) {
    eventLoop_->removeHandler(fd);
  }

  std::lock_guard<std::mutex> lock(mutex_);
  pendingConnections_.erase(fd);
  pendingSince_.erase(fd);
  for (auto it = agentConnections_.begin(); it != agentConnections_.end();) {
    if (!it->second || it->second->getFd() == fd) {
      it = agentConnections_.erase(it);
    } else {
      ++it;
    }
  }
}

void ClusterManager::setConnectionWriteInterest(int fd, bool enabled) {
  if (!eventLoop_ || fd < 0) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    // 修改 epoll 订阅前校验 fd 仍属于活跃连接，避免并发 close 后
    // epoll 操作作用到已被系统复用的 fd 上。
    bool known = pendingConnections_.find(fd) != pendingConnections_.end();
    if (!known) {
      for (const auto& pair : agentConnections_) {
        if (pair.second && pair.second->getFd() == fd) {
          known = true;
          break;
        }
      }
    }
    if (!known) {
      return;
    }
  }

  EventType events = EventType::READ | EventType::ERROR | EventType::HUP;
  if (enabled) {
    events = events | EventType::WRITE;
  }
  eventLoop_->modifyHandler(fd, events);
}

bool ClusterManager::loadAgentTokens(const std::string& configPath) {
  std::unordered_map<std::string, AgentTokenConfig> loadedConfigs;
  std::unordered_map<std::string, std::string> loadedTokens;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    agentTokenFilePath_ = configPath;
  }

  std::ifstream file(configPath);
  if (!file.is_open()) {
    LOG_WARN("Failed to open agent tokens file: " + configPath);
    return false;
  }

  std::string line;
  AgentTokenConfig currentConfig;
  bool inAgentSection = false;

  while (std::getline(file, line)) {
    line = trimString(line);

    // 跳过空行和注释
    if (line.empty() || line[0] == '#') {
      continue;
    }

    // 检查是否是节开始 [agent:agent_id]
    if (line[0] == '[' && line[line.size() - 1] == ']') {
      // 保存上一个配置
      if (inAgentSection && currentConfig.isValid()) {
        loadedConfigs[currentConfig.agentId] = currentConfig;
        LOG_DEBUG("Loaded agent config: " + currentConfig.agentId +
                  " (IP: " + currentConfig.ipAddress + ")");
      }

      // 解析新节
      std::string section = line.substr(1, line.size() - 2);
      if (section.substr(0, 6) == "agent:") {
        inAgentSection = true;
        currentConfig = AgentTokenConfig();  // 重置
        currentConfig.agentId = section.substr(6);
      } else {
        inAgentSection = false;
      }
      continue;
    }

    // 在 agent 节内解析键值对
    if (inAgentSection) {
      size_t pos = line.find('=');
      if (pos == std::string::npos) continue;

      std::string key = trimString(line.substr(0, pos));
      std::string value = trimString(line.substr(pos + 1));

      if (key == "token") {
        currentConfig.token = value;
      } else if (key == "ip") {
        currentConfig.ipAddress = value;
      } else if (key == "hostname") {
        currentConfig.hostname = value;
      } else if (key == "service") {
        // 解析服务规格: name:type:port[:description]
        auto parts = splitString(value, ':');
        if (parts.size() >= 3) {
          ServiceInfo svc;
          svc.name = parts[0];
          svc.type = parts[1];
          const int parsedPort = safeStringToInt(parts[2], 22);
          // 校验端口范围；非法值回退到默认 SSH 端口而非放行 0
          svc.port = (parsedPort > 0 && parsedPort <= 65535) ? parsedPort : 22;
          if (parts.size() > 3) {
            svc.description = parts[3];
          }
          currentConfig.services.push_back(svc);
        }
      }
    } else {
      // 简单格式: agent_id = token
      size_t pos = line.find('=');
      if (pos != std::string::npos) {
        std::string agentId = trimString(line.substr(0, pos));
        std::string token = trimString(line.substr(pos + 1));
        if (!agentId.empty() && !token.empty()) {
          loadedTokens[agentId] = token;
        }
      }
    }
  }

  // 保存最后一个配置
  if (inAgentSection && currentConfig.isValid()) {
    loadedConfigs[currentConfig.agentId] = currentConfig;
  }

  size_t totalConfigs = 0;
  size_t totalSimple = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    agentConfigs_ = std::move(loadedConfigs);
    agentTokens_ = std::move(loadedTokens);
    totalConfigs = agentConfigs_.size();
    totalSimple = agentTokens_.size();
    // 记录加载的预配置（在锁内读取，避免数据竞争）
    for (const auto& pair : agentConfigs_) {
      LOG_INFO("  - " + pair.first + " -> " + pair.second.ipAddress);
    }
  }

  const size_t totalConfigsTotal = totalConfigs + totalSimple;
  LOG_INFO("Loaded " + std::to_string(totalConfigs) +
           " agent configs (with IP) and " + std::to_string(totalSimple) +
           " simple tokens, total: " + std::to_string(totalConfigsTotal));

  return true;
}

void ClusterManager::setAgentTokenFilePath(const std::string& path) {
  std::lock_guard<std::mutex> lock(mutex_);
  agentTokenFilePath_ = path;
}

void ClusterManager::upsertAgentToken(const std::string& agentId,
                                      const std::string& token) {
  if (agentId.empty() || token.empty()) {
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  const auto oldTokens = agentTokens_;
  agentTokens_[agentId] = token;
  if (!persistAgentTokensLocked()) {
    agentTokens_ = oldTokens;
  }
}

void ClusterManager::setSharedToken(const std::string& token) {
  std::lock_guard<std::mutex> lock(mutex_);
  sharedToken_ = token;
}

void ClusterManager::setAdminToken(const std::string& token) {
  std::lock_guard<std::mutex> lock(mutex_);
  adminToken_ = token;
  adminNonces_.clear();
}

std::string ClusterManager::getAdminToken() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return adminToken_;
}

bool ClusterManager::validateAndRememberAdminNonce(const std::string& nonce,
                                                   int ttlSeconds) {
  std::lock_guard<std::mutex> lock(mutex_);
  return validateAndRememberNonce(adminNonces_, nonce, ttlSeconds);
}

bool ClusterManager::validateAndRememberRegisterNonce(
    const std::string& agentId, const std::string& nonce, int ttlSeconds) {
  const std::string trimmedAgentId = trimString(agentId);
  if (trimmedAgentId.empty()) {
    return false;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  return validateAndRememberNonce(registerNonces_,
                                  trimmedAgentId + ":" + trimString(nonce),
                                  ttlSeconds);
}

void ClusterManager::checkAgentHealth() {
  std::vector<std::shared_ptr<AgentConnection>> connectionsToClose;
  {
    std::lock_guard<std::mutex> lock(mutex_);

    auto now = std::chrono::steady_clock::now();
    std::vector<std::string> toRemove;

    for (const auto& pair : agents_) {
      auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                         now - pair.second->lastHeartbeat)
                         .count();

      if (elapsed > 90) {  // 90秒超时
        LOG_WARN("Agent heartbeat timeout: " + pair.first);
        toRemove.push_back(pair.first);
      }
    }

    for (const auto& agentId : toRemove) {
      // 先清理 hostname 到 agentId 的映射
      auto it = agents_.find(agentId);
      if (it != agents_.end() && it->second) {
        if (it->second->controlFd >= 0) {
          pendingConnections_.erase(it->second->controlFd);
          pendingSince_.erase(it->second->controlFd);
        }
        hostnameToAgentId_.erase(it->second->hostname);
      }
      auto connIt = agentConnections_.find(agentId);
      if (connIt != agentConnections_.end() && connIt->second) {
        connectionsToClose.push_back(connIt->second);
      }
      agentConnections_.erase(agentId);
      agents_.erase(agentId);
      LOG_INFO("Agent removed due to timeout: " + agentId);
    }

    // 清理超时未完成 TLS 握手/注册的 pending 连接：
    // 握手中连接 10s 未完成视为异常，未注册连接 60s 未注册视为异常，
    // 防止慢速/停滞连接耗尽 fd（未认证 DoS 面）。
    std::vector<int> stalePendingFds;
    for (const auto& pair : pendingConnections_) {
      auto sinceIt = pendingSince_.find(pair.first);
      const auto since =
          (sinceIt != pendingSince_.end()) ? sinceIt->second : now;
      const auto ageSeconds = std::chrono::duration_cast<std::chrono::seconds>(
                                  now - since)
                                  .count();
      const bool handshaking =
          pair.second && pair.second->isTlsHandshaking();
      if ((handshaking && ageSeconds > kTlsHandshakeTimeoutSeconds) ||
          ageSeconds > kPendingRegisterTimeoutSeconds) {
        LOG_WARN(std::string("Closing stale pending connection, fd=") +
                 std::to_string(pair.first) +
                 ", handshaking=" + (handshaking ? "true" : "false") +
                 ", ageSeconds=" + std::to_string(ageSeconds));
        stalePendingFds.push_back(pair.first);
        if (pair.second) {
          connectionsToClose.push_back(pair.second);
        }
      }
    }
    for (const int fd : stalePendingFds) {
      pendingConnections_.erase(fd);
      pendingSince_.erase(fd);
    }
  }

  for (auto& conn : connectionsToClose) {
    if (conn) {
      conn->close();
    }
  }
}

// ============================================
// ClusterAgentClient 实现
// ============================================

ClusterAgentClient::ClusterAgentClient()
    : serverPort_(DEFAULT_CLUSTER_PORT),
      sockFd_(-1),
      heartbeatInterval_(30),
      connected_(false),
      running_(false) {}

ClusterAgentClient::~ClusterAgentClient() { stop(); }

void ClusterAgentClient::setTlsOptions(bool useTls, const std::string& caFile,
                                       const std::string& clientCertFile,
                                       const std::string& clientKeyFile) {
  useTls_ = useTls;
  tlsCaFile_ = caFile;
  tlsClientCertFile_ = clientCertFile;
  tlsClientKeyFile_ = clientKeyFile;
}

bool ClusterAgentClient::initialize(const std::string& serverAddr,
                                    int serverPort, const std::string& agentId,
                                    const std::string& authToken,
                                    const std::string& hostname,
                                    const std::string& localIp) {
  serverAddr_ = serverAddr;
  serverPort_ = serverPort;
  agentId_ = agentId;
  authToken_ = authToken;
  hostname_ = hostname.empty() ? agentId : hostname;
  localIp_ = localIp;

  return true;
}

bool ClusterAgentClient::registerToCluster(
    const std::vector<ServiceInfo>& services) {
  // 串行化注册：agent_main.cpp 主线程的健康检查重连可能与 workerLoop
  // 内部的重连并发执行，对 sockFd_/connected_ 产生数据竞争。
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  services_ = services;

  if (!connected_ && !connectToServer()) {
    return false;
  }

  // 获取本机 IP 地址
  std::string localIp;
  if (!localIp_.empty()) {
    // 使用手动指定的 IP
    localIp = localIp_;
    LOG_INFO("Using manually specified IP: " + localIp);
  } else {
    // 自动获取本机 IP
    localIp = getLocalIpAddress();
    if (localIp.empty()) {
      localIp = "127.0.0.1";
    }
    LOG_INFO("Using auto-detected IP: " + localIp);
  }

  using json = nlohmann::json;
  const std::string registerNonce = generateRandomHexToken(16);
  if (registerNonce.empty()) {
    LOG_ERROR("Failed to generate secure register nonce");
    return false;
  }
  json registerReq;
  registerReq["agentId"] = agentId_;
  registerReq["hostname"] = hostname_;
  registerReq["ipAddress"] = localIp;
  registerReq["authToken"] = authToken_;
  registerReq["ts"] = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  registerReq["nonce"] = registerNonce;
  registerReq["services"] = json::array();
  for (const auto& service : services) {
    json item;
    item["name"] = service.name;
    item["type"] = service.type;
    item["port"] = service.port;
    if (!service.description.empty()) {
      item["description"] = service.description;
    }
    registerReq["services"].push_back(std::move(item));
  }

  std::string saltHex;
  std::string ivHex;
  std::string ciphertextHex;
  std::string tagHex;
  if (!encryptWithTokenAesGcm(registerReq.dump(), authToken_, saltHex, ivHex,
                              ciphertextHex, tagHex)) {
    LOG_ERROR("Failed to encrypt register payload");
    return false;
  }

  json wireReq;
  wireReq["agentId"] = agentId_;
  wireReq["secure"] = {{"alg", "AES-256-GCM"},
                       {"salt", saltHex},
                       {"iv", ivHex},
                       {"ciphertext", ciphertextHex},
                       {"tag", tagHex}};
  const std::string payload = wireReq.dump();

  AgentMessage msg = AgentMessage::create(AgentMessageType::REGISTER, payload);

  if (!sendMessage(msg)) {
    return false;
  }

  AgentMessage response;
  if (!receiveMessage(response)) {
    LOG_ERROR("Failed to receive register response");
    disconnect();
    return false;
  }

  if (response.type != AgentMessageType::RESPONSE ||
      response.payload.empty()) {
    const std::string detail =
        response.payload.empty() ? std::string("malformed response")
                                 : response.payload;
    LOG_ERROR("Register rejected by cluster: " + detail);
    disconnect();
    return false;
  }

  std::string responsePayload;
  if (!decryptSecurePayload(response.payload, authToken_, responsePayload)) {
    LOG_ERROR("Register rejected by cluster: insecure or invalid response");
    disconnect();
    return false;
  }

  if (responsePayload.rfind("OK:", 0) != 0) {
    const std::string detail =
        responsePayload.empty() ? std::string("malformed response")
                                : responsePayload;
    LOG_ERROR("Register rejected by cluster: " + detail);
    disconnect();
    return false;
  }

  LOG_INFO("Registered to cluster");
  return true;
}

void ClusterAgentClient::start() {
  running_ = true;
  workerThread_ = std::thread(&ClusterAgentClient::workerLoop, this);
}

void ClusterAgentClient::stop() {
  running_ = false;

  if (workerThread_.joinable()) {
    workerThread_.join();
  }

  disconnect();
}

bool ClusterAgentClient::validateAndRememberServerNonce(const std::string& nonce,
                                                        int ttlSeconds) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  return validateAndRememberNonce(serverNonces_, nonce, ttlSeconds);
}

bool ClusterAgentClient::sendHeartbeat() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!connected_ || sockFd_ < 0) {
    return false;
  }

  AgentMessage msg = AgentMessage::create(AgentMessageType::HEARTBEAT, "");
  if (!sendMessage(msg)) {
    LOG_ERROR("Failed to send heartbeat");
    return false;
  }
  return true;
}

bool ClusterAgentClient::unregister() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (!connected_) {
    return false;
  }

  AgentMessage msg = AgentMessage::create(AgentMessageType::UNREGISTER, "");
  return sendMessage(msg);
}

void ClusterAgentClient::workerLoop() {
  int heartbeatCount = 0;
  auto nextHeartbeat = std::chrono::steady_clock::now();

  while (running_) {
    if (!connected_) {
      if (!registerToCluster(services_)) {
        for (int i = 0; i < 50 && running_; ++i) {
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        continue;
      }
      nextHeartbeat = std::chrono::steady_clock::now();
    }

    // 到点发送心跳
    const auto now = std::chrono::steady_clock::now();
    if (now >= nextHeartbeat) {
      if (!sendHeartbeat()) {
        LOG_WARN("Heartbeat failed, connection may be lost");
        disconnect();
        continue;
      }

      heartbeatCount++;
      if (heartbeatCount % 10 == 0) {
        LOG_INFO("Agent heartbeat OK (" + std::to_string(heartbeatCount) + ")");
      }

      nextHeartbeat =
          now + std::chrono::seconds(std::max(1, heartbeatInterval_));
    }

    // 轮询控制连接，接收服务端命令
    const auto nowForWait = std::chrono::steady_clock::now();
    auto waitDuration = std::chrono::duration_cast<std::chrono::milliseconds>(
        nextHeartbeat - nowForWait);
    if (waitDuration < std::chrono::milliseconds(50)) {
      waitDuration = std::chrono::milliseconds(50);
    } else if (waitDuration > std::chrono::milliseconds(500)) {
      waitDuration = std::chrono::milliseconds(500);
    }
    const int waitMs = static_cast<int>(waitDuration.count());

    // 在锁内快照 sockFd_；connected_ 为 true 时主线程不会重连，
    // 因此 poll/receive 期间 sockFd_ 不会被并发关闭。
    int pollFd = -1;
    {
      std::lock_guard<std::recursive_mutex> lock(mutex_);
      if (!connected_ || sockFd_ < 0) {
        continue;
      }
      pollFd = sockFd_;
    }

    struct pollfd pfd;
    pfd.fd = pollFd;
    pfd.events = POLLIN | POLLERR | POLLHUP;
    pfd.revents = 0;

    const int ret = poll(&pfd, 1, waitMs);
    if (ret < 0) {
      if (errno == EINTR) {
        continue;
      }
      LOG_ERROR("Poll error on control connection: " +
                std::string(strerror(errno)));
      disconnect();
      continue;
    }

    if (ret == 0) {
      continue;
    }

    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      LOG_WARN("Control connection closed by server");
      disconnect();
      continue;
    }

    if ((pfd.revents & POLLIN) != 0) {
      AgentMessage msg;
      if (!receiveMessage(msg)) {
        LOG_WARN("Failed to receive control message, reconnecting");
        disconnect();
        continue;
      }
      handleServerMessage(msg);
    }
  }
}

void ClusterAgentClient::handleServerMessage(const AgentMessage& msg) {
  switch (msg.type) {
    case AgentMessageType::FORWARD_REQUEST: {
      std::string decrypted;
      if (!decryptSecurePayload(msg.payload, authToken_, decrypted)) {
        LOG_WARN("Invalid secure FORWARD_REQUEST payload");
        disconnect();
        break;
      }
      handleForwardRequest(decrypted);
      break;
    }
    case AgentMessageType::RESPONSE:
    {
      std::string responsePayload;
      if (!decryptSecurePayload(msg.payload, authToken_, responsePayload)) {
        LOG_WARN("Invalid secure server response");
        disconnect();
        break;
      }

      if (responsePayload.rfind("ERR:", 0) == 0) {
        LOG_WARN("Received server error response: " + responsePayload);
        disconnect();
      } else {
        LOG_DEBUG("Received server response: " + responsePayload);
      }
      break;
    }
    default:
      LOG_DEBUG("Ignoring unsupported server message type: " +
                std::to_string(static_cast<int>(msg.type)));
      break;
  }
}

void ClusterAgentClient::handleForwardRequest(const std::string& payload) {
  using json = nlohmann::json;

  json req;
  try {
    req = json::parse(payload);
  } catch (const std::exception&) {
    LOG_WARN("Invalid forward request payload: not a valid JSON object");
    return;
  }

  if (!req.is_object()) {
    LOG_WARN("Invalid forward request payload: expected JSON object");
    return;
  }

  const std::string requestId = trimString(req.value("requestId", ""));
  std::string targetHost = trimString(req.value("targetHost", ""));
  if (targetHost.empty()) {
    targetHost = "127.0.0.1";
  }
  const std::string connectBackHost =
      trimString(req.value("connectBackHost", ""));
  const int targetPort = req.value("targetPort", 22);
  const int connectBackPort = req.value("connectBackPort", 0);
  const std::string callbackToken = trimString(req.value("callbackToken", ""));
  const int64_t requestTs = req.value("ts", static_cast<int64_t>(0));
  const std::string nonce = trimString(req.value("nonce", ""));

  if (targetPort <= 0 || targetPort > 65535 || connectBackPort <= 0 ||
      connectBackPort > 65535) {
    LOG_WARN("Invalid forward request payload: " + payload);
    return;
  }

  if (!validateTimestampWindow(requestTs)) {
    LOG_WARN("Invalid forward request payload: expired request");
    return;
  }

  if (!validateAndRememberServerNonce(nonce, kSecureNonceTtlSeconds)) {
    LOG_WARN("Invalid forward request payload: replay detected");
    return;
  }

  if (callbackToken.empty()) {
    LOG_WARN("Invalid forward request payload: missing callback token");
    return;
  }

  if (!isLoopbackTargetHost(targetHost)) {
    LOG_WARN("Invalid forward request payload: non-loopback targetHost " +
             targetHost);
    return;
  }

  const std::string requestLabel =
      requestId.empty() ? generateUUID() : requestId;
  const std::string callbackHost =
      connectBackHost.empty() ? serverAddr_ : connectBackHost;

  submitForwardTask([requestLabel, callbackHost, connectBackPort, targetHost,
                     targetPort, callbackToken]() {
    int targetFd =
        connectTcpWithTimeout(targetHost, targetPort, kConnectTimeoutMs);
    if (targetFd < 0) {
      LOG_ERROR("Forward request " + requestLabel +
                " failed: cannot connect target " + targetHost + ":" +
                std::to_string(targetPort));
      return;
    }

    int tunnelFd =
        connectTcpWithTimeout(callbackHost, connectBackPort, kConnectTimeoutMs);
    if (tunnelFd < 0) {
      LOG_ERROR("Forward request " + requestLabel +
                " failed: cannot connect back to server " + callbackHost + ":" +
                std::to_string(connectBackPort));
      closeSocket(targetFd);
      return;
    }

    nlohmann::json callbackAuth;
    callbackAuth["requestId"] = requestLabel;
    callbackAuth["callbackToken"] = callbackToken;
    if (!sendFramedJson(tunnelFd, callbackAuth, kCallbackAuthTimeoutMs)) {
      LOG_ERROR("Forward request " + requestLabel +
                " failed: cannot send callback auth frame");
      closeSocket(tunnelFd);
      closeSocket(targetFd);
      return;
    }

    setTcpNoDelay(targetFd);
    setTcpNoDelay(tunnelFd);
    LOG_INFO("Forward request " + requestLabel + " established: server " +
             callbackHost + ":" + std::to_string(connectBackPort) +
             " <-> target " + targetHost + ":" + std::to_string(targetPort));

    bridgeSocketPair(tunnelFd, targetFd);

    closeSocket(tunnelFd);
    closeSocket(targetFd);
    LOG_INFO("Forward request " + requestLabel + " closed");
  });
}

bool ClusterAgentClient::connectToServer() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (connected_ && sockFd_ >= 0) {
    return true;
  }

  if (tls_) {
    tls_->shutdown();
    tls_.reset();
  }
  if (sockFd_ >= 0) {
    closeSocket(sockFd_);
  }

  sockFd_ = connectTcpWithTimeout(serverAddr_, serverPort_, kConnectTimeoutMs);
  if (sockFd_ < 0) {
    LOG_ERROR("Failed to connect to server: " + serverAddr_ + ":" +
              std::to_string(serverPort_));
    return false;
  }

  setTcpNoDelay(sockFd_);

  if (useTls_) {
    // TLS 使用非阻塞 fd，配合 poll 完成握手与后续读写
    setNonBlocking(sockFd_);

    auto ctx = createClientTlsContext(tlsCaFile_, tlsClientCertFile_,
                                      tlsClientKeyFile_);
    if (!ctx) {
      LOG_ERROR("Failed to create TLS context for cluster connection");
      closeSocket(sockFd_);
      sockFd_ = -1;
      return false;
    }

    // 传入服务器地址启用证书主机名校验（支持 IP SAN）与 SNI
    tls_ = std::make_unique<TlsTransport>();
    if (!tls_->setupClient(ctx.get(), sockFd_, serverAddr_)) {
      LOG_ERROR("Failed to setup TLS for cluster connection");
      tls_.reset();
      closeSocket(sockFd_);
      sockFd_ = -1;
      return false;
    }

    // 客户端 fd 为阻塞模式，使用阻塞握手
    if (!tls_->handshake(kConnectTimeoutMs)) {
      LOG_ERROR("TLS handshake with cluster server failed");
      tls_->shutdown();
      tls_.reset();
      closeSocket(sockFd_);
      sockFd_ = -1;
      return false;
    }

    // 将上下文所有权转移给 TlsTransport 不再可行，因此保持 ctx 生命周期
    // 由 tls_ 持有：这里通过把 ctx 保存到 tls_ 中实现。
    // 为简化，setupClient 已使用 SSL_new，之后 SSL 对象不再依赖 ctx，
    // 但 SSL_CTX 释放必须在 SSL 释放之前。因此 ctx 离开作用域会被释放，
    // 而 SSL 对象独立。OpenSSL 中 SSL_new 会拷贝必要参数，后续不依赖 ctx。
  }

  connected_ = true;
  LOG_INFO("Connected to server: " + serverAddr_ + ":" +
           std::to_string(serverPort_) +
           (useTls_ ? " (TLS)" : " (plaintext)"));
  return true;
}

void ClusterAgentClient::disconnect() {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  if (tls_) {
    tls_->shutdown();
    tls_.reset();
  }
  closeSocket(sockFd_);
  sockFd_ = -1;
  connected_ = false;
}

bool ClusterAgentClient::sendMessage(const AgentMessage& msg) {
  std::lock_guard<std::recursive_mutex> lock(mutex_);
  auto data = msg.serialize();

  if (tls_) {
    if (!tls_->writeAll(data.data(), static_cast<int>(data.size()),
                        kSendTimeoutMs)) {
      LOG_ERROR("Failed to send TLS message");
      connected_ = false;
      return false;
    }
    return true;
  }

  if (!sendAllWithTimeout(sockFd_, data.data(), data.size(), kSendTimeoutMs)) {
    LOG_ERROR("Failed to send message");
    connected_ = false;
    return false;
  }

  return true;
}

bool ClusterAgentClient::receiveMessage(AgentMessage& msg) {
  // 与 sendMessage/registerToCluster 共用递归锁：worker 线程与主线程
  // 重连路径不得并发 recv 同一 socket/SSL 对象。锁在整个读消息期间
  // 持有，保证读到的是完整的一条消息。
  std::lock_guard<std::recursive_mutex> lock(mutex_);

  if (!connected_ || sockFd_ < 0) {
    return false;
  }

  // 读取消息头部（9 字节: magic + type + length）
  uint8_t header[9];

  if (tls_) {
    if (!tls_->readAll(header, sizeof(header), 5000)) {
      LOG_WARN("Failed to receive TLS message header");
      connected_ = false;
      return false;
    }
  } else {
    struct pollfd pfd;
    pfd.fd = sockFd_;
    pfd.events = POLLIN;

    ssize_t totalRead = 0;
    while (totalRead < 9) {
      int ret = poll(&pfd, 1, 5000);
      if (ret <= 0) {
        if (ret == 0) {
          LOG_WARN("Timeout waiting for message header");
        } else {
          LOG_ERROR("Poll error: " + std::string(strerror(errno)));
        }
        return false;
      }

      ssize_t n = recv(sockFd_, header + totalRead, 9 - totalRead, 0);
      if (n > 0) {
        totalRead += n;
        continue;
      }
      if (n == 0) {
        LOG_WARN("Connection closed by server");
        connected_ = false;
        return false;
      }
      // EINTR/EAGAIN 不是断连：回到 poll 继续等待
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      LOG_ERROR("Recv error: " + std::string(strerror(errno)));
      connected_ = false;
      return false;
    }
  }

  // 解析头部
  msg.magic = (static_cast<uint32_t>(header[0]) << 24) |
              (static_cast<uint32_t>(header[1]) << 16) |
              (static_cast<uint32_t>(header[2]) << 8) |
              static_cast<uint32_t>(header[3]);

  // 验证 magic number
  if (msg.magic != MAGIC_NUMBER) {
    LOG_ERROR("Invalid magic number in message: 0x" +
              std::to_string(msg.magic));
    return false;
  }

  // 解析消息类型和长度
  msg.type = static_cast<AgentMessageType>(header[4]);
  msg.length = (static_cast<uint32_t>(header[5]) << 24) |
               (static_cast<uint32_t>(header[6]) << 16) |
               (static_cast<uint32_t>(header[7]) << 8) |
               static_cast<uint32_t>(header[8]);

  // 检查消息长度是否合理（最大 10MB）
  if (msg.length > 10 * 1024 * 1024) {
    LOG_ERROR("Message too large: " + std::to_string(msg.length) + " bytes");
    return false;
  }

  // 读取 payload
  if (msg.length > 0) {
    msg.payload.resize(msg.length);

    if (tls_) {
      if (!tls_->readAll(msg.payload.data(), static_cast<int>(msg.length),
                         5000)) {
        LOG_WARN("Failed to receive TLS message payload");
        connected_ = false;
        return false;
      }
    } else {
      struct pollfd pfd;
      pfd.fd = sockFd_;
      pfd.events = POLLIN;

      ssize_t totalRead = 0;
      while (totalRead < static_cast<ssize_t>(msg.length)) {
        int ret = poll(&pfd, 1, 5000);
        if (ret <= 0) {
          LOG_WARN("Timeout waiting for message payload");
          return false;
        }

        ssize_t n =
            recv(sockFd_, &msg.payload[totalRead], msg.length - totalRead, 0);
        if (n > 0) {
          totalRead += n;
          continue;
        }
        if (n == 0) {
          LOG_WARN("Connection closed by server during payload read");
          connected_ = false;
          return false;
        }
        // EINTR/EAGAIN 不是断连：回到 poll 继续等待
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
          continue;
        }
        LOG_ERROR("Recv error during payload: " +
                  std::string(strerror(errno)));
        connected_ = false;
        return false;
      }
    }
  }

  return true;
}

std::string ClusterAgentClient::getLocalIpAddress() const {
  // 方法1: 尝试通过主机名获取（使用线程安全的 getaddrinfo）
  char hostname[256];
  if (gethostname(hostname, sizeof(hostname)) == 0) {
    struct addrinfo hints;
    struct addrinfo* result = nullptr;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(hostname, nullptr, &hints, &result) == 0 && result != nullptr) {
      struct sockaddr_in* addr = (struct sockaddr_in*)result->ai_addr;
      char ipStr[INET_ADDRSTRLEN];
      if (inet_ntop(AF_INET, &addr->sin_addr, ipStr, sizeof(ipStr)) != nullptr) {
        freeaddrinfo(result);
        if (std::string(ipStr) != "127.0.0.1") {
          return ipStr;
        }
      } else {
        freeaddrinfo(result);
      }
    }
  }

  // 方法2: 尝试获取与服务器通信的本地 socket 地址
  if (sockFd_ >= 0) {
    struct sockaddr_in localAddr;
    socklen_t addrLen = sizeof(localAddr);
    if (getsockname(sockFd_, (struct sockaddr*)&localAddr, &addrLen) == 0) {
      char ipStr[INET_ADDRSTRLEN];
      if (inet_ntop(AF_INET, &localAddr.sin_addr, ipStr, sizeof(ipStr)) != nullptr) {
        if (std::string(ipStr) != "127.0.0.1") {
          return ipStr;
        }
      }
    }
  }

  // 不再通过连接外网地址（如 8.8.8.8）探测本地 IP，避免在隔离网络中泄露信息。
  // 如果都失败，返回空字符串
  return "";
}

}  // namespace sshjump
