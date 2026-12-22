/**
 * @file cluster_manager.cpp
 * @brief 集群管理器实现（服务端：ClusterManager 与 AgentConnection）
 */

#include "cluster_manager.h"

#include "cluster_internal.h"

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

constexpr int kDefaultTunnelAcceptTimeoutMs = 7000;
constexpr int kDefaultReverseTunnelPortStart = 38000;
constexpr int kDefaultReverseTunnelPortEnd = 38199;
constexpr int kDefaultReverseTunnelRetries = 3;

constexpr int kTlsHandshakeTimeoutSeconds = 10;
constexpr int kPendingRegisterTimeoutSeconds = 60;
// 控制消息均为 KB 级 JSON;1MB 上限用于限制慢速攻击导致的读缓冲内存放大
constexpr uint32_t kMaxAgentMessageSize = 1024 * 1024;

bool isWildcardAddress(const std::string& address) {
  return address.empty() || address == "0.0.0.0" || address == "::";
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

}  // namespace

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

    try {
      handleMessage(msg);
    } catch (const nlohmann::json::exception&) {
      sendResponse(false, "Invalid control message");
    }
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
    if (agentIdHint.empty() || decryptedAgentId != agentIdHint) {
      LOG_WARN("Decrypted agentId (" + decryptedAgentId +
               ") does not match hint (" + agentIdHint + "), rejecting");
      sendResponse(false, "Unauthorized");
      return;
    }
    if (registerJson.value("authToken", "").empty()) {
      registerJson["authToken"] = tokenUsed;
    } else if (!timingSafeEqual(registerJson.value("authToken", ""), tokenUsed)) {
      sendResponse(false, "Unauthorized");
      return;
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
  if (info.controlFd >= 0 && agentId_.empty() && manager_->registerAgent(info, info.controlFd)) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (fd_ < 0) {
        manager_->unregisterAgentByConnection(info.agentId, info.controlFd);
        return;
      }
      agentId_ = info.agentId;
    }
    LOG_INFO("Agent registered: " + agentId_ + " (" + info.hostname +
             "), services: " + std::to_string(info.services.size()));
    sendSecureResponse(true, "Registered successfully", responseToken);
  } else {
    LOG_WARN("Agent registration failed: " + info.agentId);
    sendSecureResponse(false, "Registration failed", responseToken);
  }
}

void AgentConnection::handleHeartbeat(const std::string& /*payload*/) {
  const int fd = fd_.load();
  if (fd < 0 || agentId_.empty() || !manager_ || !manager_->updateHeartbeat(agentId_, fd)) {
    sendResponse(false, "Not registered");
    return;
  }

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
  if (int fd = fd_.load(); fd >= 0 && !agentId_.empty() && manager_) {
    manager_->unregisterAgentByConnection(agentId_, fd);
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

  if (op == "approve_session") {
    const auto user = trimString(req.value("username", ""));
    const auto id = trimString(req.value("agentId", ""));
    const bool granted = ConfigManager::getInstance().grantApproval(user, id);
    sendResponse(granted, granted ? "Approved once for 5 minutes" : "Cannot approve session");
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
    // The event-loop owner assigns the ID once. Late callbacks see a closed fd.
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
  std::unique_lock<std::mutex> lock(mutex_);
  if (info.agentId.empty() || info.authToken.empty()) return false;

  // 查找预配置
  auto configIt = agentConfigs_.find(info.agentId);
  auto tokenIt = agentTokens_.find(info.agentId);

  // 验证 token
  bool tokenValid = false;
  std::string effectiveIp = info.ipAddress;
  std::string effectiveHostname = info.hostname;
  std::vector<ServiceInfo> effectiveServices = info.services;

  if (configIt == agentConfigs_.end() && tokenIt == agentTokens_.end() &&
      !sharedToken_.empty() && timingSafeEqual(info.authToken, sharedToken_)) {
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

  std::shared_ptr<AgentConnection> replaced;
  auto prior = agentConnections_.find(info.agentId);
  if (prior != agentConnections_.end() && prior->second->getFd() != controlFd) {
    replaced = std::move(prior->second);
    agentConnections_.erase(prior);
  }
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

  lock.unlock();
  if (replaced) replaced->close();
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

  // An explicit UNREGISTER may still have a response in flight. Keep the
  // socket tracked until close() removes its event handler. Otherwise the
  // event loop can outlive the manager and call a dangling owner on teardown.
  auto connection = agentConnections_.find(agentId);
  if (connection != agentConnections_.end()) {
    const int fd = connection->second->getFd();
    if (fd >= 0) {
      pendingConnections_[fd] = connection->second;
      pendingSince_[fd] = std::chrono::steady_clock::now();
    }
    agentConnections_.erase(connection);
  }
  it->second->isOnline = false;
  hostnameToAgentId_.erase(it->second->hostname);
  agents_.erase(it);
  LOG_INFO("Agent unregistered: " + agentId);
}

bool ClusterManager::updateHeartbeat(const std::string& agentId, int controlFd) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = agents_.find(agentId);
  if (it != agents_.end() && (controlFd < 0 || it->second->controlFd == controlFd)) {
    it->second->lastHeartbeat = std::chrono::steady_clock::now();
    it->second->consecutiveFailures = 0;
    return true;
  }
  return false;
}

std::shared_ptr<AgentInfo> ClusterManager::getAgent(
    const std::string& agentId) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = agents_.find(agentId);
  if (it != agents_.end()) {
    return std::make_shared<AgentInfo>(*it->second);
  }

  return nullptr;
}

std::shared_ptr<AgentInfo> ClusterManager::findAgentByHostname(
    const std::string& hostname) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = hostnameToAgentId_.find(hostname);
  if (it != hostnameToAgentId_.end()) {
    auto agent = agents_.find(it->second);
    if (agent != agents_.end()) return std::make_shared<AgentInfo>(*agent->second);
  }

  return nullptr;
}

std::vector<std::shared_ptr<AgentInfo>> ClusterManager::getAllAgents() {
  std::lock_guard<std::mutex> lock(mutex_);

  std::vector<std::shared_ptr<AgentInfo>> result;
  result.reserve(agents_.size());
  for (const auto& pair : agents_) {
    result.push_back(std::make_shared<AgentInfo>(*pair.second));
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

  return !agentId.empty() && !sharedToken_.empty() && timingSafeEqual(sharedToken_, token);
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
    if (configIt != agentConfigs_.end()) {
      return tryDecrypt(configIt->second.token);
    }

    auto simpleIt = agentTokens_.find(agentIdHint);
    if (simpleIt != agentTokens_.end()) {
      return tryDecrypt(simpleIt->second);
    }
  }

  if (!agentIdHint.empty() && tryDecrypt(sharedToken_)) {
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
                                               int targetPort,
                                               const std::string& expectedHost,
                                               const std::atomic<bool>* cancelled) {
  std::shared_ptr<AgentInfo> agent;
  std::shared_ptr<AgentConnection> controlConn;

  {
    std::lock_guard<std::mutex> lock(mutex_);

    auto it = agents_.find(agentId);
    if (it == agents_.end() || !it->second->isOnline) {
      LOG_ERROR("Agent not found or offline: " + agentId);
      return -1;
    }

    agent = std::make_shared<AgentInfo>(*it->second);
    if (!expectedHost.empty()) {
      int sshPort = 22;
      for (const auto& service : agent->services) {
        if (service.type == "ssh") {
          sshPort = service.port;
          break;
        }
      }
      if (agent->hostname != expectedHost || sshPort != targetPort) return -1;
    }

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
      if (cancelled && *cancelled) return -1;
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
        if (cancelled && *cancelled) {
          closeSocket(listenFd);
          return -1;
        }
        const int pollRet = poll(&pfd, 1, cancelled ? std::min(100, remainingMs) : remainingMs);
        if (pollRet == 0 && cancelled) continue;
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
  if (cancelled && *cancelled) return -1;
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
  auto saveSection = [&] {
    if (!inAgentSection) return true;
    return currentConfig.isValid() && !loadedTokens.count(currentConfig.agentId) &&
           loadedConfigs.emplace(currentConfig.agentId, currentConfig).second;
  };

  while (std::getline(file, line)) {
    line = trimString(line);

    // 跳过空行和注释
    if (line.empty() || line[0] == '#') {
      continue;
    }

    // 检查是否是节开始 [agent:agent_id]
    if (line[0] == '[' && line[line.size() - 1] == ']') {
      // 保存上一个配置
      if (!saveSection()) return false;

      // 解析新节
      std::string section = line.substr(1, line.size() - 2);
      if (section.substr(0, 6) == "agent:") {
        inAgentSection = true;
        currentConfig = AgentTokenConfig();  // 重置
        currentConfig.agentId = trimString(section.substr(6));
      } else {
        return false;
      }
      continue;
    }

    // 在 agent 节内解析键值对
    if (inAgentSection) {
      size_t pos = line.find('=');
      if (pos == std::string::npos) return false;

      std::string key = trimString(line.substr(0, pos));
      std::string value = trimString(line.substr(pos + 1));

      if (key == "token") {
        if (!currentConfig.token.empty() || value.empty()) return false;
        currentConfig.token = value;
      } else if (key == "ip") {
        currentConfig.ipAddress = value;
      } else if (key == "hostname") {
        currentConfig.hostname = value;
      } else if (key == "service") {
        // 解析服务规格: name:type:port[:description]
        auto parts = splitString(value, ':');
        if (parts.size() < 3) return false;
        {
          ServiceInfo svc;
          svc.name = parts[0];
          svc.type = parts[1];
          svc.port = safeStringToInt(parts[2], 0);
          if (svc.port < 1 || svc.port > 65535) return false;
          if (parts.size() > 3) {
            svc.description = parts[3];
          }
          currentConfig.services.push_back(svc);
        }
      } else {
        return false;
      }
    } else {
      // 简单格式: agent_id = token
      size_t pos = line.find('=');
      if (pos == std::string::npos) return false;
      const auto id = trimString(line.substr(0, pos));
      const auto secret = trimString(line.substr(pos + 1));
      if (id.empty() || secret.empty() || !loadedTokens.emplace(id, secret).second) return false;
    }
  }

  if (file.bad() || !saveSection()) return false;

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

}  // namespace sshjump
