/**
 * @file agent_client.cpp
 * @brief Agent 客户端实现（ClusterAgentClient：注册/心跳/workerLoop/FORWARD_REQUEST 处理）
 */

#include "cluster_manager.h"

#include "cluster_internal.h"
#include "forward_executor.h"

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

namespace {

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

}  // namespace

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
  // 主线程完成首次注册后，仅 workerLoop 负责重连。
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

bool ClusterAgentClient::start(size_t threads, int idle, size_t capacity, int queueMs) {
  if (workerThread_.joinable()) return false;
  forward_ = std::make_unique<ForwardExecutor>(threads, idle, capacity, queueMs);
  if (!forward_->start()) return false;
  running_ = true;
  workerThread_ = std::thread(&ClusterAgentClient::workerLoop, this);
  return true;
}

void ClusterAgentClient::stop() {
  running_ = false;

  if (workerThread_.joinable()) {
    workerThread_.join();
    unregister();
    forward_.reset();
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
  int retryTicks = 10;
  auto nextHeartbeat = std::chrono::steady_clock::now();

  while (running_) {
    if (!connected_) {
      if (!registerToCluster(services_)) {
        for (int i = 0; i < retryTicks && running_; ++i) {
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        retryTicks = std::min(300, retryTicks * 2);
        continue;
      }
      retryTicks = 10;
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

  if (!forward_->submit([executor = forward_.get(), requestLabel, callbackHost, connectBackPort, targetHost,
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

    if (!executor->bridge(tunnelFd, targetFd))
      LOG_WARN("Relay admission failed: " + requestLabel);
  })) {
    LOG_WARN("Forward queue full: " + requestLabel);
  }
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
