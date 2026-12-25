/**
 * @file ssh_server.cpp
 * @brief SSH 服务器实现 - 使用 libssh
 *
 * 支持多种接入方式:
 * 1. 直接指定目标: ssh admin@jump.example.com web-server-01
 * 2. 环境变量: JUMP_TARGET=web-server-01 ssh admin@jump.example.com
 * 3. 交互式菜单: ssh admin@jump.example.com
 */

#include "ssh_server.h"
#include <dirent.h>

#include <poll.h>
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <iomanip>

#include "config_manager.h"
#include "interactive_session.h"

namespace sshjump {

namespace {

constexpr long kServerHandshakeTimeoutSeconds = 5;
// 认证阶段整体超时（秒）：防止客户端连接后不认证，长期占用接入名额
constexpr long kAuthPhaseTimeoutSeconds = 60;
// 认证后等待通道/会话请求的整体超时（秒）
constexpr long kSessionRequestTimeoutSeconds = 60;
int resolveAuthMethodsMask(const std::string& rawMethods) {
  int mask = 0;
  for (const auto& tokenRaw : splitString(rawMethods, ',')) {
    std::string token = trimString(tokenRaw);
    std::transform(token.begin(), token.end(), token.begin(), ::tolower);
    if (token == "password") {
      mask |= SSH_AUTH_METHOD_PASSWORD;
    } else if (token == "publickey" || token == "public_key") {
      mask |= SSH_AUTH_METHOD_PUBLICKEY;
    } else if (!token.empty()) {
      LOG_WARN("Unsupported SSH auth method ignored: " + token);
    }
  }

  // 安全兜底：至少保留公钥认证
  if (mask == 0) {
    mask = SSH_AUTH_METHOD_PUBLICKEY;
  }
  return mask;
}

}  // namespace

// ============================================
// ConnectionRateLimiter 实现
// ============================================

ConnectionRateLimiter::ConnectionRateLimiter(int maxConnectionsPerMinute)
    : maxConnectionsPerMinute_(std::max(0, maxConnectionsPerMinute)) {}

void ConnectionRateLimiter::setMaxConnectionsPerMinute(int maxConnectionsPerMinute) {
  std::lock_guard<std::mutex> lock(mutex_);
  maxConnectionsPerMinute_ = std::max(0, maxConnectionsPerMinute);
}

bool ConnectionRateLimiter::checkAndRecord(const std::string& clientIp) {
  std::lock_guard<std::mutex> lock(mutex_);

  // <=0 表示关闭限流
  if (maxConnectionsPerMinute_ <= 0) {
    return true;
  }

  auto now = std::chrono::steady_clock::now();
  auto& times = connections_[clientIp];

  // 移除一分钟前的记录
  auto oneMinuteAgo = now - std::chrono::seconds(60);
  times.erase(std::remove_if(times.begin(), times.end(),
                             [&oneMinuteAgo](const std::chrono::steady_clock::time_point& tp) {
                               return tp < oneMinuteAgo;
                             }),
              times.end());

  // 检查是否超过限制
  if (static_cast<int>(times.size()) >= maxConnectionsPerMinute_) {
    LOG_WARN("Rate limit exceeded for IP: " + clientIp +
             " (limit=" + std::to_string(maxConnectionsPerMinute_) + "/min)");
    return false;
  }

  // 记录本次连接
  times.push_back(now);
  return true;
}

void ConnectionRateLimiter::cleanup() {
  std::lock_guard<std::mutex> lock(mutex_);

  auto oneMinuteAgo = std::chrono::steady_clock::now() - std::chrono::seconds(60);
  for (auto it = connections_.begin(); it != connections_.end();) {
    auto& times = it->second;
    times.erase(std::remove_if(times.begin(), times.end(),
                               [&oneMinuteAgo](const std::chrono::steady_clock::time_point& tp) {
                                 return tp < oneMinuteAgo;
                               }),
                times.end());
    if (times.empty()) {
      it = connections_.erase(it);
    } else {
      ++it;
    }
  }
}

// ============================================
// AuthFailureTracker 实现
// ============================================

void AuthFailureTracker::recordFailure(const std::string& clientIp) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto& info = failures_[clientIp];
  info.count++;

  if (info.count >= MAX_FAILURES) {
    info.blockedUntil =
        std::chrono::steady_clock::now() + std::chrono::seconds(BLOCK_DURATION_SECONDS);
    LOG_WARN("IP " + clientIp + " blocked for " + std::to_string(BLOCK_DURATION_SECONDS) +
             " seconds due to " + std::to_string(info.count) + " failed auth attempts");
  }
}

bool AuthFailureTracker::isBlocked(const std::string& clientIp) {
  std::lock_guard<std::mutex> lock(mutex_);

  auto it = failures_.find(clientIp);
  if (it == failures_.end()) {
    return false;
  }

  const auto& info = it->second;
  if (info.count < MAX_FAILURES) {
    return false;
  }

  // 检查是否仍在封禁期内
  if (std::chrono::steady_clock::now() < info.blockedUntil) {
    return true;
  }

  // 封禁期已过，重置计数
  failures_.erase(it);
  return false;
}

void AuthFailureTracker::cleanup() {
  std::lock_guard<std::mutex> lock(mutex_);

  auto now = std::chrono::steady_clock::now();
  for (auto it = failures_.begin(); it != failures_.end();) {
    const auto& info = it->second;
    // 移除封禁期已过且无近期失败的记录
    if (info.count >= MAX_FAILURES && now >= info.blockedUntil) {
      it = failures_.erase(it);
    } else {
      ++it;
    }
  }
}

// ============================================
// ConnectionPool 实现
// ============================================

ConnectionPool::ConnectionPool(size_t maxSize) : maxSize_(maxSize) {}

ConnectionPool::~ConnectionPool() { closeAll(); }

bool ConnectionPool::addConnection(const std::string& id,
                                   const std::shared_ptr<SSHConnection>& conn) {
  std::unique_lock<std::mutex> lock(mutex_);

  // 检查是否超过最大连接数
  if (connections_.size() >= maxSize_) {
    LOG_WARN("Connection pool full, rejecting new connection");
    return false;
  }

  connections_[id] = conn;
  LOG_INFO("Connection added to pool, id=" + id + ", total=" + std::to_string(connections_.size()));
  return true;
}

std::shared_ptr<SSHConnection> ConnectionPool::getConnection(const std::string& id) {
  std::unique_lock<std::mutex> lock(mutex_);

  auto it = connections_.find(id);
  if (it != connections_.end()) {
    return it->second.lock();
  }

  return nullptr;
}

void ConnectionPool::removeConnection(const std::string& id) {
  std::unique_lock<std::mutex> lock(mutex_);
  connections_.erase(id);
  LOG_DEBUG("Connection removed from pool, id=" + id);
}

size_t ConnectionPool::size() const {
  std::unique_lock<std::mutex> lock(mutex_);
  return connections_.size();
}

void ConnectionPool::closeAll() {
  std::vector<std::shared_ptr<SSHConnection>> conns;

  {
    std::unique_lock<std::mutex> lock(mutex_);
    for (auto& pair : connections_) {
      auto conn = pair.second.lock();
      if (conn) {
        conns.push_back(std::move(conn));
      }
    }
    connections_.clear();
  }

  for (auto& conn : conns) {
    conn->requestClose();
  }
}

// ============================================
// SSHConnection 实现
// ============================================

SSHConnection::SSHConnection(ssh_session session, SSHServer* server, std::string ip)
    : server_(server), clientIp_(std::move(ip)), connId_(generateUUID()), session_(session) {}

SSHConnection::~SSHConnection() {
  interactive_.reset();
  if (channel_ != nullptr) {
    ssh_channel_close(channel_);
    ssh_channel_free(channel_);
  }
  ssh_disconnect(session_);
  ssh_free(session_);
  server_->getConnectionPool()->removeConnection(connId_);
}

void SSHConnection::activity(size_t bytes) {
  activity_ = Clock::now();
  if (bytes != 0) server_->addBytes(bytes);
}

bool SSHConnection::advance(Interest& io) {
  if (closing_) return false;
  if (!initialized_) {
    initialized_ = true;
    deadline_ = Clock::now() + std::chrono::seconds(kServerHandshakeTimeoutSeconds);
    serverCallbacks_.userdata = this;
    serverCallbacks_.auth_password_function = &SSHConnection::onAuthPassword;
    serverCallbacks_.auth_pubkey_function = &SSHConnection::onAuthPublickey;
    ssh_callbacks_init(&serverCallbacks_);
    if (ssh_set_server_callbacks(session_, &serverCallbacks_) != SSH_OK) return false;
    ssh_set_message_callback(session_, &SSHConnection::onMessage, this);
    ssh_set_auth_methods(session_, resolveAuthMethodsMask(server_->settings().authMethods));
    ssh_set_blocking(session_, 0);
  }
  if (!interactive_ && Clock::now() >= deadline_) return false;
  if (!handshakeComplete_) {
    // Serialize cold-start libssh provider initialization. Never hold this
    // lock across SSH_AGAIN, a poll, or an established session's I/O.
    static std::mutex coldStart;
    static std::atomic<bool> initialized{false};
    std::unique_lock<std::mutex> guard(coldStart, std::defer_lock);
    if (!initialized.load(std::memory_order_acquire)) guard.lock();
    int rc = ssh_handle_key_exchange(session_);
    if (rc == SSH_ERROR) return false;
    if (rc == SSH_OK) {
      if (guard.owns_lock()) initialized.store(true, std::memory_order_release);
      handshakeComplete_ = true;
      deadline_ = Clock::now() + std::chrono::seconds(kAuthPhaseTimeoutSeconds);
    }
  }
  if (handshakeComplete_ && !interactive_) {
    const bool wasAuthenticated = authenticated_;
    if (ssh_execute_message_callbacks(session_) != SSH_OK || ssh_is_connected(session_) == 0) {
      return false;
    }
    if (!wasAuthenticated && authenticated_) {
      deadline_ = Clock::now() + std::chrono::seconds(kSessionRequestTimeoutSeconds);
    }
    if (authenticated_ && interactiveSessionRequested_ && channel_ != nullptr) {
      activity();
      interactive_ = std::make_unique<InteractiveSession>(*this, *server_, rawCommand_);
    }
  }
  bool wantRead = true;
  if (interactive_) {
    if (!interactive_->advance(io, wantRead)) return false;
    if (!readyReported_) {
      readyReported_ = true;
      server_->observeReady(
          std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - accepted_).count());
    }
    deadline_ = activity_ + std::chrono::seconds(server_->settings().idleTimeout);
    if (Clock::now() >= deadline_) {
      LOG_INFO("SSH idle timeout, id=" + connId_);
      return false;
    }
  }
  io.deadline = std::min(io.deadline, deadline_);
  uint32_t events = wantRead ? EPOLLIN : 0U;
  if ((ssh_get_poll_flags(session_) & SSH_WRITE_PENDING) != 0) events |= EPOLLOUT;
  io.watch(ssh_get_fd(session_), events);
  return true;
}

int SSHConnection::onAuthPassword(ssh_session session, const char* user, const char* password,
                                  void* userdata) {
  (void)session;
  auto* self = static_cast<SSHConnection*>(userdata);
  if (self == nullptr) {
    return SSH_AUTH_DENIED;
  }
  return self->handleAuthPassword(user, password);
}

int SSHConnection::onAuthPublickey(ssh_session session, const char* user, ssh_key pubkey,
                                   char signatureState, void* userdata) {
  (void)session;
  auto* self = static_cast<SSHConnection*>(userdata);
  if (self == nullptr) {
    return SSH_AUTH_DENIED;
  }
  return self->handleAuthPublickey(user, pubkey, signatureState);
}

int SSHConnection::onMessage(ssh_session session, ssh_message message, void* userdata) {
  (void)session;
  auto* self = static_cast<SSHConnection*>(userdata);
  if (self == nullptr || message == nullptr) {
    return 1;
  }
  return self->handleMessage(message);
}

int SSHConnection::handleAuthPassword(const char* user, const char* password) {
  if (user == nullptr || password == nullptr) {
    return SSH_AUTH_DENIED;
  }

  auto& configManager = ConfigManager::getInstance();
  if (configManager.verifyUserPassword(user, password)) {
    username_ = user;
    authenticated_ = true;
    LOG_INFO("Password authentication successful, user=" + username_);
    return SSH_AUTH_SUCCESS;
  }

  if (server_ != nullptr && !clientIp_.empty()) {
    server_->recordAuthFailure(clientIp_);
  }
  LOG_WARN("Password authentication failed for user=" + std::string(user) + " from " + clientIp_);
  return SSH_AUTH_DENIED;
}

int SSHConnection::handleAuthPublickey(const char* user, ssh_key clientPubKey,
                                       char signatureState) {
  if (user == nullptr || clientPubKey == nullptr) {
    if (server_ != nullptr && !clientIp_.empty()) {
      server_->recordAuthFailure(clientIp_);
    }
    return SSH_AUTH_DENIED;
  }

  auto& configManager = ConfigManager::getInstance();
  if (!configManager.userExists(user)) {
    if (server_ != nullptr && !clientIp_.empty()) {
      server_->recordAuthFailure(clientIp_);
    }
    LOG_WARN("Public key authentication failed: user not found: " + std::string(user));
    return SSH_AUTH_DENIED;
  }

  if (signatureState != SSH_PUBLICKEY_STATE_NONE && signatureState != SSH_PUBLICKEY_STATE_VALID) {
    if (server_ != nullptr && !clientIp_.empty()) {
      server_->recordAuthFailure(clientIp_);
    }
    LOG_WARN("Public key authentication failed: invalid signature state for user=" +
             std::string(user));
    return SSH_AUTH_DENIED;
  }

  unsigned char* hash = nullptr;
  size_t hashLen = 0;
  int rc = ssh_get_publickey_hash(clientPubKey, SSH_PUBLICKEY_HASH_SHA256, &hash, &hashLen);
  if (rc != SSH_OK || hash == nullptr || hashLen == 0) {
    if (server_ != nullptr && !clientIp_.empty()) {
      server_->recordAuthFailure(clientIp_);
    }
    LOG_WARN(
        "Public key authentication failed: unable to get public key hash for "
        "user=" +
        std::string(user));
    return SSH_AUTH_DENIED;
  }

  std::stringstream ss;
  for (size_t i = 0; i < hashLen; i++) {
    ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
  }
  std::string keyFingerprint = ss.str();
  ssh_clean_pubkey_hash(&hash);

  if (!configManager.verifyUserPublicKey(user, keyFingerprint)) {
    if (server_ != nullptr && !clientIp_.empty()) {
      server_->recordAuthFailure(clientIp_);
    }
    LOG_WARN("Public key authentication failed: fingerprint mismatch for user=" +
             std::string(user));
    return SSH_AUTH_DENIED;
  }

  if (signatureState == SSH_PUBLICKEY_STATE_VALID) {
    username_ = user;
    authenticated_ = true;
    LOG_INFO("Public key authentication successful, user=" + username_);
  }
  return SSH_AUTH_SUCCESS;
}

int SSHConnection::handleMessage(ssh_message message) {
  updateActivity();

  const int msgType = ssh_message_type(message);
  const int msgSubtype = ssh_message_subtype(message);
  switch (msgType) {
    case SSH_REQUEST_CHANNEL_OPEN:
      if (msgSubtype == SSH_CHANNEL_SESSION) {
        handleChannelOpen(message);
        return 0;
      }
      return 1;
    case SSH_REQUEST_CHANNEL:
      handleChannelRequest(message);
      return 0;
    default:
      return 1;
  }
}

void SSHConnection::handleChannelOpen(ssh_message message) {
  if (!authenticated_) {
    LOG_WARN("Channel open rejected: not authenticated, id=" + connId_);
    ssh_message_reply_default(message);
    return;
  }

  if (channel_ != nullptr) {
    ssh_message_reply_default(message);
    return;
  }
  channel_ = ssh_message_channel_request_open_reply_accept(message);
  if (channel_ == nullptr) return;
  ssh_channel_set_blocking(channel_, 0);
  channelCallbacks_.userdata = this;
  channelCallbacks_.channel_pty_request_function = [](ssh_session, ssh_channel, const char* term,
                                                      int w, int h, int, int, void* opaque) {
    auto& t = static_cast<SSHConnection*>(opaque)->terminal_;
    if (term != nullptr && *term != '\0' && strlen(term) <= 128) t.name = term;
    t.requested = true;
    t.resize(w, h);
    LOG_DEBUG("PTY request user=" + static_cast<SSHConnection*>(opaque)->username_ +
              " cols=" + std::to_string(t.cols) + " rows=" + std::to_string(t.rows));
    return 0;
  };
  channelCallbacks_.channel_pty_window_change_function = [](ssh_session, ssh_channel, int w, int h,
                                                            int, int, void* opaque) {
    auto& connection = *static_cast<SSHConnection*>(opaque);
    connection.terminal_.resize(w, h);
    LOG_DEBUG("PTY resize user=" + connection.username_ + " cols=" + std::to_string(w) +
              " rows=" + std::to_string(h));
    return 0;
  };
  ssh_callbacks_init(&channelCallbacks_);
  if (ssh_set_channel_callbacks(channel_, &channelCallbacks_) != SSH_OK) closing_ = true;
}

void SSHConnection::handleChannelRequest(ssh_message message) {
  if (channel_ == nullptr || interactiveSessionRequested_) {
    ssh_message_reply_default(message);
    return;
  }

  int subtype = ssh_message_subtype(message);

  switch (subtype) {
    case SSH_CHANNEL_REQUEST_PTY: {
      // PTY 请求
      ssh_message_channel_request_reply_success(message);
      break;
    }

    case SSH_CHANNEL_REQUEST_SHELL: {
      // Shell 请求
      ssh_message_channel_request_reply_success(message);
      interactiveSessionRequested_ = true;
      break;
    }

    case SSH_CHANNEL_REQUEST_EXEC: {
      // Exec 请求 - 获取命令
      const char* cmd = ssh_message_channel_request_command(message);
      if (cmd != nullptr) {
        rawCommand_ = cmd;
        ssh_message_channel_request_reply_success(message);
        interactiveSessionRequested_ = true;
      } else {
        ssh_message_reply_default(message);
      }
      break;
    }

    default:
      ssh_message_reply_default(message);
      break;
  }
}

void SSHServer::observeReady(int64_t micros) {
  std::lock_guard<std::mutex> guard(metricsLock_);
  if (latencies_.size() == 4096) latencies_.pop_front();
  latencies_.push_back(micros);
}

void SSHServer::reportMetrics() {
  rateLimiter_.cleanup();
  authFailureTracker_.cleanup();
  std::deque<int64_t> samples;
  {
    std::lock_guard<std::mutex> guard(metricsLock_);
    samples.swap(latencies_);
  }
  std::sort(samples.begin(), samples.end());
  auto quantile = [&](size_t p) {
    return samples.empty() ? 0 : samples[(samples.size() * p + 99) / 100 - 1];
  };
  size_t pages = 0;
  size_t resident = 0;
  std::ifstream("/proc/self/statm") >> pages >> resident;
  const auto now = std::chrono::steady_clock::now();
  const auto seconds = std::chrono::duration<double>(now - lastReport_).count();
  lastReport_ = now;
  auto count = [](const char* path) {
    size_t n = 0;
    if (DIR* dir = opendir(path)) {
      while (auto* entry = readdir(dir)) {
        if (entry->d_name[0] != '.') ++n;
      }
      closedir(dir);
    }
    return n;
  };
  auto fds = count("/proc/self/fd");
  std::ostringstream out;
  out << "SSH metrics active=" << reactor_.active() << " pending=" << reactor_.pending()
      << " setup_pending=" << threadPool_->queueSize() << " rejected_total=" << rejected_.load()
      << " queue_expired_total=" << reactor_.expired() << " ready_samples=" << samples.size()
      << " ready_us_p95=" << quantile(95) << " ready_us_p99=" << quantile(99)
      << " bytes_per_sec=" << static_cast<double>(bytes_.exchange(0)) / std::max(0.001, seconds)
      << " threads=" << count("/proc/self/task") << " open_fds=" << (fds != 0 ? fds - 1 : 0)
      << " rss_bytes=" << resident * sysconf(_SC_PAGESIZE);
  LOG_INFO(out.str());
}

SSHServer::SSHServer() : sshbind_(nullptr), port_(DEFAULT_SSH_PORT), running_(false) {}

SSHServer::~SSHServer() { stop(); }

bool SSHServer::initialize(const std::string& listenAddr, int port, const std::string& hostKeyPath,
                           std::shared_ptr<IEventLoop> eventLoop) {
  listenAddr_ = listenAddr;
  port_ = port;
  hostKeyPath_ = hostKeyPath;
  eventLoop_ = std::move(eventLoop);

  // 创建 ssh_bind
  sshbind_ = ssh_bind_new();
  if (sshbind_ == nullptr) {
    LOG_ERROR("Failed to create ssh_bind");
    return false;
  }

  // 设置监听地址和端口
  if (ssh_bind_options_set(sshbind_, SSH_BIND_OPTIONS_BINDADDR, listenAddr.c_str()) != 0) {
    LOG_ERROR("Failed to set bind address: " + listenAddr);
    ssh_bind_free(sshbind_);
    sshbind_ = nullptr;
    return false;
  }
  if (ssh_bind_options_set(sshbind_, SSH_BIND_OPTIONS_BINDPORT_STR, std::to_string(port).c_str()) !=
      0) {
    LOG_ERROR("Failed to set bind port: " + std::to_string(port));
    ssh_bind_free(sshbind_);
    sshbind_ = nullptr;
    return false;
  }

  // 设置主机密钥（RSA）
  if (!hostKeyPath.empty()) {
    if (ssh_bind_options_set(sshbind_, SSH_BIND_OPTIONS_RSAKEY, hostKeyPath.c_str()) != 0) {
      LOG_ERROR("Failed to set RSA host key: " + hostKeyPath);
      ssh_bind_free(sshbind_);
      sshbind_ = nullptr;
      return false;
    }

    // 也尝试设置 ECDSA 密钥（如果存在）
    std::string ecdsaKeyPath = hostKeyPath + "_ecdsa";
    struct stat st;
    if (stat(ecdsaKeyPath.c_str(), &st) == 0) {
      if (ssh_bind_options_set(sshbind_, SSH_BIND_OPTIONS_ECDSAKEY, ecdsaKeyPath.c_str()) != 0) {
        LOG_WARN("Failed to set ECDSA host key: " + ecdsaKeyPath);
      }
    }
  }

  // 收敛主机密钥算法：禁用基于 SHA-1 的 ssh-rsa（OpenSSH 8.8+ 默认禁用）
  if (ssh_bind_options_set(sshbind_, SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS,
                           "rsa-sha2-512,rsa-sha2-256,"
                           "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
                           "ssh-ed25519") != 0) {
    LOG_WARN("Failed to restrict host key algorithms, using libssh defaults");
  }

  // 开始监听
  if (ssh_bind_listen(sshbind_) < 0) {
    LOG_ERROR("Failed to bind/listen: " + std::string(ssh_get_error(sshbind_)));
    ssh_bind_free(sshbind_);
    sshbind_ = nullptr;
    return false;
  }

  // 创建连接池
  connPool_ = std::make_shared<ConnectionPool>(maxConnections_);

  // 创建线程池
  const auto config = ConfigManager::getInstance().getServerConfig();
  settings_ = config.ssh;
  if (!reactor_.start(settings_.ioThreads, settings_.queueCapacity, settings_.queueTimeoutMs)) {
    return false;
  }
  threadPool_ =
      std::make_shared<ThreadPool>(config.cluster.forwardTaskThreads, settings_.queueCapacity);
  threadPool_->start();

  LOG_INFO("SSHServer initialized on " + listenAddr + ":" + std::to_string(port));
  return true;
}

bool SSHServer::start() {
  if (sshbind_ == nullptr) {
    LOG_ERROR("Server not initialized");
    return false;
  }

  running_ = true;

  // 启动接受连接的线程
  acceptThread_ = std::thread(&SSHServer::acceptLoop, this);

  LOG_INFO("SSHServer started");
  return true;
}

void SSHServer::stop() {
  running_ = false;

  // 通过 shutdown 打断阻塞中的 ssh_bind_accept；
  // 不直接 close 监听 fd：fd 生命周期由 ssh_bind_free 统一管理，
  // 手动 close 既不能可靠唤醒 accept，还会导致 ssh_bind_free double-close/fd 复用。
  if (sshbind_ != nullptr) {
    socket_t fd = ssh_bind_get_fd(sshbind_);
    if (fd != -1) {
      shutdown(fd, SHUT_RDWR);
    }
  }

  // 等待 accept 线程退出，避免对象销毁后后台线程继续访问 this。
  if (acceptThread_.joinable()) {
    acceptThread_.join();
  }

  if (connPool_) {
    connPool_->closeAll();
  }

  reactor_.stop();
  if (threadPool_) {
    threadPool_->stop(false);
  }

  if (sshbind_ != nullptr) {
    ssh_bind_free(sshbind_);
    sshbind_ = nullptr;
  }

  LOG_INFO("SSHServer stopped");
}

void SSHServer::run() {
  // 主循环保持运行
  while (running_) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
}

void SSHServer::acceptLoop() {
  while (running_) {
    // 创建新的会话
    ssh_session session = ssh_new();
    if (session == nullptr) {
      LOG_ERROR("Failed to create ssh session");
      continue;
    }

    // 接受连接
    int rc = ssh_bind_accept(sshbind_, session);
    if (rc == SSH_ERROR) {
      if (running_) {
        LOG_ERROR("Failed to accept connection: " + std::string(ssh_get_error(sshbind_)));
      }
      ssh_free(session);
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      continue;
    }

    // 获取客户端地址
    struct sockaddr_storage clientAddr;
    socklen_t addrLen = sizeof(clientAddr);
    socket_t fd = ssh_get_fd(session);
    std::string clientIpStr = "unknown";
    memset(&clientAddr, 0, sizeof(clientAddr));
    if (fd != -1 &&
        getpeername(fd, reinterpret_cast<struct sockaddr*>(&clientAddr), &addrLen) == 0) {
      char clientIp[INET6_ADDRSTRLEN] = {0};
      const void* addrPtr = nullptr;
      int family = AF_UNSPEC;
      if (clientAddr.ss_family == AF_INET) {
        family = AF_INET;
        addrPtr = &reinterpret_cast<struct sockaddr_in*>(&clientAddr)->sin_addr;
      } else if (clientAddr.ss_family == AF_INET6) {
        family = AF_INET6;
        addrPtr = &reinterpret_cast<struct sockaddr_in6*>(&clientAddr)->sin6_addr;
      }

      if (addrPtr != nullptr && inet_ntop(family, addrPtr, clientIp, sizeof(clientIp)) != nullptr) {
        clientIpStr = clientIp;
      }
    }

    // 检查是否被封禁
    if (authFailureTracker_.isBlocked(clientIpStr)) {
      LOG_WARN("Connection rejected from blocked IP: " + clientIpStr);
      ssh_disconnect(session);
      ssh_free(session);
      continue;
    }

    // 检查速率限制
    if (!rateLimiter_.checkAndRecord(clientIpStr)) {
      LOG_WARN("Connection rejected due to rate limiting: " + clientIpStr);
      ssh_disconnect(session);
      ssh_free(session);
      continue;
    }

    // Reserve once before queueing. The task owns the session and its slot
    // through admission, handshake, menu and forwarding, including expiry.
    auto conn = std::make_shared<SSHConnection>(session, this, clientIpStr);
    if (!connPool_->addConnection(conn->getId(), conn)) {
      ++rejected_;
      continue;
    }
    if (!reactor_.submit([owned = std::move(conn)](Interest& io) { return owned->advance(io); })) {
      ++rejected_;
    }
  }
}

bool SSHServer::authenticateUser(const std::string& username, const std::string& password) {
  auto& configManager = ConfigManager::getInstance();
  return configManager.verifyUserPassword(username, password);
}

bool SSHServer::checkUserPublicKey(const std::string& username, const std::string& publicKey) {
  auto& configManager = ConfigManager::getInstance();
  return configManager.verifyUserPublicKey(username, publicKey);
}

}  // namespace sshjump
