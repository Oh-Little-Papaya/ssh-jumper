/**
 * @file cluster_forward.cpp
 * @brief 集群转发共享实现（转发任务执行、socket 桥接、TCP 连接、AgentMessage 编解码、转发运行时选项）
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
#include "forward_executor.h"
#include "io_reactor.h"

#ifdef SSHJUMP_USE_FOLLY
#include <folly/executors/CPUThreadPoolExecutor.h>
#endif

namespace sshjump {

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

namespace {
using Clock = Interest::Clock;

// A full buffer disables reads on its source. Both directions can progress
// independently, even after one peer has shut down its write side.
struct Relay {
  int fd[2];
  struct Buffer {
    char data[16384];
    size_t begin = 0, end = 0;
    bool eof = false;
  } buffers[2];
  int idle;
  Clock::time_point last = Clock::now();

  Relay(int left, int right, int seconds) : fd{left, right}, idle(seconds) {}
  ~Relay() {
    closeSocket(fd[0]);
    closeSocket(fd[1]);
  }
  bool advance(Interest& io) {
    uint32_t mask[2] = {};
    for (int i = 0; i < 2; ++i) {
      auto& buf = buffers[i];
      if (buf.eof) continue;
      if (buf.begin == buf.end) {
        auto n = recv(fd[i], buf.data, sizeof(buf.data), MSG_DONTWAIT);
        if (n == 0) {
          buf.eof = true;
          shutdown(fd[1 - i], SHUT_WR);
          continue;
        }
        if (n > 0) {
          buf.begin = 0;
          buf.end = static_cast<size_t>(n);
          last = Clock::now();
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
          return false;
        }
      }
      if (buf.begin != buf.end) {
        auto n = send(fd[1 - i], buf.data + buf.begin, buf.end - buf.begin,
                      MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
          buf.begin += n;
          last = Clock::now();
        } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
          return false;
        }
      }
      if (buf.begin == buf.end) mask[i] |= EPOLLIN;
      else mask[1 - i] |= EPOLLOUT;
    }
    io.watch(fd[0], mask[0]);
    io.watch(fd[1], mask[1]);
    io.deadline = last + std::chrono::seconds(idle);
    return !io.watches.empty() && Clock::now() < io.deadline;
  }
};
}  // namespace

struct ForwardExecutor::Impl {
  size_t threads, capacity;
  int idle, queueMs;
  IoReactor io;
  std::atomic<bool> stopping{false};
  std::atomic<size_t> outstanding{0};
#ifdef SSHJUMP_USE_FOLLY
  std::unique_ptr<folly::CPUThreadPoolExecutor> pool;
#else
  std::unique_ptr<ThreadPool> pool;
#endif
  Impl(size_t n, int seconds, size_t cap, int ms)
      : threads(n), capacity(cap), idle(seconds), queueMs(ms) {}
};

ForwardExecutor::ForwardExecutor(size_t n, int idle, size_t cap, int ms)
    : impl_(std::make_unique<Impl>(n, idle, cap, ms)) {}

bool ForwardExecutor::start() {
  auto& s = *impl_;
  if (s.pool || s.idle <= 0 || !s.threads || s.threads > 256 ||
      !s.io.start(std::min<size_t>(4, s.threads), s.capacity, s.queueMs)) return false;
#ifdef SSHJUMP_USE_FOLLY
  s.pool = std::make_unique<folly::CPUThreadPoolExecutor>(s.threads);
#else
  s.pool = std::make_unique<ThreadPool>(s.threads, s.capacity);
  s.pool->start();
#endif
  LOG_INFO("Agent forward threads=" + std::to_string(s.threads) +
           " idle_seconds=" + std::to_string(s.idle) +
           " queue_capacity=" + std::to_string(s.capacity) +
           " queue_timeout_ms=" + std::to_string(s.queueMs));
  return true;
}

ForwardExecutor::~ForwardExecutor() {
  auto& s = *impl_;
  s.stopping = true;
  if (s.pool) {
#ifdef SSHJUMP_USE_FOLLY
    s.pool->join();
#else
    s.pool->stop(false);
#endif
  }
  s.io.stop();
}

bool ForwardExecutor::submit(std::function<void()> work) {
  auto& s = *impl_;
  if (!s.pool || !work || s.stopping) return false;
  if (++s.outstanding > s.capacity) {
    --s.outstanding;
    return false;
  }
  const auto until = Clock::now() + std::chrono::milliseconds(s.queueMs);
  auto execute = [&s, until, work = std::move(work)] {
    --s.outstanding;
    if (s.stopping) return;
    if (Clock::now() < until) work();
    else LOG_WARN("Forward task expired before dial");
  };
#ifdef SSHJUMP_USE_FOLLY
  s.pool->add(std::move(execute));
#else
  if (!s.pool->submit(std::move(execute))) {
    --s.outstanding;
    return false;
  }
#endif
  return true;
}

bool ForwardExecutor::bridge(int left, int right) {
  auto& s = *impl_;
  auto relay = std::make_shared<Relay>(left, right, s.idle);
  return !s.stopping && s.io.submit([relay](Interest& io) { return relay->advance(io); });
}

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
// 转发运行时选项（ClusterManager 成员实现）
// ============================================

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

  LOG_INFO("Forward runtime options updated: threads=" +
           std::to_string(forwardTaskThreads_) +
           ", bridgeIdleTimeoutSeconds=" +
           std::to_string(bridgeIdleTimeoutSeconds_));
}

std::tuple<int, int> ClusterManager::getForwardRuntimeOptions() const {
  return std::make_tuple(forwardTaskThreads_, bridgeIdleTimeoutSeconds_);
}

}  // namespace sshjump
