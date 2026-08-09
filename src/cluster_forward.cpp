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

#ifdef SSHJUMP_USE_FOLLY
#include <folly/executors/CPUThreadPoolExecutor.h>
#endif

namespace sshjump {

namespace {

constexpr int kBridgePollIntervalMs = 1000;
std::atomic<int> gForwardTaskThreads{kDefaultForwardTaskThreads};
std::atomic<int> gBridgeIdleTimeoutSeconds{kDefaultBridgeIdleTimeoutSeconds};

}  // namespace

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

}  // namespace sshjump
