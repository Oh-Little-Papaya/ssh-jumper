/**
 * @file cluster_internal.h
 * @brief 集群模块内部共享的常量与辅助函数（服务端/Agent/转发共用）
 * @note 仅供 src/ 下集群相关实现文件包含，不属于公共 API；
 *       函数定义均为 inline，行为与原 cluster_manager.cpp 匿名命名空间版本一致。
 */

#ifndef SSH_JUMP_CLUSTER_INTERNAL_H
#define SSH_JUMP_CLUSTER_INTERNAL_H

#include <openssl/rand.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "common.h"

namespace sshjump {

constexpr int kConnectTimeoutMs = 5000;
constexpr int kDefaultForwardTaskThreads = 4;
constexpr int kDefaultBridgeIdleTimeoutSeconds = 300;
constexpr int kSendTimeoutMs = 5000;
constexpr int kSecureMessageClockSkewSeconds = 300;
constexpr int kSecureNonceTtlSeconds = 600;
constexpr int kCallbackAuthTimeoutMs = 3000;
constexpr uint32_t kMaxCallbackAuthFrameSize = 4096;

inline bool isLoopbackTargetHost(const std::string& host) {
  if (host == "::1" || host == "localhost" || host == "localhost.localdomain") {
    return true;
  }
  // 拒绝整个 127.0.0.0/8 回环段
  if (host.size() >= 4 && host.substr(0, 4) == "127.") {
    return true;
  }
  return false;
}

inline std::string generateRandomHexToken(size_t numBytes) {
  if (numBytes == 0) {
    return "";
  }

  std::vector<uint8_t> bytes(numBytes, 0);
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
    return "";
  }
  return bytesToHex(bytes.data(), bytes.size());
}

inline bool sendAllWithTimeout(int fd, const uint8_t* data, size_t len,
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

inline bool validateTimestampWindow(int64_t timestampSeconds) {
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

inline bool validateAndRememberNonce(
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

// 转发共享函数（定义于 cluster_forward.cpp）
int connectTcpWithTimeout(const std::string& host, int port, int timeoutMs);
void bridgeSocketPair(int leftFd, int rightFd);
void submitForwardTask(std::function<void()> task);

}  // namespace sshjump

#endif  // SSH_JUMP_CLUSTER_INTERNAL_H
