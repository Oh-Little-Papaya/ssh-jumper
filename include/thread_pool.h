#ifndef SSH_JUMP_THREAD_POOL_H
#define SSH_JUMP_THREAD_POOL_H

#include "common.h"

namespace folly {
class CPUThreadPoolExecutor;
}

namespace sshjump {

// Folly handles scheduling. Capacity counts waiting tasks, excluding active dials.
class ThreadPool : public NonCopyable {
public:
    using Deadline = std::chrono::steady_clock::time_point;

    explicit ThreadPool(size_t numThreads = DEFAULT_THREAD_POOL_SIZE, size_t capacity = 256);
    ~ThreadPool();

    void start();
    // Always wait for active tasks. With drain=false, discard work still queued.
    void stop(bool drain = true);
    bool submit(std::function<void()> task, Deadline deadline = Deadline::max());
    size_t queueSize() const;

private:
    const size_t numThreads_;
    const size_t capacity_;
    std::mutex lifecycle_;
    std::mutex admission_;
    std::unique_ptr<folly::CPUThreadPoolExecutor> executor_;
    std::atomic<size_t> pending_{0};
    std::atomic<bool> cancel_{false};
};

} // namespace sshjump

#endif // SSH_JUMP_THREAD_POOL_H
