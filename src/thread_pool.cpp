#include "thread_pool.h"

#include <folly/executors/CPUThreadPoolExecutor.h>

namespace sshjump {

ThreadPool::ThreadPool(size_t numThreads, size_t capacity)
    : numThreads_(numThreads), capacity_(capacity) {}

ThreadPool::~ThreadPool() {
    stop();
}

void ThreadPool::start() {
    std::lock_guard<std::mutex> lifecycle(lifecycle_);
    std::lock_guard<std::mutex> lock(admission_);
    if (executor_ || !numThreads_ || !capacity_) return;
    cancel_ = false;
    executor_ = std::make_unique<folly::CPUThreadPoolExecutor>(numThreads_);
}

void ThreadPool::stop(bool drain) {
    std::lock_guard<std::mutex> lifecycle(lifecycle_);
    std::unique_ptr<folly::CPUThreadPoolExecutor> executor;
    {
        std::lock_guard<std::mutex> lock(admission_);
        if (!executor_) return;
        cancel_ = !drain;
        executor = std::move(executor_);
    }
    // A running task can still try to submit work. Never join under admission_.
    executor->join();
}

bool ThreadPool::submit(std::function<void()> task, Deadline deadline) {
    std::lock_guard<std::mutex> lock(admission_);
    if (!executor_ || !task || pending_ >= capacity_) return false;
    ++pending_;
    executor_->add([this, task = std::move(task), deadline] {
        --pending_;
        if (cancel_) return;
        if (deadline != Deadline::max() && std::chrono::steady_clock::now() >= deadline) {
            LOG_WARN("Forward task expired before dial");
            return;
        }
        task();
    });
    return true;
}

size_t ThreadPool::queueSize() const {
    return cancel_ ? 0 : pending_.load();
}

} // namespace sshjump
