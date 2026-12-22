/**
 * @file thread_pool.cpp
 * @brief 线程池实现
 */

#include "thread_pool.h"

namespace sshjump {

ThreadPool::ThreadPool(size_t numThreads, size_t capacity)
    : numThreads_(numThreads), capacity_(capacity)
    , running_(false) {
}

ThreadPool::~ThreadPool() {
    stop();
}

void ThreadPool::start() {
    running_ = true;
    
    for (size_t i = 0; i < numThreads_; i++) {
        workers_.emplace_back(&ThreadPool::workerLoop, this);
    }
    
    LOG_INFO("Thread pool started with " + std::to_string(numThreads_) + " threads");
}

void ThreadPool::stop(bool drain) {
    std::queue<std::function<void()>> dropped;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        running_ = false;
        if (!drain) tasks_.swap(dropped);
    }
    
    cv_.notify_all();
    
    for (auto& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    
    workers_.clear();
    
    LOG_INFO("Thread pool stopped");
}

bool ThreadPool::submit(std::function<void()> task) {
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!running_ || tasks_.size() >= capacity_) {
            return false;
        }
        tasks_.push(std::move(task));
    }

    cv_.notify_one();
    return true;
}

size_t ThreadPool::queueSize() const {
    std::unique_lock<std::mutex> lock(mutex_);
    return tasks_.size();
}

void ThreadPool::workerLoop() {
    while (true) {
        std::function<void()> task;

        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return !running_ || !tasks_.empty(); });

            // 停止时排空队列中的剩余任务再退出，
            // 避免任务持有的资源（如 ssh_session）被静默丢弃
            if (tasks_.empty()) {
                return;
            }

            task = std::move(tasks_.front());
            tasks_.pop();
        }

        if (task) {
            task();
        }
    }
}

} // namespace sshjump
