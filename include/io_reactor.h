#pragma once

#include "common.h"

namespace sshjump {

// Each task has one owner thread for its entire lifetime. Only that thread can
// advance it or destroy its last reference after admission.
struct Interest {
    using Clock = std::chrono::steady_clock;
    Clock::time_point deadline = Clock::time_point::max();
    std::vector<std::pair<int, uint32_t>> watches;

    void watch(int fd, uint32_t mask) {
        if (fd >= 0 && mask != 0) watches.emplace_back(fd, mask);
    }
    void after(std::chrono::milliseconds delay) {
        deadline = std::min(deadline, Clock::now() + delay);
    }
};

class IoReactor : public NonCopyable {
public:
    using Step = std::function<bool(Interest&)>;
    IoReactor();
    ~IoReactor();
    bool start(size_t threads, size_t capacity, int queueTimeoutMs);
    bool submit(Step step);
    void stop();
    size_t pending() const;
    size_t active() const;
    size_t expired() const;

private:
    struct Shard;
    std::vector<std::unique_ptr<Shard>> shards_;
    std::atomic<size_t> next_{0};
};

}  // namespace sshjump
