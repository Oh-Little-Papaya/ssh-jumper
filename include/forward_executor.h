#pragma once
#include "common.h"

namespace sshjump {

// One producer owns shutdown. Dial tasks are joined before relay sockets close.
class ForwardExecutor : public NonCopyable {
public:
    ForwardExecutor(size_t threads, int idleSeconds, size_t capacity = 256, int queueMs = 3000);
    ~ForwardExecutor();
    bool start();
    bool submit(std::function<void()> work);
    // Takes ownership of both descriptors, including on failure.
    bool bridge(int left, int right);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace sshjump
