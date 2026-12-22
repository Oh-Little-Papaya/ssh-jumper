#include "io_reactor.h"

#include <sys/eventfd.h>

namespace sshjump {
using Clock = Interest::Clock;

struct IoReactor::Shard {
    using Timers = std::multimap<Clock::time_point, uint64_t>;
    struct Entry {
        Step step;
        Interest interest;
        Timers::iterator timer;
    };
    struct Item {
        Step step;
        Clock::time_point expires;
    };

    int ep = epoll_create1(EPOLL_CLOEXEC);
    int wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    std::thread owner;
    std::mutex lock;
    std::deque<Item> inbox;
    std::atomic<bool> running{false};
    std::atomic<size_t> active{0}, expired{0};
    size_t capacity = 0;
    int timeoutMs = 0;
    Timers timers;
    std::unordered_map<uint64_t, Entry> tasks;
    uint64_t sequence = 0;

    ~Shard() {
        if (owner.joinable()) {
            running = false;
            notify();
            owner.join();
        }
        if (wake >= 0) ::close(wake);
        if (ep >= 0) ::close(ep);
    }

    void notify() {
        uint64_t value = 1;
        while (::write(wake, &value, sizeof(value)) < 0 && errno == EINTR) {}
    }

    bool start(size_t limit, int ms) {
        capacity = limit;
        timeoutMs = ms;
        epoll_event ev{};
        ev.events = EPOLLIN;
        if (ep < 0 || wake < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, wake, &ev)) return false;
        running = true;
        owner = std::thread([this] { run(); });
        return true;
    }

    bool post(Step step) {
        std::lock_guard<std::mutex> guard(lock);
        if (!running || inbox.size() >= capacity) return false;
        inbox.push_back({std::move(step), Clock::now() + std::chrono::milliseconds(timeoutMs)});
        if (inbox.size() == 1) notify();
        return true;
    }

    // Detach interests before invoking application code. A callback can close
    // either socket and acquire another one with the same numeric descriptor.
    void unwatch(const Interest& state) {
        for (auto [fd, mask] : state.watches) epoll_ctl(ep, EPOLL_CTL_DEL, fd, nullptr);
    }

    void advance(uint64_t id) {
        auto it = tasks.find(id);
        if (it == tasks.end()) return;
        auto& entry = it->second;
        if (entry.timer != timers.end()) timers.erase(entry.timer);
        unwatch(entry.interest);
        entry.interest.watches.clear();
        entry.interest.deadline = Clock::time_point::max();
        bool keep = entry.step(entry.interest);
        size_t attached = 0;
        if (keep) {
            for (auto [fd, mask] : entry.interest.watches) {
                epoll_event ev{};
                ev.data.u64 = id;
                ev.events = mask;
                if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
                    LOG_WARN("Cannot arm session fd: " + std::string(strerror(errno)));
                    keep = false;
                    break;
                }
                ++attached;
            }
        }
        if (!keep || (!attached && entry.interest.deadline == Clock::time_point::max())) {
            entry.interest.watches.resize(attached);
            unwatch(entry.interest);
            tasks.erase(it);
            --active;
            return;
        }
        entry.timer = timers.emplace(entry.interest.deadline, id);
    }

    void run() {
        epoll_event events[128];
        while (running) {
            int timeout = -1;
            if (!timers.empty()) {
                auto delta = timers.begin()->first - Clock::now();
                auto ms = std::chrono::ceil<std::chrono::milliseconds>(delta).count();
                timeout = static_cast<int>(std::clamp<int64_t>(ms, 0, 60000));
            }
            int count = epoll_wait(ep, events, 128, timeout);
            if (count < 0 && errno == EINTR) continue;
            if (count < 0) break;
            std::set<uint64_t> ready;
            for (int i = 0; i < count; ++i) {
                uint64_t id = events[i].data.u64;
                if (id) {
                    ready.insert(id);
                    continue;
                }
                uint64_t value;
                while (::read(wake, &value, sizeof(value)) < 0 && errno == EINTR) {}
                std::lock_guard<std::mutex> guard(lock);
                for (size_t n = 0; n < 32 && !inbox.empty(); ++n) {
                    auto& item = inbox.front();
                    auto key = ++sequence;
                    auto expiry = item.expires;
                    Step first = [this, expiry, step = std::move(item.step), started = false](Interest& io) mutable {
                        if (!started && Clock::now() >= expiry) {
                            ++expired;
                            return false;
                        }
                        started = true;
                        return step(io);
                    };
                    tasks.emplace(key, Entry{std::move(first), {}, timers.end()});
                    ++active;
                    ready.insert(key);
                    inbox.pop_front();
                }
                if (!inbox.empty()) notify();
            }
            const auto now = Clock::now();
            for (auto t = timers.begin(); t != timers.end() && t->first <= now && ready.size() < 512; ++t)
                ready.insert(t->second);
            for (auto id : ready) {
                if (!running) break;
                advance(id);
            }
        }
        tasks.clear();
        timers.clear();
        active = 0;
        std::lock_guard<std::mutex> guard(lock);
        inbox.clear();
    }
};

IoReactor::IoReactor() = default;
IoReactor::~IoReactor() { stop(); }

bool IoReactor::start(size_t threads, size_t capacity, int timeoutMs) {
    if (!threads || !capacity || timeoutMs <= 0 || !shards_.empty()) return false;
    for (size_t i = 0; i < threads; ++i) {
        auto shard = std::make_unique<Shard>();
        if (!shard->start(capacity, timeoutMs)) {
            stop();
            return false;
        }
        shards_.push_back(std::move(shard));
    }
    return true;
}

bool IoReactor::submit(Step step) {
    if (shards_.empty() || !step) return false;
    return shards_[next_++ % shards_.size()]->post(std::move(step));
}

// Producers are stopped by the owning server before stop().
void IoReactor::stop() {
    for (auto& shard : shards_) {
        shard->running = false;
        shard->notify();
    }
    for (auto& shard : shards_) shard->owner.join();
    shards_.clear();
}

size_t IoReactor::pending() const {
    size_t n = 0;
    for (const auto& shard : shards_) {
        std::lock_guard<std::mutex> guard(shard->lock);
        n += shard->inbox.size();
    }
    return n;
}
size_t IoReactor::active() const {
    size_t n = 0;
    for (const auto& shard : shards_) n += shard->active;
    return n;
}
size_t IoReactor::expired() const {
    size_t n = 0;
    for (const auto& shard : shards_) n += shard->expired;
    return n;
}
}  // namespace sshjump
