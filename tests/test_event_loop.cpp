/**
 * @file test_event_loop.cpp
 * @brief EpollEventLoop 单元测试 - 基于 pipe/socketpair 真实 fd 验证事件分发
 */

#include "test_framework.h"
#include "../include/event_loop.h"

#include <sys/socket.h>
#include <unistd.h>

using namespace sshjump;

namespace {

// 记录回调次数的 Mock 事件处理器
class MockHandler : public EventHandler {
 public:
  explicit MockHandler(int fd) : fd_(fd) {}

  int onRead() override {
    ++readCount;
    if (readResult >= 0) {
      // 边缘触发模式下尽量排空数据，避免残留事件干扰后续断言
      char buf[256];
      ssize_t n = ::read(fd_, buf, sizeof(buf));
      lastReadBytes = n > 0 ? static_cast<int>(n) : 0;
    }
    return readResult;
  }

  int onWrite() override {
    ++writeCount;
    return writeResult;
  }

  void onError() override { ++errorCount; }
  void onClose() override { ++closeCount; }
  int getFd() const override { return fd_; }

  int fd_;
  int readCount = 0;
  int writeCount = 0;
  int errorCount = 0;
  int closeCount = 0;
  int lastReadBytes = 0;
  int readResult = 0;   // onRead 返回值，<0 时事件循环应触发 onClose 并移除
  int writeResult = 0;  // onWrite 返回值，<0 时事件循环应触发 onError 并移除
};

// RAII 封装 pipe，避免测试失败路径泄漏 fd
struct PipeGuard {
  int fds[2] = {-1, -1};
  PipeGuard() { ASSERT_EQ(0, ::pipe(fds)); }
  ~PipeGuard() {
    if (fds[0] >= 0) ::close(fds[0]);
    if (fds[1] >= 0) ::close(fds[1]);
  }
  int readFd() const { return fds[0]; }
  int writeFd() const { return fds[1]; }
};

// RAII 封装 socketpair
struct SocketPairGuard {
  int fds[2] = {-1, -1};
  SocketPairGuard() { ASSERT_EQ(0, ::socketpair(AF_UNIX, SOCK_STREAM, 0, fds)); }
  ~SocketPairGuard() {
    if (fds[0] >= 0) ::close(fds[0]);
    if (fds[1] >= 0) ::close(fds[1]);
  }
};

}  // namespace

// ============================================
// EpollEventLoop 测试
// ============================================
TEST(event_loop_add_and_read_dispatch, "事件循环") {
  PipeGuard pipe;
  ASSERT_TRUE(pipe.readFd() >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(pipe.readFd());
  loop.addHandler(pipe.readFd(), EventType::READ, handler);

  const char payload[] = "ping";
  ASSERT_EQ(static_cast<ssize_t>(sizeof(payload)),
            ::write(pipe.writeFd(), payload, sizeof(payload)));

  loop.poll(1000);
  ASSERT_EQ(1, handler->readCount);
  ASSERT_EQ(static_cast<int>(sizeof(payload)), handler->lastReadBytes);
  ASSERT_EQ(0, handler->errorCount);
  ASSERT_EQ(0, handler->closeCount);

  // 数据已排空，再次 poll 不应触发（边缘触发）
  loop.poll(100);
  ASSERT_EQ(1, handler->readCount);

  loop.removeHandler(pipe.readFd());
  return true;
}

TEST(event_loop_write_interest_on_add, "事件循环") {
  SocketPairGuard sp;
  ASSERT_TRUE(sp.fds[0] >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(sp.fds[0]);
  loop.addHandler(sp.fds[0], EventType::WRITE, handler);

  // socketpair 写缓冲区为空，注册后立即可写
  loop.poll(1000);
  ASSERT_TRUE(handler->writeCount >= 1);
  ASSERT_EQ(0, handler->readCount);

  loop.removeHandler(sp.fds[0]);
  return true;
}

TEST(event_loop_modify_adds_write_interest, "事件循环") {
  SocketPairGuard sp;
  ASSERT_TRUE(sp.fds[0] >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(sp.fds[0]);
  // 初始只关注读事件，对端无数据时不应触发任何回调
  loop.addHandler(sp.fds[0], EventType::READ, handler);
  loop.poll(100);
  ASSERT_EQ(0, handler->readCount);
  ASSERT_EQ(0, handler->writeCount);

  // 修改为关注写事件后，可写事件应被分发到 onWrite
  loop.modifyHandler(sp.fds[0], EventType::READ | EventType::WRITE);
  loop.poll(1000);
  ASSERT_TRUE(handler->writeCount >= 1);

  loop.removeHandler(sp.fds[0]);
  return true;
}

TEST(event_loop_remove_stops_dispatch, "事件循环") {
  PipeGuard pipe;
  ASSERT_TRUE(pipe.readFd() >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(pipe.readFd());
  loop.addHandler(pipe.readFd(), EventType::READ, handler);
  loop.removeHandler(pipe.readFd());

  const char payload[] = "x";
  ASSERT_EQ(static_cast<ssize_t>(sizeof(payload)),
            ::write(pipe.writeFd(), payload, sizeof(payload)));

  loop.poll(200);
  ASSERT_EQ(0, handler->readCount);
  return true;
}

TEST(event_loop_read_failure_triggers_close_and_remove, "事件循环") {
  PipeGuard pipe;
  ASSERT_TRUE(pipe.readFd() >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(pipe.readFd());
  handler->readResult = -1;  // 模拟读取失败
  loop.addHandler(pipe.readFd(), EventType::READ, handler);

  const char payload[] = "x";
  ASSERT_EQ(static_cast<ssize_t>(sizeof(payload)),
            ::write(pipe.writeFd(), payload, sizeof(payload)));

  loop.poll(1000);
  ASSERT_EQ(1, handler->readCount);
  ASSERT_EQ(1, handler->closeCount);

  // 处理器已被移除，再次有数据时不应再回调
  ASSERT_EQ(static_cast<ssize_t>(sizeof(payload)),
            ::write(pipe.writeFd(), payload, sizeof(payload)));
  loop.poll(200);
  ASSERT_EQ(1, handler->readCount);
  ASSERT_EQ(1, handler->closeCount);
  return true;
}

TEST(event_loop_write_failure_triggers_error_and_remove, "事件循环") {
  SocketPairGuard sp;
  ASSERT_TRUE(sp.fds[0] >= 0);

  EpollEventLoop loop;
  ASSERT_TRUE(loop.initialize());

  auto handler = std::make_shared<MockHandler>(sp.fds[0]);
  handler->writeResult = -1;  // 模拟写入失败
  loop.addHandler(sp.fds[0], EventType::WRITE, handler);

  loop.poll(1000);
  ASSERT_EQ(1, handler->writeCount);
  ASSERT_EQ(1, handler->errorCount);

  // 处理器已被移除，后续不应再回调
  loop.poll(200);
  ASSERT_EQ(1, handler->writeCount);
  return true;
}

TEST(event_loop_factory_creates_epoll_backend, "事件循环") {
  auto loop = EventLoopFactory::create(EventLoopFactory::Type::EPOLL);
  ASSERT_NOT_NULL(loop);
  ASSERT_TRUE(loop->initialize());
  loop->stop();

  // io_uring 尚未实现，工厂应回退到 epoll
  auto fallback = EventLoopFactory::create(EventLoopFactory::Type::IO_URING);
  ASSERT_NOT_NULL(fallback);
  ASSERT_TRUE(fallback->initialize());
  fallback->stop();
  return true;
}

TEST(event_loop_releases_handler_on_destruction, "事件循环") {
  PipeGuard pipe;
  ASSERT_TRUE(pipe.readFd() >= 0);
  std::weak_ptr<MockHandler> weak;
  {
    EpollEventLoop loop;
    ASSERT_TRUE(loop.initialize());
    auto handler = std::make_shared<MockHandler>(pipe.readFd());
    weak = handler;
    loop.addHandler(pipe.readFd(), EventType::READ, std::move(handler));
    ASSERT_FALSE(weak.expired());
    loop.stop();
    loop.stop();
  }
  ASSERT_TRUE(weak.expired());
  return true;
}
