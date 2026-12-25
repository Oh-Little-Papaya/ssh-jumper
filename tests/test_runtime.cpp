#include "test_framework.h"
#include "cluster_manager.h"
#include "forward_executor.h"
#include "interactive_session.h"
#include "../src/session_limits.h"
#include <limits>
#include "thread_pool.h"

#include <future>
#include <poll.h>
#include <sys/stat.h>

using namespace sshjump;
using namespace std::chrono_literals;

TEST(strict_target_selection, "SSH") {
  std::vector<AssetInfo> assets(3);
  assets[0].id = "a";
  assets[0].hostname = "0-admin";
  assets[1].id = "b";
  assets[1].hostname = "1-web";
  assets[2].id = "c";
  assets[2].hostname = "1";
  ASSERT_EQ("b", selectAssets("1-web", assets, false).at(0).id);
  ASSERT_EQ("b", selectAssets("b", assets, true).at(0).id);
  ASSERT_EQ("a", selectAssets("1", assets, false).at(0).id);
  ASSERT_EQ("c", selectAssets("=1", assets, false).at(0).id);
  ASSERT_EQ("c", selectAssets("1", assets, true).at(0).id);
  ASSERT_TRUE(selectAssets("1junk", assets, false).empty());
  ASSERT_TRUE(selectAssets(std::string(80, '9'), assets, false).empty());
  ASSERT_TRUE(selectAssets("web", assets, true).empty());
  std::reverse(assets.begin(), assets.end());
  ASSERT_EQ("b", selectAssets("1-web", assets, true).at(0).id);
  assets.front().hostname = "1-web";
  ASSERT_EQ(2u, selectAssets("1-web", assets, true).size());
  return true;
}

TEST(policy_reload_is_atomic, "SSH") {
  TempDirectory temp;
  auto path = temp.path() + "/permissions";
  AssetManager assets;
  ASSERT_FALSE(assets.loadUserPermissions(path));
  ASSERT_FALSE(assets.loadUserPermissions(temp.path()));
  for (auto bad : {"", "max_sessions = 2err", "max_sessions = 0", "need_approval = maybe",
                   "ignored = 1", "allow_all = false"}) {
    std::ofstream(path) << "[user:ops]\nallow_all = true\ntarget_user = readonly\n";
    ASSERT_TRUE(assets.loadUserPermissions(path));
    ASSERT_EQ("readonly", assets.getUserPermission("ops")->targetUser);
    ASSERT_FALSE(assets.getUserPermission("other").has_value());
    std::ofstream out(path);
    if (*bad) out << "[user:ops]\nallow_all = true\n" << bad << "\n";
    out.close();
    ASSERT_FALSE(assets.loadUserPermissions(path));
    ASSERT_FALSE(assets.getUserPermission("ops").has_value());
  }
  return true;
}

TEST(approval_and_concurrent_limits, "SSH") {
  TempDirectory temp;
  ConfigManager config;
  auto users = temp.path() + "/users";
  std::ofstream(users) << "ops = " << std::string(64, '0') << ":must_change\n";
  ASSERT_TRUE(config.loadUsers(users));
  ASSERT_FALSE(config.acquireSession("ops", "a", 1, false));
  ASSERT_FALSE(config.changeRequiredPassword("ops", std::string(64, '0'), "short"));
  ASSERT_TRUE(config.changeRequiredPassword("ops", std::string(64, '0'), generateUUID()));
  ASSERT_TRUE(config.grantApproval("ops", "a"));
  ASSERT_FALSE(config.acquireSession("ops", "b", 1, true));
  ASSERT_TRUE(config.acquireSession("ops", "a", 1, true));
  config.releaseSession("ops");
  ASSERT_FALSE(config.acquireSession("ops", "a", 1, true));
  std::atomic<int> admitted{0};
  std::vector<std::thread> clients;
  for (int i = 0; i < 16; ++i)
    clients.emplace_back([&] {
      if (config.acquireSession("ops", "a", 3, false)) ++admitted;
    });
  for (auto& c : clients) c.join();
  ASSERT_EQ(3, admitted.load());
  for (int i = 0; i < 3; ++i) config.releaseSession("ops");
  ASSERT_TRUE(config.acquireSession("ops", "b", 3, false));
  config.releaseSession("ops");
  return true;
}

TEST(agent_credential_scope_and_owner, "SSH") {
  ClusterManager manager;
  TempDirectory temp;
  auto nodes = temp.path() + "/nodes";
  std::ofstream(nodes)
      << "[agent:a]\ntoken = private\nip = 10.0.0.2\nhostname = fixed\nservice = ssh:ssh:2200\n";
  ASSERT_TRUE(manager.loadAgentTokens(nodes));
  std::ofstream(nodes) << "[agent:a]\nip = 10.0.0.1\n";
  ASSERT_FALSE(manager.loadAgentTokens(nodes));
  manager.setSharedToken("shared");
  AgentInfo agent;
  agent.agentId = "a";
  agent.hostname = "reported";
  agent.ipAddress = "10.0.0.3";
  agent.authToken = "shared";
  ASSERT_TRUE(manager.verifyAgentToken("other", agent.authToken));
  ASSERT_FALSE(manager.verifyAgentToken("a", agent.authToken));
  ASSERT_FALSE(manager.registerAgent(agent, 10));
  agent.authToken = "private";
  ASSERT_TRUE(manager.registerAgent(agent, 10));
  ASSERT_TRUE(manager.registerAgent(agent, 11));
  ASSERT_FALSE(manager.updateHeartbeat("a", 10));
  manager.unregisterAgentByConnection("a", 10);
  ASSERT_TRUE(manager.updateHeartbeat("a", 11));
  auto now = manager.getAgent("a");
  ASSERT_NOT_NULL(now);
  ASSERT_EQ("fixed", now->hostname);
  ASSERT_EQ("10.0.0.2", now->ipAddress);
  ASSERT_EQ(2200, now->services.at(0).port);
  manager.unregisterAgentByConnection("a", 11);
  ASSERT_FALSE(manager.updateHeartbeat("a", 11));
  return true;
}

TEST(parallel_recordings_do_not_overwrite, "SSH") {
  TempDirectory temp;
  std::vector<std::future<std::pair<std::string, std::string>>> jobs;
  for (int i = 0; i < 10; ++i) {
    jobs.push_back(std::async(std::launch::async, [&] {
      SessionRecorder recorder;
      if (recorder.startRecording(temp.path() + "/nested/sessions", "ops", "a", "web")) {
        auto id = recorder.getSessionId();
        recorder.record(SessionRecorder::Direction::SERVER_OUTPUT, id.data(), id.size());
        recorder.stopRecording();
      }
      return std::make_pair(recorder.getSessionId(), recorder.getRecordFilePath());
    }));
  }
  std::set<std::string> paths;
  for (auto& job : jobs) {
    auto [id, path] = job.get();
    ASSERT_FALSE(id.empty());
    ASSERT_TRUE(paths.insert(path).second);
    struct stat st {};
    ASSERT_EQ(0, stat(path.c_str(), &st));
    ASSERT_EQ(0600, st.st_mode & 0777);
    std::ifstream in(path, std::ios::binary);
    std::string bytes(std::istreambuf_iterator<char>(in), {});
    ASSERT_EQ("SREC", bytes.substr(0, 4));
    ASSERT_EQ(id, bytes.substr(bytes.size() - id.size()));
  }
  return true;
}

TEST(queue_capacity_and_expiry, "SSH") {
  std::promise<void> entered, unblock;
  auto ready = unblock.get_future().share();
  IoReactor io;
  ASSERT_TRUE(io.start(1, 1, 50));
  std::atomic<int> executed{0};
  auto work = [&](Interest&) {
    ++executed;
    return false;
  };
  ASSERT_TRUE(io.submit([&](Interest&) {
    entered.set_value();
    ready.wait_for(3s);
    return false;
  }));
  entered.get_future().wait();
  bool queued = io.submit(work);
  bool overflow = io.submit(work);
  std::this_thread::sleep_for(100ms);
  unblock.set_value();
  for (int i = 0; i < 200 && !io.expired(); ++i) std::this_thread::sleep_for(5ms);
  auto expired = io.expired();
  io.stop();
  ASSERT_TRUE(queued);
  ASSERT_FALSE(overflow);
  ASSERT_EQ(0, executed.load());
  ASSERT_EQ(1u, expired);
  return true;
}

TEST(forward_half_close_and_shutdown, "SSH") {
  int a[2], b[2];
  ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, a));
  ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, b));
  {
    ForwardExecutor executor(1, 3);
    ASSERT_TRUE(executor.start());
    ASSERT_TRUE(executor.bridge(a[1], b[1]));
    char buf[16384]{};
    for (int fd : {a[0], b[0]}) {
      timeval tv{2, 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    // Stall the forward direction. The reverse direction must still run.
    for (int i = 0; i < 256; ++i)
      if (send(a[0], buf, sizeof(buf), MSG_DONTWAIT | MSG_NOSIGNAL) < 0) break;
    ASSERT_EQ(4, send(b[0], "pong", 4, MSG_NOSIGNAL));
    shutdown(b[0], SHUT_WR);
    ASSERT_EQ(4, recv(a[0], buf, 4, MSG_WAITALL));
    ASSERT_EQ("pong", std::string(buf, 4));
    ASSERT_EQ(0, recv(a[0], buf, 1, 0));
    // Stop while the forward direction is still blocked.
  }
  closeSocket(a[0]);
  closeSocket(b[0]);
  return true;
}

TEST(folly_pool_bounds_cancels_and_restarts, "线程池") {
  std::promise<void> started, release;
  auto gate = release.get_future();
  std::atomic<int> completed{0};
  ThreadPool pool(1, 1);
  ASSERT_FALSE(pool.submit([] {}));
  pool.start();
  ASSERT_FALSE(pool.submit({}));
  ASSERT_TRUE(pool.submit([&] {
    started.set_value();
    gate.wait_for(5s);
    ++completed;
  }));
  ASSERT_TRUE(started.get_future().wait_for(2s) == std::future_status::ready);
  ASSERT_TRUE(pool.submit([&] { ++completed; }));
  ASSERT_EQ(1u, pool.queueSize());
  ASSERT_FALSE(pool.submit([] {}));

  auto stopping = std::async(std::launch::async, [&] { pool.stop(false); });
  const auto limit = std::chrono::steady_clock::now() + 2s;
  while (pool.queueSize() != 0 && std::chrono::steady_clock::now() < limit)
    std::this_thread::sleep_for(1ms);
  release.set_value();
  stopping.get();
  ASSERT_EQ(1, completed.load());
  ASSERT_EQ(0u, pool.queueSize());
  ASSERT_FALSE(pool.submit([] {}));

  pool.start();
  ASSERT_TRUE(pool.submit([&] { ++completed; }));
  pool.stop();
  ASSERT_EQ(2, completed.load());
  return true;
}

TEST(folly_pool_discards_expired_dials, "线程池") {
  std::atomic<bool> ran{false};
  ThreadPool pool(1);
  pool.start();
  ASSERT_TRUE(pool.submit([&] { ran = true; }, std::chrono::steady_clock::now() - 1ms));
  pool.stop();
  ASSERT_FALSE(ran.load());
  ASSERT_EQ(0u, pool.queueSize());
  return true;
}

TEST(session_output_boundary, "SSH") {
  using sshjump::detail::canAppendOutput;
  constexpr size_t limit = 128 * 1024;
  ASSERT_TRUE(canAppendOutput(limit - 1, 1));
  ASSERT_TRUE(canAppendOutput(limit, 0));
  ASSERT_FALSE(canAppendOutput(limit, 1));
  ASSERT_FALSE(canAppendOutput(limit + 1, 0));
  ASSERT_FALSE(canAppendOutput(1, std::numeric_limits<size_t>::max()));
  using sshjump::detail::channelWriteSize;
  ASSERT_EQ(0U, channelWriteSize(0));
  ASSERT_EQ(limit - 1, channelWriteSize(limit - 1));
  ASSERT_EQ(limit, channelWriteSize(limit));
  ASSERT_EQ(limit, channelWriteSize(limit + 1));
  ASSERT_EQ(limit, channelWriteSize(std::numeric_limits<size_t>::max()));
  return true;
}

TEST(asset_page_bounds, "SSH") {
  using sshjump::detail::assetPage;
  constexpr size_t maximum = std::numeric_limits<size_t>::max();
  auto empty = assetPage(0, maximum);
  ASSERT_EQ(0U, empty.count);
  ASSERT_EQ(0U, empty.end);
  auto full = assetPage(10, 1);
  ASSERT_EQ(0U, full.index);
  ASSERT_EQ(10U, full.end);
  auto last = assetPage(11, maximum);
  ASSERT_EQ(1U, last.index);
  ASSERT_EQ(2U, last.count);
  ASSERT_EQ(10U, last.begin);
  ASSERT_EQ(11U, last.end);
  auto large = assetPage(maximum, maximum);
  ASSERT_EQ(maximum, large.end);
  ASSERT_TRUE(large.begin < large.end);
  ASSERT_TRUE(large.end - large.begin <= 10);
  return true;
}
