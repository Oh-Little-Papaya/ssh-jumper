/**
 * @file test_integration.cpp
 * @brief 集成测试 - 测试完整工作流程
 */

#include "func_test_framework.h"
#include "test_env.h"
#include <fstream>

namespace {

struct FuncTestCleanupRegistrar {
    FuncTestCleanupRegistrar() {
        setFuncTestTimeoutCleanup([]() { func_test::g_testEnv.cleanup(); });
    }
} g_funcTestCleanupRegistrar;

bool waitForNodeOnline(const std::string& agentId, bool expectedOnline,
                       std::chrono::seconds timeout = std::chrono::seconds(10)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (func_test::g_testEnv.isNodeOnline(agentId) == expectedOnline) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return func_test::g_testEnv.isNodeOnline(agentId) == expectedOnline;
}

bool waitForProcessExit(func_test::ProcessManager& pm,
                        std::chrono::seconds timeout = std::chrono::seconds(5)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (!pm.isRunning()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return !pm.isRunning();
}

} // namespace

using namespace func_test;

// ============================================
// 完整工作流程测试
// ============================================
FUNC_TEST_WITH_TIMEOUT(complete_workflow, "集成测试", 30) {
    // 设置测试环境
    FUNC_ASSERT_TRUE(g_testEnv.setup());
    
    // 1. 启动服务器
    std::cout << "\n    [1/5] 启动服务器... " << std::flush;
    FUNC_ASSERT_TRUE(g_testEnv.startServer());
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());
    FUNC_ASSERT_TRUE(g_testEnv.isServerRunning());
    std::cout << "OK (PID: " << g_testEnv.getServerPid() << ")" << std::flush;
    
    // 2. 启动 Agent
    std::cout << "\n    [2/5] 启动 Agent... " << std::flush;
    FUNC_ASSERT_TRUE(g_testEnv.startAgent("web-01", g_testEnv.getClusterToken(), "web-server-01"));
    FUNC_ASSERT_TRUE(g_testEnv.isAgentRunning());
    FUNC_ASSERT_TRUE(waitForNodeOnline("web-01", true));
    std::cout << "OK (PID: " << g_testEnv.getAgentPid() << ")" << std::flush;
    
    // 3. 运行一段时间并验证仍在运行
    std::cout << "\n    [3/5] 验证运行状态... " << std::flush;
    const auto stabilityDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    bool stable = true;
    while (std::chrono::steady_clock::now() < stabilityDeadline) {
        if (!g_testEnv.isServerRunning() || !g_testEnv.isAgentRunning() ||
            !g_testEnv.isNodeOnline("web-01")) {
            stable = false;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    FUNC_ASSERT_TRUE(stable);
    std::cout << "OK" << std::flush;
    
    // 4. 停止 Agent
    std::cout << "\n    [4/5] 停止 Agent... " << std::flush;
    g_testEnv.stopAgent();
    FUNC_ASSERT_TRUE(!g_testEnv.isAgentRunning());
    FUNC_ASSERT_TRUE(waitForNodeOnline("web-01", false));
    std::cout << "OK" << std::flush;
    
    // 5. 停止服务器
    std::cout << "\n    [5/5] 停止服务器... " << std::flush;
    g_testEnv.stopServer();
    FUNC_ASSERT_TRUE(!g_testEnv.isServerRunning());
    std::cout << "OK" << std::flush;
    
    // 清理
    g_testEnv.cleanup();
    
    std::cout << "\n    " << std::flush;
    return;
}

// ============================================
// 多 Agent 测试
// ============================================
FUNC_TEST_WITH_TIMEOUT(multiple_agents, "集成测试", 45) {
    // 设置测试环境
    FUNC_ASSERT_TRUE(g_testEnv.setup());
    
    // 启动服务器
    FUNC_ASSERT_TRUE(g_testEnv.startServer());
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());
    FUNC_ASSERT_TRUE(g_testEnv.isServerRunning());
    
    // 启动多个 Agent
    ProcessManager agent1, agent2, agent3;
    g_testEnv.registerProcess(&agent1);
    g_testEnv.registerProcess(&agent2);
    g_testEnv.registerProcess(&agent3);
    
    std::vector<std::string> args1 =
        g_testEnv.getAgentArgs("web-01", g_testEnv.getClusterToken(),
                               "web-server-01", "10.10.0.11");
    FUNC_ASSERT_TRUE(agent1.start(g_testEnv.getAgentBinary(), args1));

    std::vector<std::string> args2 =
        g_testEnv.getAgentArgs("web-02", g_testEnv.getClusterToken(),
                               "web-server-02", "10.10.0.12");
    FUNC_ASSERT_TRUE(agent2.start(g_testEnv.getAgentBinary(), args2));

    std::vector<std::string> args3 =
        g_testEnv.getAgentArgs("db-01", g_testEnv.getClusterToken(),
                               "db-server-01", "10.10.0.13");
    FUNC_ASSERT_TRUE(agent3.start(g_testEnv.getAgentBinary(), args3));
    
    // 等待所有 Agent 出现在在线节点列表中
    FUNC_ASSERT_TRUE(waitForNodeOnline("web-01", true));
    FUNC_ASSERT_TRUE(waitForNodeOnline("web-02", true));
    FUNC_ASSERT_TRUE(waitForNodeOnline("db-01", true));
    
    // 验证所有 Agent 都在运行
    FUNC_ASSERT_TRUE(agent1.isRunning());
    FUNC_ASSERT_TRUE(agent2.isRunning());
    FUNC_ASSERT_TRUE(agent3.isRunning());
    
    // 停止所有 Agent
    agent1.stop();
    agent2.stop();
    agent3.stop();
    
    // 停止服务器
    g_testEnv.stopServer();
    g_testEnv.cleanup();
    
    return;
}

// ============================================
// 安全测试 - 无效 Token
// ============================================
FUNC_TEST_WITH_TIMEOUT(security_invalid_token, "集成测试", 30) {
    // 设置测试环境
    FUNC_ASSERT_TRUE(g_testEnv.setup());
    
    // 启动服务器
    FUNC_ASSERT_TRUE(g_testEnv.startServer());
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());
    FUNC_ASSERT_TRUE(g_testEnv.isServerRunning());
    
    // 启动 Agent 使用错误的 token
    ProcessManager badAgent;
    g_testEnv.registerProcess(&badAgent);
    std::vector<std::string> args =
        g_testEnv.getAgentArgs("web-01", "wrong-token",
                               "web-server-01", "10.10.0.11");
    (void)badAgent.start(g_testEnv.getAgentBinary(), args);

    // Agent 应该因为认证失败快速退出，且不能出现在在线节点列表中。
    FUNC_ASSERT_TRUE(waitForProcessExit(badAgent));
    badAgent.stop();
    FUNC_ASSERT_TRUE(waitForNodeOnline("web-01", false));
    g_testEnv.stopServer();
    g_testEnv.cleanup();
    
    return;
}
