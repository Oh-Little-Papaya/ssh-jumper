/**
 * @file test_mtls.cpp
 * @brief 功能测试 - 集群控制通道 mTLS 路径
 *
 * 覆盖:
 *   1. 服务端 --cluster-tls-ca 启用 mTLS，Agent 提供客户端证书 -> 注册成功并上线
 *   2. 服务端启用 mTLS，Agent 不提供客户端证书 -> TLS 握手失败，始终无法上线
 */

#include "func_test_framework.h"
#include "test_env.h"

namespace {

// 等待节点上线状态符合预期（mtls 场景管理工具需携带客户端证书）
bool waitForNodeOnlineMtls(const std::string& agentId, bool expectedOnline,
                           std::chrono::seconds timeout = std::chrono::seconds(10)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (func_test::g_testEnv.isNodeOnline(agentId, true) == expectedOnline) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return func_test::g_testEnv.isNodeOnline(agentId, true) == expectedOnline;
}

} // namespace

using namespace func_test;

// ============================================
// mTLS: Agent 携带客户端证书注册成功
// ============================================
FUNC_TEST_WITH_TIMEOUT(mtls_agent_register_success, "mTLS", 45) {
    FUNC_ASSERT_TRUE(g_testEnv.setup());

    // 服务端启用 mTLS（校验 Agent 客户端证书）
    FUNC_ASSERT_TRUE(g_testEnv.startServerWithMtls());
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());
    FUNC_ASSERT_TRUE(g_testEnv.isServerRunning());

    ProcessManager agent;
    g_testEnv.registerProcess(&agent);
    std::vector<std::string> args = g_testEnv.getAgentMtlsArgs(
        "web-01", g_testEnv.getClusterToken(), "web-server-01", "10.10.0.11");
    FUNC_ASSERT_TRUE(agent.start(g_testEnv.getAgentBinary(), args));

    // Agent 应通过 mTLS 握手并注册上线
    FUNC_ASSERT_TRUE(waitForNodeOnlineMtls("web-01", true));
    FUNC_ASSERT_TRUE(agent.isRunning());

    agent.stop();
    g_testEnv.stopServer();
    g_testEnv.cleanup();
    return;
}

// ============================================
// mTLS: Agent 缺少客户端证书被拒绝
// ============================================
FUNC_TEST_WITH_TIMEOUT(mtls_agent_without_client_cert_rejected, "mTLS", 40) {
    FUNC_ASSERT_TRUE(g_testEnv.setup());

    FUNC_ASSERT_TRUE(g_testEnv.startServerWithMtls());
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());
    FUNC_ASSERT_TRUE(g_testEnv.isServerRunning());

    // Agent 只开 TLS、不提供客户端证书（--cluster-tls-cert/--cluster-tls-key）
    ProcessManager agent;
    g_testEnv.registerProcess(&agent);
    std::vector<std::string> args = g_testEnv.getAgentArgs(
        "web-01", g_testEnv.getClusterToken(), "web-server-01", "10.10.0.11");
    (void)agent.start(g_testEnv.getAgentBinary(), args);

    // Agent 握手失败后会周期性重试（约 5 秒一轮）；
    // 观察多个重试周期，确认其始终无法注册上线
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    bool everOnline = false;
    while (std::chrono::steady_clock::now() < deadline) {
        if (g_testEnv.isNodeOnline("web-01", true)) {
            everOnline = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    FUNC_ASSERT_FALSE(everOnline);

    agent.stop();
    g_testEnv.stopServer();
    g_testEnv.cleanup();
    return;
}
