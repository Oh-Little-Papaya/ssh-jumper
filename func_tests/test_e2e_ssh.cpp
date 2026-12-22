/**
 * @file test_e2e_ssh.cpp
 * @brief 功能测试 - 端到端 SSH 会话（经跳板 + Agent 回拨反向隧道）
 *
 * 链路: ssh 客户端 -> 跳板 server（公钥认证）-> Agent 回拨通道 -> 本机临时 sshd。
 * 测试资产的 IP 固定为不可达地址（10.10.6.66），服务端直连必然失败，
 * 因此会话成功即证明数据走了 NAT 回拨（反向隧道）路径。
 *
 * 依赖本机可用的 OpenSSH 工具链（ssh、sshd、ssh-keygen、timeout）；
 * 缺依赖时用例打印 SKIP 并直接通过。
 */

#include "func_test_framework.h"
#include "test_env.h"

#include <fstream>
#include <pwd.h>

namespace {

// 检测命令是否可用
bool commandExists(const std::string& name) {
    const std::string cmd = "command -v " + name + " >/dev/null 2>&1";
    return system(cmd.c_str()) == 0;
}

// 在常见路径中查找 sshd
std::string findSshdPath() {
    for (const char* candidate : {"/usr/sbin/sshd", "/usr/bin/sshd",
                                  "/sbin/sshd", "/usr/local/sbin/sshd"}) {
        if (fs::exists(candidate)) {
            return candidate;
        }
    }
    return "";
}

// 等待节点上线状态符合预期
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

// 等待本地端口可连接
bool waitForPort(int port, std::chrono::seconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(static_cast<uint16_t>(port));
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            const int ret = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            close(fd);
            if (ret == 0) {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}

// shell 单引号转义包装
std::string shellQuote(const std::string& s) {
    std::string out = "'";
    for (char ch : s) {
        if (ch == '\'') {
            out += "'\\''";
        } else {
            out += ch;
        }
    }
    out += "'";
    return out;
}

// 执行 shell 命令并捕获输出（由 timeout 命令保证硬超时）
bool runShellCapture(const std::string& cmd, int timeoutSec,
                     std::string& output, int& exitCode) {
    output.clear();
    exitCode = -1;

    char tmpFile[] = "/tmp/ssh_jump_e2e_out_XXXXXX";
    const int fd = mkstemp(tmpFile);
    if (fd < 0) {
        return false;
    }
    close(fd);

    const std::string fullCmd = "timeout " + std::to_string(timeoutSec) +
                                " sh -c " + shellQuote(cmd) +
                                " > " + tmpFile + " 2>&1";
    const int rc = system(fullCmd.c_str());

    std::ifstream in(tmpFile);
    std::stringstream ss;
    ss << in.rdbuf();
    output = ss.str();
    unlink(tmpFile);

    if (rc == -1) {
        return false;
    }
    if (WIFEXITED(rc)) {
        exitCode = WEXITSTATUS(rc);
    } else if (WIFSIGNALED(rc)) {
        exitCode = 128 + WTERMSIG(rc);
    }
    return true;
}

// 追加内容到文件
bool appendFile(const std::string& path, const std::string& content) {
    std::ofstream file(path, std::ios::app);
    if (!file.is_open()) {
        return false;
    }
    file << content;
    return true;
}

// 读取 OpenSSH 公钥文件（只取 type + blob，丢弃注释）
std::string readPublicKeyLine(const std::string& pubPath) {
    std::ifstream in(pubPath);
    std::string type;
    std::string blob;
    in >> type >> blob;
    return type + " " + blob;
}

// 拉起本机临时目标 sshd（临时端口、临时 host key、仅当前用户公钥认证）
// 成功返回端口，失败返回 -1
int startTargetSshd(func_test::ProcessManager& pm, const std::string& sshdPath,
                    const std::string& dir, std::string& clientKeyPath) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        return -1;
    }

    const std::string hostKey = dir + "/ssh_host_ed25519_key";
    clientKeyPath = dir + "/target_client_key";
    const std::string authorizedKeys = dir + "/authorized_keys";
    const std::string confPath = dir + "/sshd_config";

    const std::vector<std::string> keyCmds = {
        "ssh-keygen -t ed25519 -f " + hostKey + " -N '' -q",
        "ssh-keygen -t ed25519 -f " + clientKeyPath + " -N test-key-passphrase -q",
    };
    for (const auto& cmd : keyCmds) {
        if (system(cmd.c_str()) != 0) {
            return -1;
        }
    }
    std::ofstream(clientKeyPath + ".pass") << "test-key-passphrase\n";
    fs::copy_file(clientKeyPath + ".pub", authorizedKeys, ec);
    if (ec) {
        return -1;
    }

    const int port = func_test::findAvailablePort();
    if (port < 0) {
        return -1;
    }

    std::ofstream conf(confPath);
    conf << "Port " << port << "\n"
         << "ListenAddress 127.0.0.1\n"
         << "HostKey " << hostKey << "\n"
         << "PidFile " << dir << "/sshd.pid\n"
         << "AuthorizedKeysFile " << authorizedKeys << "\n"
         << "UsePAM no\n"
         << "PasswordAuthentication no\n"
         << "PubkeyAuthentication yes\n"
         << "StrictModes no\n";
    conf.close();

    if (!pm.start(sshdPath, {"-D", "-e", "-f", confPath})) {
        return -1;
    }
    if (!waitForPort(port, std::chrono::seconds(5))) {
        return -1;
    }
    return port;
}

} // namespace

using namespace func_test;

// ============================================
// 端到端: 经跳板 + Agent 回拨反向隧道完成一次命令执行
// ============================================
FUNC_TEST_WITH_TIMEOUT(e2e_ssh_session_via_reverse_tunnel, "端到端", 90) {
    // 依赖探测：本机无 OpenSSH 工具链时跳过
    if (!commandExists("ssh") || !commandExists("ssh-keygen") ||
        !commandExists("timeout")) {
        FUNC_ASSERT_TRUE(std::getenv("SSHJUMP_REQUIRE_E2E") == nullptr);
        std::cout << "    [SKIP] 缺少 ssh/ssh-keygen/timeout，跳过端到端用例" << std::endl;
        return;
    }
    const std::string sshdPath = findSshdPath();
    if (sshdPath.empty()) {
        FUNC_ASSERT_TRUE(std::getenv("SSHJUMP_REQUIRE_E2E") == nullptr);
        std::cout << "    [SKIP] 未找到 sshd，跳过端到端用例" << std::endl;
        return;
    }

    struct passwd* pw = getpwuid(getuid());
    FUNC_ASSERT_NOT_NULL(pw);
    const std::string targetUser = pw->pw_name;

    FUNC_ASSERT_TRUE(g_testEnv.setup());
    const std::string workDir = g_testEnv.getWorkDir();

    // 1. 拉起临时目标 sshd
    auto& targetSshd = g_testEnv.createProcess();
    std::string targetClientKey;
    const int sshdPort = startTargetSshd(targetSshd, sshdPath,
                                         workDir + "/target_sshd", targetClientKey);
    FUNC_ASSERT_TRUE(sshdPort > 0);

    // 2. 生成跳板用户的客户端密钥（免交互登录跳板）
    const std::string jumpClientKey = workDir + "/target_sshd/jump_client_key";
    FUNC_ASSERT_EQ(0, system(("ssh-keygen -t ed25519 -f " + jumpClientKey +
                              " -N '' -q").c_str()));

    // 3. 追加测试资产：service 端口指向临时 sshd；
    //    资产 IP 10.10.6.66 不可达，服务端直连必然失败，
    //    会话成功即证明走了 Agent 回拨（反向隧道）路径。
    //    hostname 与资产 ID 保持一致，确保 exec 直连目标能唯一匹配。
    FUNC_ASSERT_TRUE(appendFile(workDir + "/etc/agent_tokens.conf",
        "[agent:e2e-01]\n"
        "token = e2e01-secret-token\n"
        "ip = 10.10.6.66\n"
        "hostname = e2e-01\n"
        "service = ssh:ssh:" + std::to_string(sshdPort) + "\n\n"));

    // 4. 追加跳板用户（仅公钥认证，密码哈希为占位值）与全资产权限
    FUNC_ASSERT_TRUE(appendFile(workDir + "/etc/users.conf",
        "e2e = 0000000000000000000000000000000000000000000000000000000000000000:" +
        readPublicKeyLine(jumpClientKey + ".pub") + "\n"));
    FUNC_ASSERT_TRUE(appendFile(workDir + "/etc/user_permissions.conf",
        "[user:e2e]\nallowed_assets = e2e-01\ntarget_user = " + targetUser + "\n\n"));

    // 5. 启动服务端：目标认证走私钥，目标主机密钥 TOFU 到临时 known_hosts
    FUNC_ASSERT_TRUE(g_testEnv.startServerWithExtraArgs({
        "--default-target-user", "unused-fallback",
        "--default-target-key-password-file", targetClientKey + ".pass",
        "--ssh-idle-seconds", "4",
        "--recording", "required",
        "--default-target-private-key", targetClientKey,
        "--target-known-hosts-file", workDir + "/etc/target_known_hosts",
        "--target-host-key-trust-on-first-use", "true"
    }));
    FUNC_ASSERT_TRUE(g_testEnv.waitForServerReady());

    // 6. 启动 Agent 并等待注册上线
    auto& agent = g_testEnv.createProcess();
    std::vector<std::string> agentArgs =
        g_testEnv.getAgentArgs("e2e-01", "e2e01-secret-token", "e2e-01", "10.10.6.66");
    FUNC_ASSERT_TRUE(agent.start(g_testEnv.getAgentBinary(), agentArgs));
    FUNC_ASSERT_TRUE(waitForNodeOnline("e2e-01", true));

    // 注意:不加额外等待。tryDirectConnect 在直连未命中时会强制
    // refreshAssets() 重试一次,本用例同时守护该修复——若回退为只读
    // 5s 定时同步的缓存,此处会因"未找到目标"而失败。

    // 7. 经跳板建立会话并执行命令（exec 参数即直连目标资产）
    //    远端执行 echo E2E_$((40+2))_DONE，输出 E2E_42_DONE；
    //    用计算结果作断言，区别于 PTY 回显的命令原文。
    const std::string innerCmd =
        "{ sleep 2; printf '%s\\n' 'for n in 1 2 3 4 5 6; do echo output-$n; sleep 1; done; echo E2E_$((40+2))_DONE'; sleep 8; "
        "printf '%s\\n' 'exit'; sleep 2; } | "
        "ssh -F /dev/null " + std::string(std::getenv("SSHJUMP_TEST_PTY") ? "-tt" : "-T") +
        " -i " + jumpClientKey +
        " -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
        " -o IdentitiesOnly=yes -o PreferredAuthentications=publickey"
        " -p " + std::to_string(g_testEnv.getSshPort()) +
        " e2e@127.0.0.1 e2e-01";

    std::string output;
    int exitCode = -1;
    FUNC_ASSERT_TRUE(runShellCapture(innerCmd, 45, output, exitCode));
    std::cout << "\n    [e2e] ssh 客户端输出 (exit=" << exitCode << "):\n"
              << output << std::endl;

    FUNC_ASSERT_TRUE(output.find("E2E_42_DONE") != std::string::npos);
    FUNC_ASSERT_EQ(0, exitCode);
    int recordings = 0;
    for (auto& file : fs::directory_iterator(workDir + "/log/sessions/e2e")) {
        if (file.path().extension() != ".rec") continue;
        ++recordings;
        std::ifstream input(file.path(), std::ios::binary);
        const std::string rec(std::istreambuf_iterator<char>(input), {});
        FUNC_ASSERT_TRUE(rec.find("E2E_42_DONE") != std::string::npos);
        if (!std::getenv("SSHJUMP_TEST_PTY"))
            FUNC_ASSERT_TRUE(rec.find("echo E2E_") == std::string::npos);
    }
    FUNC_ASSERT_EQ(1, recordings);

    // 清理
    agent.stop();
    targetSshd.stop();
    g_testEnv.stopServer();
    g_testEnv.cleanup();
    return;
}
