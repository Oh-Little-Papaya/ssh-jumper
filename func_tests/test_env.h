/**
 * @file test_env.h
 * @brief 测试环境管理
 */

#ifndef TEST_ENV_H
#define TEST_ENV_H

#include "func_test_framework.h"
#include <fstream>
#include <memory>
#include <thread>
#include <atomic>
#include <csignal>
#include <cerrno>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

namespace func_test {

// 获取一个可用的本地回环端口（绑定到 0 后读取实际端口）
inline int findAvailablePort() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        close(fd);
        return -1;
    }

    int port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

// 测试配置
struct TestConfig {
    std::string workDir;
    int sshPort = 22222;        // 测试用 SSH 端口
    int clusterPort = 28888;    // 测试用集群端口
    std::string serverBinary;
    std::string agentBinary;
    std::string adminBinary;
    std::string clusterToken = "cluster-test-token";
    std::string adminToken = "admin-test-token";
    std::string adminUser = "admin";
    std::string adminPassword = "Admin123!";

    static std::string executableDir() {
        char path[4096] = {0};
        const ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
        if (len <= 0) {
            return ".";
        }
        path[len] = '\0';
        return fs::path(path).parent_path().string();
    }
    
    TestConfig() {
        const std::string binDir = executableDir();
        workDir = "/tmp/ssh_jump_func_test_" + std::to_string(getpid());
        serverBinary = (fs::path(binDir) / "ssh_jump_server").string();
        agentBinary = (fs::path(binDir) / "ssh_jump_agent").string();
        adminBinary = (fs::path(binDir) / "ssh_jump_cluster_admin_tool").string();
        sshPort = findAvailablePort();      // 动态端口，避免固定端口冲突
        clusterPort = findAvailablePort();
        if (sshPort < 0) {
            sshPort = 15022;
        }
        if (clusterPort < 0 || clusterPort == sshPort) {
            clusterPort = 15088;
        }
    }
};

// 进程管理
class ProcessManager {
public:
    ProcessManager() : pid_(-1) {}
    
    ~ProcessManager() {
        stop();
    }
    
    bool start(const std::string& cmd, const std::vector<std::string>& args) {
        if (!fs::exists(cmd)) {
            return false;
        }

        pid_ = fork();
        if (pid_ < 0) {
            return false;
        }
        
        if (pid_ == 0) {
            // 子进程
            std::vector<char*> argv;
            argv.push_back(const_cast<char*>(cmd.c_str()));
            for (const auto& arg : args) {
                argv.push_back(const_cast<char*>(arg.c_str()));
            }
            argv.push_back(nullptr);
            
            // 注意: 保留 stdout/stderr 以便查看日志
            // 生产环境可以重定向到文件
            
            execv(cmd.c_str(), argv.data());
            _exit(1);
        }
        
        // 父进程：轮询确认进程没有立即退出（最多 1 秒）
        for (int i = 0; i < 20; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            if (!isRunning()) {
                return false;
            }
        }
        return true;
    }
    
    bool isRunning() {
        if (pid_ < 0) return false;

        int status = 0;
        pid_t ret = waitpid(pid_, &status, WNOHANG);
        if (ret == 0) {
            return (kill(pid_, 0) == 0);
        }

        if (ret == pid_) {
            pid_ = -1;
            return false;
        }

        if (ret < 0 && errno == ECHILD) {
            pid_ = -1;
            return false;
        }

        return false;
    }
    
    void stop() {
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            // 等待进程结束，带超时
            int status;
            int ret = waitpid(pid_, &status, WNOHANG);
            int waitCount = 0;
            while (ret == 0 && waitCount < 50) {  // 最多等 5 秒
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                ret = waitpid(pid_, &status, WNOHANG);
                waitCount++;
            }
            if (ret == 0) {
                // 进程仍在运行，强制终止
                kill(pid_, SIGKILL);
                waitpid(pid_, &status, 0);
            }
            pid_ = -1;
        }
    }
    
    pid_t getPid() const { return pid_; }
    
private:
    pid_t pid_;
};

// 测试环境
class TestEnvironment {
public:
    TestEnvironment() {}
    
    ~TestEnvironment() {
        cleanup();
    }
    
    bool setup() {
        // 清理之前的工作目录
        cleanup();
        
        // 创建工作目录
        fs::create_directories(config_.workDir);

        // 创建配置目录
        fs::create_directories(config_.workDir + "/etc");
        fs::create_directories(config_.workDir + "/log");
        fs::create_directories(config_.workDir + "/run");
        
        // 创建主机密钥
        generateHostKey();

        // 创建集群控制通道 TLS 证书
        generateClusterTlsCerts();
        
        // 创建配置文件
        createServerConfig();
        createAgentTokens();
        createUserPermissions();
        createUsersConfig();
        
        return true;
    }
    
    void cleanup() {
        // 停止所有进程（包括测试内额外注册的进程）
        stopServer();
        stopAgent();
        for (const auto& pm : extraProcesses_) {
            if (pm) {
                pm->stop();
            }
        }
        extraProcesses_.clear();
        
        // 清理工作目录
        if (fs::exists(config_.workDir)) {
            fs::remove_all(config_.workDir);
        }
    }
    
    bool startServer() {
        return serverProcess_.start(config_.serverBinary, buildServerArgs(false));
    }

    // 启用 mTLS 启动服务端（--cluster-tls-ca 要求 Agent/管理工具提供客户端证书）
    bool startServerWithMtls() {
        return serverProcess_.start(config_.serverBinary, buildServerArgs(true));
    }

    // 以标准参数 + 额外 CLI 参数启动服务端（E2E 等需要追加参数的场景）
    bool startServerWithExtraArgs(const std::vector<std::string>& extraArgs) {
        std::vector<std::string> args = buildServerArgs(false);
        args.insert(args.end(), extraArgs.begin(), extraArgs.end());
        return serverProcess_.start(config_.serverBinary, args);
    }
    
    void stopServer() {
        serverProcess_.stop();
    }
    
    bool isServerRunning() {
        return serverProcess_.isRunning();
    }
    
    bool startAgent(const std::string& agentId, const std::string& token,
                    const std::string& hostname) {
        std::string agentIp = "10.10.99.99";
        if (agentId == "web-01") {
            agentIp = "10.10.0.11";
        } else if (agentId == "web-02") {
            agentIp = "10.10.0.12";
        } else if (agentId == "db-01") {
            agentIp = "10.10.0.13";
        }

        std::vector<std::string> args = {
            "-s", "127.0.0.1",
            "-p", std::to_string(config_.clusterPort),
            "-i", agentId,
            "-t", token,
            "-n", hostname,
            "-I", agentIp,
            "--cluster-tls",
            "--cluster-tls-ca", clusterCaFile_
        };
        return agentProcess_.start(config_.agentBinary, args);
    }
    
    void stopAgent() {
        agentProcess_.stop();
    }
    
    bool isAgentRunning() {
        return agentProcess_.isRunning();
    }

    void setBinaries(const std::string& serverBinary,
                     const std::string& agentBinary,
                     const std::string& adminBinary = "") {
        config_.serverBinary = serverBinary;
        config_.agentBinary = agentBinary;
        if (!adminBinary.empty()) {
            config_.adminBinary = adminBinary;
        }
    }
    
    std::string getWorkDir() const { return config_.workDir; }
    int getSshPort() const { return config_.sshPort; }
    int getClusterPort() const { return config_.clusterPort; }
    const std::string& getClusterToken() const { return config_.clusterToken; }
    int getServerPid() const { return serverProcess_.getPid(); }
    int getAgentPid() const { return agentProcess_.getPid(); }
    const std::string& getServerBinary() const { return config_.serverBinary; }
    const std::string& getAgentBinary() const { return config_.agentBinary; }
    const std::string& getAdminBinary() const { return config_.adminBinary; }
    const std::string& getClusterCaFile() const { return clusterCaFile_; }
    const std::string& getClientCertFile() const { return clientCertFile_; }
    const std::string& getClientKeyFile() const { return clientKeyFile_; }

    std::vector<std::string> getAgentArgs(const std::string& agentId,
                                          const std::string& token,
                                          const std::string& hostname,
                                          const std::string& ip) const {
        return {
            "-s", "127.0.0.1",
            "-p", std::to_string(config_.clusterPort),
            "-i", agentId,
            "-t", token,
            "-n", hostname,
            "-I", ip,
            "--cluster-tls",
            "--cluster-tls-ca", clusterCaFile_
        };
    }

    // 带客户端证书的 Agent 启动参数（用于 mTLS 场景）
    std::vector<std::string> getAgentMtlsArgs(const std::string& agentId,
                                              const std::string& token,
                                              const std::string& hostname,
                                              const std::string& ip) const {
        std::vector<std::string> args = getAgentArgs(agentId, token, hostname, ip);
        args.push_back("--cluster-tls-cert");
        args.push_back(clientCertFile_);
        args.push_back("--cluster-tls-key");
        args.push_back(clientKeyFile_);
        return args;
    }

    // 注册额外的子进程，确保 cleanup 时一起停止
    ProcessManager& createProcess() {
        extraProcesses_.push_back(std::make_unique<ProcessManager>());
        return *extraProcesses_.back();
    }

    // 等待集群端口可连接（服务器 readiness probe）
    bool waitForServerReady(std::chrono::seconds timeout = std::chrono::seconds(10)) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (canConnectToClusterPort()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return canConnectToClusterPort();
    }

    // mtls=true 时管理工具携带客户端证书（服务端启用 --cluster-tls-ca 的场景）
    bool isNodeOnline(const std::string& agentId, bool mtls = false) {
        std::string output;
        int exitCode = -1;
        std::vector<std::string> args = {"--server", "127.0.0.1",
                                         "--port", std::to_string(config_.clusterPort),
                                         "--admin-token", config_.adminToken,
                                         "--tls-ca", clusterCaFile_};
        if (mtls) {
            args.push_back("--tls-cert");
            args.push_back(clientCertFile_);
            args.push_back("--tls-key");
            args.push_back(clientKeyFile_);
        }
        args.push_back("--list-nodes");
        if (!runAdminTool(args, output, exitCode) || exitCode != 0) {
            return false;
        }

        std::stringstream ss(output);
        std::string line;
        while (std::getline(ss, line)) {
            if (line.rfind(agentId + "\t", 0) == 0) {
                return line.size() >= 4 && line.substr(line.size() - 3) == "yes";
            }
        }
        return false;
    }

    bool runAdminTool(const std::vector<std::string>& args,
                      std::string& output,
                      int& exitCode) {
        output.clear();
        exitCode = -1;

        if (!fs::exists(config_.adminBinary)) {
            return false;
        }

        int pipeFds[2] = {-1, -1};
        if (pipe(pipeFds) != 0) {
            return false;
        }

        pid_t pid = fork();
        if (pid < 0) {
            close(pipeFds[0]);
            close(pipeFds[1]);
            return false;
        }

        if (pid == 0) {
            dup2(pipeFds[1], STDOUT_FILENO);
            dup2(pipeFds[1], STDERR_FILENO);
            close(pipeFds[0]);
            close(pipeFds[1]);

            std::vector<char*> argv;
            argv.push_back(const_cast<char*>(config_.adminBinary.c_str()));
            for (const auto& arg : args) {
                argv.push_back(const_cast<char*>(arg.c_str()));
            }
            argv.push_back(nullptr);
            execv(config_.adminBinary.c_str(), argv.data());
            _exit(127);
        }

        close(pipeFds[1]);

        char buffer[1024];
        ssize_t n = 0;
        while ((n = read(pipeFds[0], buffer, sizeof(buffer))) > 0) {
            output.append(buffer, static_cast<size_t>(n));
        }
        close(pipeFds[0]);

        int status = 0;
        if (waitpid(pid, &status, 0) == pid) {
            if (WIFEXITED(status)) {
                exitCode = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                exitCode = 128 + WTERMSIG(status);
            }
        }

        return true;
    }
    
private:
    bool canConnectToClusterPort() {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            return false;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(config_.clusterPort));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        const int ret = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        close(fd);
        return ret == 0;
    }

    void generateHostKey() {
        std::string keyPath = config_.workDir + "/etc/host_key";
        std::string cmd = "ssh-keygen -t rsa -b 2048 -f " + keyPath + " -N '' -q";
        system(cmd.c_str());
        
        // 同时生成 ECDSA 密钥
        std::string ecdsaKeyPath = config_.workDir + "/etc/host_key_ecdsa";
        std::string ecdsaCmd = "ssh-keygen -t ecdsa -b 256 -f " + ecdsaKeyPath + " -N '' -q";
        system(ecdsaCmd.c_str());
    }

    void generateClusterTlsCerts() {
        clusterCaFile_ = config_.workDir + "/etc/cluster_ca.pem";
        clusterCaKeyFile_ = config_.workDir + "/etc/cluster_ca_key.pem";
        clusterCertFile_ = config_.workDir + "/etc/cluster_cert.pem";
        clusterKeyFile_ = config_.workDir + "/etc/cluster_key.pem";
        clientCertFile_ = config_.workDir + "/etc/cluster_client_cert.pem";
        clientKeyFile_ = config_.workDir + "/etc/cluster_client_key.pem";

        const std::string serverCsr = config_.workDir + "/etc/cluster_server.csr";
        const std::string clientCsr = config_.workDir + "/etc/cluster_client.csr";
        const std::string sanExtFile = config_.workDir + "/etc/cluster_san.ext";

        // 服务端证书 SAN 扩展（覆盖 127.0.0.1 / localhost，与客户端 --server 校验一致）
        {
            std::ofstream ext(sanExtFile);
            ext << "subjectAltName=DNS:localhost,IP:127.0.0.1\n";
        }

        // 1) 测试 CA（自签根证书）
        // 2) 服务端证书（CA 签发，带 SAN）
        // 3) 客户端证书（CA 签发，用于 mTLS 场景的 Agent/管理工具）
        const std::vector<std::string> cmds = {
            "openssl req -x509 -newkey rsa:2048 -keyout " + clusterCaKeyFile_ +
                " -out " + clusterCaFile_ +
                " -days 1 -nodes -subj '/CN=ssh-jump-func-test-ca' 2>/dev/null",
            "openssl req -newkey rsa:2048 -keyout " + clusterKeyFile_ +
                " -out " + serverCsr +
                " -nodes -subj '/CN=localhost' 2>/dev/null",
            "openssl x509 -req -in " + serverCsr +
                " -CA " + clusterCaFile_ + " -CAkey " + clusterCaKeyFile_ +
                " -CAcreateserial -out " + clusterCertFile_ +
                " -days 1 -extfile " + sanExtFile + " 2>/dev/null",
            "openssl req -newkey rsa:2048 -keyout " + clientKeyFile_ +
                " -out " + clientCsr +
                " -nodes -subj '/CN=ssh-jump-func-test-client' 2>/dev/null",
            "openssl x509 -req -in " + clientCsr +
                " -CA " + clusterCaFile_ + " -CAkey " + clusterCaKeyFile_ +
                " -CAcreateserial -out " + clientCertFile_ +
                " -days 1 2>/dev/null",
        };
        for (const auto& cmd : cmds) {
            const int rc = system(cmd.c_str());
            if (rc != 0) {
                std::cerr << "[WARN] Failed to generate cluster TLS certs, rc=" << rc
                          << ", cmd=" << cmd << "\n";
            }
        }
    }

    std::vector<std::string> buildServerArgs(bool mtls) const {
        std::vector<std::string> args = {
            "-p", std::to_string(config_.sshPort),
            "-a", std::to_string(config_.clusterPort),
            "--listen-address", "127.0.0.1",
            "--cluster-listen-address", "127.0.0.1",
            "--token", config_.clusterToken,
            "--admin-token", config_.adminToken,
            "--host-key-path", config_.workDir + "/etc/host_key",
            "--permissions-file", config_.workDir + "/etc/user_permissions.conf",
            "--session-path", config_.workDir + "/log/sessions",
            "--users-file", config_.workDir + "/etc/users.conf",
            "--agent-token-file", config_.workDir + "/etc/agent_tokens.conf",
            "--pid-file", config_.workDir + "/run/ssh_jump.pid",
            "--default-target-user", "root",
            "--cluster-tls-cert", clusterCertFile_,
            "--cluster-tls-key", clusterKeyFile_,
            "--user", config_.adminUser + ":" + config_.adminPassword
        };
        if (mtls) {
            args.push_back("--cluster-tls-ca");
            args.push_back(clusterCaFile_);
        }
        return args;
    }
    
    void createServerConfig() {
        std::ofstream file(config_.workDir + "/etc/server.conf");
        file << "[ssh]\n";
        file << "listen_address = 127.0.0.1\n";
        file << "port = " << config_.sshPort << "\n";
        file << "host_key_path = " << config_.workDir << "/etc/host_key\n";
        file << "auth_methods = publickey,password\n";
        file << "\n";
        file << "[cluster]\n";
        file << "listen_address = 127.0.0.1\n";
        file << "port = " << config_.clusterPort << "\n";
        file << "agent_token_file = " << config_.workDir << "/etc/agent_tokens.conf\n";
        file << "heartbeat_interval = 5\n";
        file << "\n";
        file << "[assets]\n";
        file << "permissions_file = " << config_.workDir << "/etc/user_permissions.conf\n";
        file << "\n";
        file << "[logging]\n";
        file << "level = debug\n";
        file << "log_file = " << config_.workDir << "/log/server.log\n";
        file << "audit_log = " << config_.workDir << "/log/audit.log\n";
        file << "\n";
        file << "[security]\n";
        file << "users_file = " << config_.workDir << "/etc/users.conf\n";
        file.close();
    }
    
    void createAgentTokens() {
        std::ofstream file(config_.workDir + "/etc/agent_tokens.conf");
        file << "# Agent tokens with static IP (avoid loopback auto-detection in tests)\n";
        file << "[agent:web-01]\n";
        file << "token = web01-secret-token\n";
        file << "ip = 10.10.0.11\n";
        file << "hostname = web-server-01\n";
        file << "\n";

        file << "[agent:web-02]\n";
        file << "token = web02-secret-token\n";
        file << "ip = 10.10.0.12\n";
        file << "hostname = web-server-02\n";
        file << "\n";

        file << "[agent:db-01]\n";
        file << "token = db01-secret-token\n";
        file << "ip = 10.10.0.13\n";
        file << "hostname = db-server-01\n";
        file << "\n";
        file.close();
    }
    
    void createUserPermissions() {
        std::ofstream file(config_.workDir + "/etc/user_permissions.conf");
        file << "# User permissions\n";
        file << "[user:admin]\n";
        file << "allow_all = true\n";
        file << "\n";
        file << "[user:developer]\n";
        file << "allowed_patterns = web-*\n";
        file << "max_sessions = 5\n";
        file.close();
    }
    
    void createUsersConfig() {
        // 创建用户认证配置文件
        std::ofstream file(config_.workDir + "/etc/users.conf");
        file << "# User authentication configuration\n";
        file << "# Format: username = password_hash (SHA256)\n";
        file << "\n";
        file << "# admin user, password: unit-test-fixture-only\n";
        file << "admin = cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c\n";
        file << "\n";
        file << "# test user, password: test123\n";
        file << "test = 6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090\n";
        file.close();
    }
    
    TestConfig config_;
    ProcessManager serverProcess_;
    ProcessManager agentProcess_;
    std::vector<std::unique_ptr<ProcessManager>> extraProcesses_;

    // 集群控制通道 TLS 测试证书路径
    std::string clusterCaFile_;
    std::string clusterCaKeyFile_;
    std::string clusterCertFile_;
    std::string clusterKeyFile_;
    std::string clientCertFile_;
    std::string clientKeyFile_;
};

// 全局测试环境
inline TestEnvironment g_testEnv;

} // namespace func_test

#endif // TEST_ENV_H
