/**
 * @file main.cpp
 * @brief JumpServer 风格 SSH 跳板机主程序
 * 
 * 支持多种接入方式:
 * 1. 直接指定目标: ssh admin@jump.example.com web-server-01
 * 2. 环境变量: JUMP_TARGET=web-server-01 ssh admin@jump.example.com
 * 3. 交互式菜单: ssh admin@jump.example.com
 * 4. 快捷连接: ssh admin@jump.example.com @1 (连接最近访问的第1个)
 */

#include "common.h"
#include "event_loop.h"
#include "thread_pool.h"
#include "ssh_server.h"
#include "cluster_manager.h"
#include "asset_manager.h"
#include "node_registry.h"
#include "password_utils.h"
#include "config_manager.h"

#include <getopt.h>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <system_error>
#include <sys/stat.h>

using namespace sshjump;

namespace fs = std::filesystem;

// 全局运行标志
static volatile sig_atomic_t g_running = 1;

// 信号处理
void signalHandler(int sig) {
    (void)sig;
    g_running = 0;
}

// 从文件读取 token（去除首尾空白和换行）
std::string readTokenFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Failed to read token file: " << path << '\n';
        return "";
    }
    std::string token((std::istreambuf_iterator<char>(file)),
                      std::istreambuf_iterator<char>());
    return trimString(token);
}

// 打印帮助信息
void printUsage(const char* program) {
    std::cout << "Usage: " << program << " [options]\n"
              << "\nOptions:\n"
              << "  -p, --port <port>       SSH server port (default: 2222)\n"
              << "  -a, --agent-port <port> Agent cluster port (default: 8888)\n"
              << "      --listen-address <addr>            SSH listen address (default: 0.0.0.0)\n"
              << "      --cluster-listen-address <addr>    Cluster listen address (default: 0.0.0.0)\n"
              << "      --user <name:password>             Bootstrap only if users file is missing\n"
              << "      --user-hash <name:hash>            Bootstrap hash only if users file is missing\n"
              << "      --token <token>                    Optional enrollment token for new agents\n"
              << "      --token-file <path>                Read shared cluster token from file\n"
              << "      --admin-token <token>              Admin API token (for cluster admin tool)\n"
              << "      --admin-token-file <path>          Read admin token from file\n"
              << "      --cluster-tls-cert <path>          Cluster control channel TLS certificate\n"
              << "      --cluster-tls-key <path>           Cluster control channel TLS private key\n"
              << "      --cluster-tls-ca <path>            Cluster control channel client CA (enables mTLS)\n"
              << "      --host-key-path <path>             Persistent SSH host key path\n"
              << "      --permissions-file <path>  Asset permissions (required, defaults to /etc/ssh_jump/user_permissions.conf)\n"
              << "      --session-path <dir>  Session recording directory\n"
              << "      --recording <mode>  off, optional (default), required\n"
              << "      --record-input   Opt in to recording raw input, including secrets\n"
              << "      --ssh-io-threads <n>  SSH reactor threads (default 4)\n"
              << "      --ssh-idle-seconds <n>  SSH idle timeout (default 300)\n"
              << "      --queue-capacity <n>  Pending capacity per I/O shard and setup pool\n"
              << "      --queue-timeout-ms <n>  Time limit before starting queued work\n"
              << "      --allow-shared-registration   Allow shared enrollment of unconfigured agents\n"
              << "      --default-target-key-password-file <path>  Read target private key passphrase from file\n"
              << "      --users-file <path>                Persisted users file (default: /etc/ssh_jump/users.conf)\n"
              << "      --agent-token-file <path>          Persisted agent token file (default: /etc/ssh_jump/agent_tokens.conf)\n"
              << "      --child-node <id:addr[:ssh[:cluster[:name]]]> Add child node from CLI (repeatable, IPv6 use [addr])\n"
              << "      --default-target-user <user>       Default target SSH user (required)\n"
              << "      --default-target-password <pass>   Default target SSH password\n"
              << "      --default-target-private-key <path>    Default target private key path\n"
              << "      --default-target-key-password <pass>   Default target key password\n"
              << "      --target-known-hosts-file <path>   Target known_hosts file (default: /var/lib/ssh_jump/target_known_hosts)\n"
              << "      --target-host-key-trust-on-first-use <true|false> Accept new target host keys automatically (default: false)\n"
              << "      --reverse-tunnel-port-start <port> Reverse tunnel port pool start (default: 38000)\n"
              << "      --reverse-tunnel-port-end <port>   Reverse tunnel port pool end (default: 38199)\n"
              << "      --reverse-tunnel-retries <n>       Reverse tunnel retries (default: 3)\n"
              << "      --reverse-tunnel-accept-timeout-ms <ms> Reverse tunnel accept timeout (default: 7000)\n"
              << "      --forward-task-threads <n>         Server dial workers (default: 4)\n"
              << "      --bridge-idle-timeout-seconds <n>  Alias of --ssh-idle-seconds\n"
              << "      --max-connections-per-minute <n>   SSH connection rate limit (default: 0, unlimited)\n"
              << "      --max-connections <n>            Max concurrent SSH connections (default: 10000)\n"
              << "      --pid-file <path>                  PID file path\n"
              << "      --tmux-enabled <true|false>        Enable tmux reconnect sessions (default: false)\n"
              << "      --tmux-session-prefix <prefix>     Tmux session name prefix (default: sj)\n"
              << "  -d, --daemon            Run as daemon\n"
              << "  -v, --verbose           Verbose output\n"
              << "  -h, --help              Show this help message\n"
              << "  -V, --version           Show version information\n"
              << "\nUser Access Methods:\n"
              << "  1. Direct:    ssh -t -p 2222 admin@jump.example.com web-server-01\n"
              << "  2. By name:   ssh -t -p 2222 admin@jump.example.com =123\n"
              << "  3. Interactive: ssh -p 2222 admin@jump.example.com\n"
              << "  4. Quick:     ssh -p 2222 admin@jump.example.com @1\n"
              << "  5. Reconnect (tmux): ssh -p 2222 admin@jump.example.com (auto-attach)\n"
              << "\nExamples:\n"
              << "  " << program << " --admin-token-file /etc/ssh_jump/admin_token"
              << " --permissions-file /etc/ssh_jump/user_permissions.conf"
              << " --default-target-user ops --default-target-private-key /etc/ssh_jump/target_key\n";
}

// 打印版本信息
void printVersion() {
    std::cout << "SSH Jump Server v" << VERSION << " (JumpServer Style)\n"
              << "Copyright (c) 2024\n"
              << "Features: Interactive menu, Asset management, Direct connect, Quick access\n";
}

// 守护进程化
bool daemonize() {
    pid_t pid = fork();
    if (pid < 0) {
        LOG_ERROR("Failed to fork: " + std::string(strerror(errno)));
        return false;
    }
    
    if (pid > 0) {
        exit(0);
    }
    
    if (setsid() < 0) {
        LOG_ERROR("Failed to create new session: " + std::string(strerror(errno)));
        return false;
    }
    
    signal(SIGHUP, SIG_IGN);
    
    pid = fork();
    if (pid < 0) {
        LOG_ERROR("Failed to fork: " + std::string(strerror(errno)));
        return false;
    }
    
    if (pid > 0) {
        exit(0);
    }
    
    if (chdir("/") < 0) {
        LOG_ERROR("Failed to change working directory to /: " + std::string(strerror(errno)));
        return false;
    }

    // 限制守护进程创建文件的默认权限
    umask(0077);

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

    int fd0 = open("/dev/null", O_RDONLY);
    int fd1 = open("/dev/null", O_WRONLY);
    int fd2 = open("/dev/null", O_WRONLY);

    if (fd0 < 0 || fd1 < 0 || fd2 < 0) {
        LOG_ERROR("Failed to redirect standard streams");
        return false;
    }

    // 确保标准 FD 被正确重定向，而不是依赖 open 恰好返回 0/1/2
    if (dup2(fd0, STDIN_FILENO) < 0 || dup2(fd1, STDOUT_FILENO) < 0 ||
        dup2(fd2, STDERR_FILENO) < 0) {
        LOG_ERROR("Failed to dup2 standard streams");
        return false;
    }

    if (fd0 > STDERR_FILENO) close(fd0);
    if (fd1 > STDERR_FILENO) close(fd1);
    if (fd2 > STDERR_FILENO) close(fd2);

    return true;
}

// 创建 PID 文件
bool createPidFile(const std::string& path) {
    if (path.empty()) {
        return true;
    }

    std::error_code ec;
    const fs::path pidPath(path);
    const fs::path parentPath = pidPath.parent_path();
    if (!parentPath.empty()) {
        fs::create_directories(parentPath, ec);
        if (ec) {
            LOG_ERROR("Failed to create PID directory: " + parentPath.string() +
                      ", err=" + ec.message());
            return false;
        }
    }

    std::ofstream file(path);
    if (!file.is_open()) {
        LOG_ERROR("Failed to create PID file: " + path);
        return false;
    }
    file << getpid() << '\n';
    file.close();
    return true;
}

// 删除 PID 文件
void removePidFile(const std::string& path) {
    if (path.empty()) {
        return;
    }
    unlink(path.c_str());
}

std::string defaultPidFilePath() {
    if (::geteuid() == 0) {
        return "/var/run/ssh_jump.pid";
    }

    const char* runtimeDir = std::getenv("XDG_RUNTIME_DIR");
    if (runtimeDir != nullptr && runtimeDir[0] != '\0') {
        return std::string(runtimeDir) + "/ssh_jump.pid";
    }

    return "/tmp/ssh_jump_" + std::to_string(::getuid()) + ".pid";
}

bool splitSpec(const std::string& spec, char delimiter, std::string& left, std::string& right) {
    size_t pos = spec.find(delimiter);
    if (pos == std::string::npos || pos == 0 || pos + 1 >= spec.size()) {
        return false;
    }
    left = trimString(spec.substr(0, pos));
    right = trimString(spec.substr(pos + 1));
    return !left.empty() && !right.empty();
}

bool parseChildNodeSpec(const std::string& spec, ChildNodeInfo& node) {
    const size_t firstColon = spec.find(':');
    if (firstColon == std::string::npos || firstColon == 0 || firstColon + 1 >= spec.size()) {
        return false;
    }

    node = ChildNodeInfo();
    node.nodeId = trimString(spec.substr(0, firstColon));
    std::string rest = spec.substr(firstColon + 1);
    std::string tail;

    if (rest.empty()) {
        return false;
    }

    // IPv6 地址建议使用 [addr] 包裹，避免和 ':' 字段分隔冲突。
    if (rest.front() == '[') {
        const size_t endBracket = rest.find(']');
        if (endBracket == std::string::npos || endBracket <= 1) {
            return false;
        }
        node.publicAddress = trimString(rest.substr(1, endBracket - 1));
        if (endBracket + 1 < rest.size()) {
            if (rest[endBracket + 1] != ':') {
                return false;
            }
            tail = rest.substr(endBracket + 2);
        }
    } else {
        const size_t nextColon = rest.find(':');
        if (nextColon == std::string::npos) {
            node.publicAddress = trimString(rest);
        } else {
            node.publicAddress = trimString(rest.substr(0, nextColon));
            tail = rest.substr(nextColon + 1);
        }
    }

    const auto fields = splitString(tail, ':');
    if (!fields.empty() && !trimString(fields[0]).empty()) {
        node.sshPort = safeStringToInt(trimString(fields[0]), DEFAULT_SSH_PORT);
    }
    if (fields.size() >= 2 && !trimString(fields[1]).empty()) {
        node.clusterPort = safeStringToInt(trimString(fields[1]), DEFAULT_CLUSTER_PORT);
    }
    if (fields.size() >= 3) {
        node.name = trimString(fields[2]);
    }
    if (node.name.empty()) {
        node.name = node.nodeId;
    }

    return node.isValid();
}

bool generateAndExportHostKey(enum ssh_keytypes_e keyType, int bits, const std::string& keyPath) {
    ssh_key key = nullptr;
    int rc = ssh_pki_generate(keyType, bits, &key);
    if (rc != SSH_OK || key == nullptr) {
        return false;
    }

    // 避免私钥在创建瞬间被其他用户读取
    const mode_t oldUmask = umask(0077);
    rc = ssh_pki_export_privkey_file(key, nullptr, nullptr, nullptr, keyPath.c_str());
    umask(oldUmask);
    ssh_key_free(key);

    if (rc != SSH_OK) {
        return false;
    }

    chmod(keyPath.c_str(), 0600);
    return true;
}

std::string defaultHostKeyPath() {
    if (::geteuid() == 0) {
        return SSHConfig().hostKeyPath;
    }

    const char* stateHome = std::getenv("XDG_STATE_HOME");
    if (stateHome != nullptr && stateHome[0] != '\0') {
        return std::string(stateHome) + "/ssh_jump/host_key";
    }

    const char* home = std::getenv("HOME");
    if (home != nullptr && home[0] != '\0') {
        return std::string(home) + "/.local/state/ssh_jump/host_key";
    }

    return "/tmp/ssh_jump_" + std::to_string(::getuid()) + "/host_key";
}

bool isUsableRegularFile(const std::string& path) {
    std::error_code ec;
    return fs::exists(path, ec) && fs::is_regular_file(path, ec) &&
           fs::file_size(path, ec) > 0;
}

bool ensurePersistentHostKeys(const std::string& hostKeyPath) {
    if (hostKeyPath.empty()) {
        LOG_ERROR("Host key path is empty");
        return false;
    }

    // 私钥目录和文件在创建时都应限制权限
    const mode_t oldUmask = umask(0077);

    std::error_code ec;
    const fs::path keyPath(hostKeyPath);
    const fs::path parentPath = keyPath.parent_path();
    if (!parentPath.empty()) {
        fs::create_directories(parentPath, ec);
        if (ec) {
            umask(oldUmask);
            LOG_ERROR("Failed to create host key directory: " +
                      parentPath.string() + ", err=" + ec.message());
            return false;
        }
        chmod(parentPath.c_str(), 0700);
    }

    if (!isUsableRegularFile(hostKeyPath)) {
        LOG_INFO("Generating persistent RSA host key: " + hostKeyPath);
        if (!generateAndExportHostKey(SSH_KEYTYPE_RSA, 3072, hostKeyPath)) {
            umask(oldUmask);
            LOG_ERROR("Failed to generate RSA host key: " + hostKeyPath);
            return false;
        }
    } else {
        chmod(hostKeyPath.c_str(), 0600);
    }

    const std::string ecdsaKeyPath = hostKeyPath + "_ecdsa";
    if (!isUsableRegularFile(ecdsaKeyPath)) {
        LOG_INFO("Generating persistent ECDSA host key: " + ecdsaKeyPath);
        if (!generateAndExportHostKey(SSH_KEYTYPE_ECDSA, 521, ecdsaKeyPath)) {
            LOG_WARN("Failed to generate optional ECDSA host key, fallback to RSA only");
        }
    } else {
        chmod(ecdsaKeyPath.c_str(), 0600);
    }

    umask(oldUmask);
    return true;
}

int main(int argc, char* argv[]) {
    // 默认配置（纯命令行参数驱动）
    int sshPort = DEFAULT_SSH_PORT;
    int agentPort = DEFAULT_CLUSTER_PORT;
    std::string sshListenAddr = "0.0.0.0";
    std::string clusterListenAddr = "0.0.0.0";
    std::string hostKeyPath = defaultHostKeyPath();
    std::vector<std::pair<std::string, std::string>> cliUsers;
    std::vector<std::pair<std::string, std::string>> cliUsersHash;
    std::string sharedClusterToken;
    std::string sharedClusterTokenSource;
    std::string adminApiToken;
    std::string adminApiTokenSource;
    std::string clusterTlsCertFile;
    std::string clusterTlsKeyFile;
    std::string clusterTlsCaFile;
    SSHConfig io;
    LoggingConfig recording;
    bool allowShared = false;
    std::string permissionsFile = AssetsConfig().permissionsFile;
    std::string usersFile = SecurityConfig().usersFile;
    std::string agentTokenFile = ClusterConfig().agentTokenFile;
    std::string pidFile = defaultPidFilePath();
    std::vector<ChildNodeInfo> cliChildNodes;
    std::string defaultTargetUser;
    std::string defaultTargetPassword;
    std::string defaultTargetPrivateKey;
    std::string defaultTargetKeyPassword;
    std::string targetKnownHostsFile = SecurityConfig().targetKnownHostsFile;
    bool targetHostKeyTrustOnFirstUse = false;
    int reverseTunnelPortStart = 38000;
    int reverseTunnelPortEnd = 38199;
    int reverseTunnelRetries = 3;
    int reverseTunnelAcceptTimeoutMs = 7000;
    int forwardTaskThreads = 4;
    int bridgeIdleTimeoutSeconds = 300;
    int maxConnectionsPerMinute = 0;
    int maxConnections = DEFAULT_MAX_CONNECTIONS;
    bool runAsDaemon = false;
    bool verbose = false;
    bool tmuxEnabled = false;
    std::string tmuxSessionPrefix = "sj";

    enum LongOptionValue : std::uint16_t {
        OPT_LISTEN_ADDRESS = 1000,
        OPT_CLUSTER_LISTEN_ADDRESS,
        OPT_USER,
        OPT_USER_HASH,
        OPT_SHARED_TOKEN,
        OPT_SHARED_TOKEN_FILE,
        OPT_ADMIN_TOKEN,
        OPT_ADMIN_TOKEN_FILE,
        OPT_HOST_KEY_PATH,
        OPT_CHILD_NODE,
        OPT_DEFAULT_TARGET_USER,
        OPT_DEFAULT_TARGET_PASSWORD,
        OPT_DEFAULT_TARGET_PRIVATE_KEY,
        OPT_DEFAULT_TARGET_KEY_PASSWORD,
        OPT_TARGET_KNOWN_HOSTS_FILE,
        OPT_TARGET_HOST_KEY_TRUST_ON_FIRST_USE,
        OPT_RT_PORT_START,
        OPT_RT_PORT_END,
        OPT_RT_RETRIES,
        OPT_RT_ACCEPT_TIMEOUT_MS,
        OPT_FORWARD_TASK_THREADS,
        OPT_BRIDGE_IDLE_TIMEOUT_SECONDS,
        OPT_MAX_CONNECTIONS_PER_MINUTE,
        OPT_MAX_CONNECTIONS,
        OPT_USERS_FILE,
        OPT_AGENT_TOKEN_FILE,
        OPT_CLUSTER_TLS_CERT,
        OPT_CLUSTER_TLS_KEY,
        OPT_CLUSTER_TLS_CA,
        OPT_PID_FILE,
        OPT_TMUX_ENABLED,
        OPT_TMUX_SESSION_PREFIX
    };
    
    // 命令行参数解析
    static struct option longOptions[] = {
        {"permissions-file", required_argument, nullptr, 2000},
        {"session-path", required_argument, nullptr, 2001},
        {"recording", required_argument, nullptr, 2002},
        {"record-input", no_argument, nullptr, 2003},
        {"ssh-io-threads", required_argument, nullptr, 2004},
        {"ssh-idle-seconds", required_argument, nullptr, 2005},
        {"queue-capacity", required_argument, nullptr, 2006},
        {"queue-timeout-ms", required_argument, nullptr, 2007},
        {"allow-shared-registration", no_argument, nullptr, 2008},
        {"default-target-key-password-file", required_argument, nullptr, 2009},
        {"port", required_argument, nullptr, 'p'},
        {"agent-port", required_argument, nullptr, 'a'},
        {"listen-address", required_argument, nullptr, OPT_LISTEN_ADDRESS},
        {"cluster-listen-address", required_argument, nullptr, OPT_CLUSTER_LISTEN_ADDRESS},
        {"user", required_argument, nullptr, OPT_USER},
        {"user-hash", required_argument, nullptr, OPT_USER_HASH},
        {"token", required_argument, nullptr, OPT_SHARED_TOKEN},
        {"token-file", required_argument, nullptr, OPT_SHARED_TOKEN_FILE},
        {"admin-token", required_argument, nullptr, OPT_ADMIN_TOKEN},
        {"admin-token-file", required_argument, nullptr, OPT_ADMIN_TOKEN_FILE},
        {"host-key-path", required_argument, nullptr, OPT_HOST_KEY_PATH},
        {"users-file", required_argument, nullptr, OPT_USERS_FILE},
        {"agent-token-file", required_argument, nullptr, OPT_AGENT_TOKEN_FILE},
        {"cluster-tls-cert", required_argument, nullptr, OPT_CLUSTER_TLS_CERT},
        {"cluster-tls-key", required_argument, nullptr, OPT_CLUSTER_TLS_KEY},
        {"cluster-tls-ca", required_argument, nullptr, OPT_CLUSTER_TLS_CA},
        {"child-node", required_argument, nullptr, OPT_CHILD_NODE},
        {"default-target-user", required_argument, nullptr, OPT_DEFAULT_TARGET_USER},
        {"default-target-password", required_argument, nullptr, OPT_DEFAULT_TARGET_PASSWORD},
        {"default-target-private-key", required_argument, nullptr, OPT_DEFAULT_TARGET_PRIVATE_KEY},
        {"default-target-key-password", required_argument, nullptr, OPT_DEFAULT_TARGET_KEY_PASSWORD},
        {"target-known-hosts-file", required_argument, nullptr, OPT_TARGET_KNOWN_HOSTS_FILE},
        {"target-host-key-trust-on-first-use", required_argument, nullptr, OPT_TARGET_HOST_KEY_TRUST_ON_FIRST_USE},
        {"reverse-tunnel-port-start", required_argument, nullptr, OPT_RT_PORT_START},
        {"reverse-tunnel-port-end", required_argument, nullptr, OPT_RT_PORT_END},
        {"reverse-tunnel-retries", required_argument, nullptr, OPT_RT_RETRIES},
        {"reverse-tunnel-accept-timeout-ms", required_argument, nullptr, OPT_RT_ACCEPT_TIMEOUT_MS},
        {"forward-task-threads", required_argument, nullptr, OPT_FORWARD_TASK_THREADS},
        {"bridge-idle-timeout-seconds", required_argument, nullptr, OPT_BRIDGE_IDLE_TIMEOUT_SECONDS},
        {"max-connections-per-minute", required_argument, nullptr, OPT_MAX_CONNECTIONS_PER_MINUTE},
        {"max-connections", required_argument, nullptr, OPT_MAX_CONNECTIONS},
        {"pid-file", required_argument, nullptr, OPT_PID_FILE},
        {"tmux-enabled", required_argument, nullptr, OPT_TMUX_ENABLED},
        {"tmux-session-prefix", required_argument, nullptr, OPT_TMUX_SESSION_PREFIX},
        {"daemon", no_argument, nullptr, 'd'},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {"version", no_argument, nullptr, 'V'},
        {nullptr, 0, nullptr, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "p:a:dvhV", longOptions, nullptr)) != -1) {
        switch (opt) {
            case 'p':
                sshPort = safeStringToInt(optarg, DEFAULT_SSH_PORT);
                if (sshPort <= 0 || sshPort > 65535) {
                    std::cerr << "Invalid SSH port: " << optarg << '\n';
                    return 1;
                }
                break;
            case 'a':
                agentPort = safeStringToInt(optarg, DEFAULT_CLUSTER_PORT);
                if (agentPort <= 0 || agentPort > 65535) {
                    std::cerr << "Invalid agent port: " << optarg << '\n';
                    return 1;
                }
                break;
            case OPT_LISTEN_ADDRESS:
                sshListenAddr = optarg;
                break;
            case OPT_CLUSTER_LISTEN_ADDRESS:
                clusterListenAddr = optarg;
                break;
            case OPT_USER: {
                std::string username;
                std::string password;
                if (!splitSpec(optarg, ':', username, password)) {
                    std::cerr << "Invalid --user format, expected name:password" << '\n';
                    return 1;
                }
                cliUsers.emplace_back(username, password);
                break;
            }
            case OPT_USER_HASH: {
                std::string username;
                std::string hashValue;
                if (!splitSpec(optarg, ':', username, hashValue)) {
                    std::cerr << "Invalid --user-hash format, expected name:hash" << '\n';
                    return 1;
                }
                cliUsersHash.emplace_back(username, hashValue);
                break;
            }
            case OPT_SHARED_TOKEN:
                sharedClusterToken = trimString(optarg);
                sharedClusterTokenSource = "--token";
                break;
            case OPT_SHARED_TOKEN_FILE: {
                std::string token = readTokenFromFile(trimString(optarg));
                if (token.empty()) {
                    return 1;
                }
                sharedClusterToken = token;
                sharedClusterTokenSource = "--token-file";
                break;
            }
            case OPT_ADMIN_TOKEN:
                adminApiToken = trimString(optarg);
                adminApiTokenSource = "--admin-token";
                break;
            case OPT_ADMIN_TOKEN_FILE: {
                std::string token = readTokenFromFile(trimString(optarg));
                if (token.empty()) {
                    return 1;
                }
                adminApiToken = token;
                adminApiTokenSource = "--admin-token-file";
                break;
            }
            case OPT_HOST_KEY_PATH:
                hostKeyPath = trimString(optarg);
                break;
            case 2000: permissionsFile = optarg; break;
            case 2001: recording.sessionPath = optarg; break;
            case 2002: if (std::string(optarg) != "off" && std::string(optarg) != "optional" && std::string(optarg) != "required") return 1;
                recording.sessionRecording = std::string(optarg) != "off";
                recording.recordingRequired = std::string(optarg) == "required"; break;
            case 2003: recording.recordInput = true; break;
            case 2004: io.ioThreads = safeStringToInt(optarg, 0); break;
            case 2005: bridgeIdleTimeoutSeconds = io.idleTimeout = safeStringToInt(optarg, 0); break;
            case 2006: io.queueCapacity = safeStringToInt(optarg, 0); break;
            case 2007: io.queueTimeoutMs = safeStringToInt(optarg, 0); break;
            case 2008: allowShared = true; break;
            case 2009: defaultTargetKeyPassword = readTokenFromFile(optarg); if (defaultTargetKeyPassword.empty()) return 1; break;
            case OPT_USERS_FILE:
                usersFile = trimString(optarg);
                break;
            case OPT_AGENT_TOKEN_FILE:
                agentTokenFile = trimString(optarg);
                break;
            case OPT_CLUSTER_TLS_CERT:
                clusterTlsCertFile = trimString(optarg);
                break;
            case OPT_CLUSTER_TLS_KEY:
                clusterTlsKeyFile = trimString(optarg);
                break;
            case OPT_CLUSTER_TLS_CA:
                clusterTlsCaFile = trimString(optarg);
                break;
            case OPT_CHILD_NODE: {
                ChildNodeInfo node;
                if (!parseChildNodeSpec(optarg, node)) {
                    std::cerr << "Invalid --child-node format, expected id:addr[:ssh[:cluster[:name]]] "
                              << "(IPv6 use [addr]), got: "
                              << optarg << '\n';
                    return 1;
                }
                cliChildNodes.push_back(node);
                break;
            }
            case OPT_DEFAULT_TARGET_USER:
                defaultTargetUser = optarg;
                break;
            case OPT_DEFAULT_TARGET_PASSWORD:
                defaultTargetPassword = optarg;
                break;
            case OPT_DEFAULT_TARGET_PRIVATE_KEY:
                defaultTargetPrivateKey = optarg;
                break;
            case OPT_DEFAULT_TARGET_KEY_PASSWORD:
                defaultTargetKeyPassword = optarg;
                break;
            case OPT_TARGET_KNOWN_HOSTS_FILE:
                targetKnownHostsFile = trimString(optarg);
                break;
            case OPT_TARGET_HOST_KEY_TRUST_ON_FIRST_USE: {
                const std::string value = trimString(optarg);
                if (value == "true" || value == "1" || value == "yes" || value == "on") {
                    targetHostKeyTrustOnFirstUse = true;
                } else if (value == "false" || value == "0" || value == "no" || value == "off") {
                    targetHostKeyTrustOnFirstUse = false;
                } else {
                    std::cerr << "Invalid --target-host-key-trust-on-first-use value: "
                              << optarg << '\n';
                    return 1;
                }
                break;
            }
            case OPT_RT_PORT_START:
                reverseTunnelPortStart = safeStringToInt(optarg, 38000);
                break;
            case OPT_RT_PORT_END:
                reverseTunnelPortEnd = safeStringToInt(optarg, 38199);
                break;
            case OPT_RT_RETRIES:
                reverseTunnelRetries = safeStringToInt(optarg, 3);
                break;
            case OPT_RT_ACCEPT_TIMEOUT_MS:
                reverseTunnelAcceptTimeoutMs = safeStringToInt(optarg, 7000);
                break;
            case OPT_FORWARD_TASK_THREADS:
                forwardTaskThreads = safeStringToInt(optarg, 0);
                break;
            case OPT_BRIDGE_IDLE_TIMEOUT_SECONDS:
                io.idleTimeout = bridgeIdleTimeoutSeconds = safeStringToInt(optarg, 0);
                break;
            case OPT_MAX_CONNECTIONS_PER_MINUTE:
                maxConnectionsPerMinute = safeStringToInt(optarg, 0);
                break;
            case OPT_MAX_CONNECTIONS:
                maxConnections = safeStringToInt(optarg, DEFAULT_MAX_CONNECTIONS);
                break;
            case OPT_PID_FILE:
                pidFile = trimString(optarg);
                break;
            case OPT_TMUX_ENABLED: {
                const std::string value = trimString(optarg);
                if (value == "true" || value == "1" || value == "yes" || value == "on") {
                    tmuxEnabled = true;
                } else if (value == "false" || value == "0" || value == "no" || value == "off") {
                    tmuxEnabled = false;
                } else {
                    std::cerr << "Invalid --tmux-enabled value: " << optarg << '\n';
                    return 1;
                }
                break;
            }
            case OPT_TMUX_SESSION_PREFIX:
                tmuxSessionPrefix = trimString(optarg);
                if (tmuxSessionPrefix.empty()) {
                    std::cerr << "Invalid --tmux-session-prefix value" << '\n';
                    return 1;
                }
                break;
            case 'd':
                runAsDaemon = true;
                break;
            case 'v':
                verbose = true;
                break;
            case 'h':
                printUsage(argv[0]);
                return 0;
            case 'V':
                printVersion();
                return 0;
            default:
                printUsage(argv[0]);
                return 1;
        }
    }

    if (reverseTunnelPortStart <= 0 || reverseTunnelPortStart > 65535 ||
        reverseTunnelPortEnd <= 0 || reverseTunnelPortEnd > 65535 ||
        reverseTunnelPortStart > reverseTunnelPortEnd) {
        std::cerr << "Invalid reverse tunnel port range: "
                  << reverseTunnelPortStart << "-" << reverseTunnelPortEnd << '\n';
        return 1;
    }
    if (reverseTunnelRetries <= 0 || reverseTunnelRetries > 20) {
        std::cerr << "Invalid reverse tunnel retries: " << reverseTunnelRetries << '\n';
        return 1;
    }
    if (reverseTunnelAcceptTimeoutMs <= 0 || reverseTunnelAcceptTimeoutMs > 120000) {
        std::cerr << "Invalid reverse tunnel accept timeout: " << reverseTunnelAcceptTimeoutMs << '\n';
        return 1;
    }
    if (forwardTaskThreads <= 0 || forwardTaskThreads > 256) {
        std::cerr << "Invalid forward task thread count: " << forwardTaskThreads << '\n';
        return 1;
    }
    if (bridgeIdleTimeoutSeconds <= 0 || bridgeIdleTimeoutSeconds > 86400) {
        std::cerr << "Invalid bridge idle timeout: " << bridgeIdleTimeoutSeconds << '\n';
        return 1;
    }
    if (maxConnectionsPerMinute < 0 || maxConnectionsPerMinute > 100000) {
        std::cerr << "Invalid max connections per minute: " << maxConnectionsPerMinute << '\n';
        return 1;
    }
    if (maxConnections < 1 || maxConnections > 1000000) {
        std::cerr << "Invalid max connections: " << maxConnections << '\n';
        return 1;
    }
    if (targetKnownHostsFile.empty()) {
        std::cerr << "Invalid target known_hosts file path" << '\n';
        return 1;
    }
    if (defaultTargetUser.empty()) {
        std::cerr << "--default-target-user is required" << '\n';
        return 1;
    }

    // 环境变量兜底读取 token（避免命令行泄露）
    if (sharedClusterToken.empty()) {
        const char* envToken = std::getenv("SSH_JUMP_CLUSTER_TOKEN");
        if (envToken != nullptr && envToken[0] != '\0') {
            sharedClusterToken = trimString(envToken);
            sharedClusterTokenSource = "SSH_JUMP_CLUSTER_TOKEN";
        }
    }
    if (adminApiToken.empty()) {
        const char* envAdminToken = std::getenv("SSH_JUMP_ADMIN_TOKEN");
        if (envAdminToken != nullptr && envAdminToken[0] != '\0') {
            adminApiToken = trimString(envAdminToken);
            adminApiTokenSource = "SSH_JUMP_ADMIN_TOKEN";
        }
    }

    if (io.ioThreads < 1 || io.ioThreads > 128 || io.idleTimeout < 1 || io.idleTimeout > 86400 ||
        io.queueCapacity < 1 || io.queueCapacity > 65536 || io.queueTimeoutMs < 1 ||
        io.queueTimeoutMs > 120000 || permissionsFile.empty() || usersFile.empty() ||
        (allowShared && sharedClusterToken.empty()) ||
        (allowShared && sharedClusterToken == adminApiToken)) {
        std::cerr << "Invalid I/O, file or enrollment settings\n";
        return 1;
    }
    if (recording.sessionRecording) {
        std::error_code ec;
        if (!recording.sessionPath.empty()) fs::create_directories(recording.sessionPath, ec);
        if (ec || ::access(recording.sessionPath.c_str(), W_OK | X_OK) != 0) {
            LOG_WARN("Recording directory unavailable: " + recording.sessionPath);
            if (recording.recordingRequired) return 1;
        }
    }
    if (!ensurePersistentHostKeys(hostKeyPath)) {
        std::cerr << "Failed to prepare persistent host key: "
                  << hostKeyPath << '\n';
        return 1;
    }
    
    // 设置日志级别
    if (verbose) {
        g_logLevel = LogLevel::DEBUG;
    }
    
    // 打印版本信息
    printVersion();
    std::cout << '\n';

#ifdef SSHJUMP_USE_FOLLY
    LOG_INFO("Performance optimization: Folly enabled");
#else
    LOG_INFO("Performance optimization: Folly disabled (std fallback)");
#endif
    
    // 初始化 libssh
    int ret = ssh_init();
    if (ret != SSH_OK) {
        LOG_FATAL("Failed to initialize libssh");
        return 1;
    }
    
    // 将命令行参数写入运行配置（不读取配置文件）
    auto& configManager = ConfigManager::getInstance();
    configManager.updateServerConfig([&](ServerConfig& config) {
        config.ssh.listenAddress = sshListenAddr;
        config.ssh.port = sshPort;
        config.ssh.hostKeyPath = hostKeyPath;

        config.cluster.listenAddress = clusterListenAddr;
        config.cluster.port = agentPort;
        config.cluster.agentTokenFile = agentTokenFile;
        config.cluster.tlsEnabled = !clusterTlsCertFile.empty() && !clusterTlsKeyFile.empty();
        config.cluster.tlsCertFile = clusterTlsCertFile;
        config.cluster.tlsKeyFile = clusterTlsKeyFile;
        config.cluster.tlsCaFile = clusterTlsCaFile;
        config.cluster.reverseTunnelPortStart = reverseTunnelPortStart;
        config.cluster.reverseTunnelPortEnd = reverseTunnelPortEnd;
        config.cluster.reverseTunnelRetries = reverseTunnelRetries;
        config.cluster.reverseTunnelAcceptTimeoutMs = reverseTunnelAcceptTimeoutMs;
        config.cluster.forwardTaskThreads = forwardTaskThreads;
        config.cluster.bridgeIdleTimeoutSeconds = bridgeIdleTimeoutSeconds;

        config.assets.permissionsFile = permissionsFile;
        config.ssh.ioThreads = io.ioThreads;
        config.ssh.idleTimeout = io.idleTimeout;
        config.ssh.queueCapacity = io.queueCapacity;
        config.ssh.queueTimeoutMs = io.queueTimeoutMs;
        config.logging = recording;

        config.security.usersFile = usersFile;
        config.security.defaultTargetUser = defaultTargetUser;
        config.security.defaultTargetPassword = defaultTargetPassword;
        config.security.defaultTargetPrivateKey = defaultTargetPrivateKey;
        config.security.defaultTargetPrivateKeyPassword = defaultTargetKeyPassword;
        config.security.targetKnownHostsFile = targetKnownHostsFile;
        config.security.targetHostKeyTrustOnFirstUse = targetHostKeyTrustOnFirstUse;
        config.security.maxConnectionsPerMinute = maxConnectionsPerMinute;
        config.security.maxConnections = maxConnections;

        config.tmux.enabled = tmuxEnabled;
        config.tmux.sessionPrefix = tmuxSessionPrefix;

        config.management.childNodesFile = ManagementConfig().childNodesFile;
    });

    std::error_code fileEc;
    auto status = fs::symlink_status(usersFile, fileEc);
    const bool bootstrap = status.type() == fs::file_type::not_found &&
        (!fileEc || fileEc == std::errc::no_such_file_or_directory);
    if (!bootstrap && (fileEc || !fs::is_regular_file(status) || !configManager.loadUsers(usersFile))) {
        LOG_FATAL("Cannot load user database, refusing to overwrite " + usersFile);
        return 1;
    }
    if (bootstrap) {
        for (const auto& spec : cliUsers) {
            auto hash = security::hashPasswordPbkdf2(spec.second);
            if (hash.empty()) return 1;
            cliUsersHash.emplace_back(spec.first, std::move(hash));
        }
        if (cliUsersHash.empty()) {
            LOG_FATAL("Missing users file. Initialize accounts first.");
            return 1;
        }
        configManager.updateServerConfig([&](ServerConfig& config) {
            for (const auto& spec : cliUsersHash) {
                UserAuthInfo user;
                user.username = spec.first;
                user.passwordHash = spec.second;
                config.users.emplace(user.username, user);
            }
        });
        if (!configManager.persistUsers()) return 1;
    } else if (!cliUsers.empty() || !cliUsersHash.empty()) {
        LOG_WARN("Ignoring bootstrap arguments because the users file already exists");
    }

    const auto currentConfig = configManager.getServerConfig();
    if (currentConfig.users.empty()) {
        LOG_FATAL("No users configured. Use --user or --user-hash to bootstrap at least one account.");
        ssh_finalize();
        return 1;
    }

    if (!configManager.validate()) {
        LOG_FATAL("Invalid runtime configuration from command line arguments");
        ssh_finalize();
        return 1;
    }
    
    // 守护进程化
    if (runAsDaemon) {
        LOG_INFO("Running as daemon...");
        if (!daemonize()) {
            LOG_FATAL("Failed to daemonize");
            ssh_finalize();
            return 1;
        }
    }
    
    // 创建 PID 文件
    if (!createPidFile(pidFile)) {
        LOG_WARN("Failed to create PID file");
    }
    
    // 设置信号处理
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    signal(SIGPIPE, SIG_IGN);
    
    // 创建事件循环
    auto eventLoop = EventLoopFactory::create(EventLoopFactory::Type::EPOLL);
    auto epollLoop = std::dynamic_pointer_cast<EpollEventLoop>(eventLoop);
    if (epollLoop && !epollLoop->initialize()) {
        LOG_FATAL("Failed to initialize event loop");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }
    
    // 创建并启动集群管理器 (用于内网机器注册)
    auto clusterManager = std::make_shared<ClusterManager>();
    const auto runtimeConfig = configManager.getServerConfig();
    const auto& clusterConfig = runtimeConfig.cluster;
    if (!clusterManager->initialize(clusterConfig.listenAddress, clusterConfig.port, eventLoop)) {
        LOG_FATAL("Failed to initialize cluster manager");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }

    if (clusterConfig.tlsEnabled) {
        if (!clusterManager->setTlsOptions(clusterConfig.tlsCertFile,
                                           clusterConfig.tlsKeyFile,
                                           clusterConfig.tlsCaFile)) {
            LOG_FATAL("Failed to configure cluster TLS");
            removePidFile(pidFile);
            ssh_finalize();
            return 1;
        }
    }

    clusterManager->setReverseTunnelOptions(
        clusterConfig.reverseTunnelPortStart,
        clusterConfig.reverseTunnelPortEnd,
        clusterConfig.reverseTunnelRetries,
        clusterConfig.reverseTunnelAcceptTimeoutMs);
    clusterManager->setForwardRuntimeOptions(
        clusterConfig.forwardTaskThreads,
        clusterConfig.bridgeIdleTimeoutSeconds);

    if (!clusterConfig.agentTokenFile.empty()) {
        std::error_code tokenEc;
        const auto tokenStatus = fs::symlink_status(clusterConfig.agentTokenFile, tokenEc);
        if (fs::is_regular_file(tokenStatus) && !tokenEc) {
            if (!clusterManager->loadAgentTokens(clusterConfig.agentTokenFile)) {
                LOG_ERROR("Failed to load agent token file: " + clusterConfig.agentTokenFile);
                removePidFile(pidFile);
                return 1;
            }
        } else if (tokenStatus.type() == fs::file_type::not_found &&
                   (!tokenEc || tokenEc == std::errc::no_such_file_or_directory)) {
            clusterManager->setAgentTokenFilePath(clusterConfig.agentTokenFile);
        } else {
            LOG_FATAL("Invalid or unreadable agent token file");
            removePidFile(pidFile);
            return 1;
        }
    }

    if (allowShared) {
        clusterManager->setSharedToken(sharedClusterToken);
        LOG_INFO("Loaded shared cluster token from " +
                 (sharedClusterTokenSource.empty() ? std::string("unknown source")
                                                   : sharedClusterTokenSource));
    }

    if (!adminApiToken.empty()) {
        clusterManager->setAdminToken(adminApiToken);
        LOG_INFO("Loaded admin API token from " +
                 (adminApiTokenSource.empty() ? std::string("unknown source")
                                              : adminApiTokenSource));
    }
    
    if (adminApiToken.empty()) {
        LOG_FATAL("No admin API token configured. Provide --admin-token.");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }
    
    if (!clusterManager->start()) {
        LOG_FATAL("Failed to start cluster manager");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }
    
    LOG_INFO("Cluster Manager started on port " + std::to_string(clusterConfig.port));
    
    // 创建资产管理器
    auto assetManager = std::make_shared<AssetManager>();
    assetManager->initialize(clusterManager);
    const bool permissionsLoaded =
        assetManager->loadUserPermissions(runtimeConfig.assets.permissionsFile);

    // 创建并加载子节点注册表（公网管理节点配置，纯 CLI）
    auto nodeRegistry = std::make_shared<ChildNodeRegistry>();
    for (const auto& node : cliChildNodes) {
        if (!nodeRegistry->createNode(node, true)) {
            LOG_WARN("Failed to create CLI child node: " + node.nodeId);
        }
    }
    LOG_INFO("Child node registry ready, count=" + std::to_string(nodeRegistry->size()));
    
    if (!permissionsLoaded) {
        LOG_FATAL("A valid permissions file is required. No assets granted.");
        clusterManager->stop();
        removePidFile(pidFile);
        return 1;
    }

    // 创建并启动 SSH 服务器
    auto sshServer = std::make_unique<SSHServer>();
    const auto& sshConfig = runtimeConfig.ssh;
    sshServer->setMaxConnections(runtimeConfig.security.maxConnections);
    if (!sshServer->initialize(sshConfig.listenAddress, sshConfig.port, sshConfig.hostKeyPath, eventLoop)) {
        LOG_FATAL("Failed to initialize SSH server");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }
    
    // 设置集群管理器和资产管理器
    sshServer->setClusterManager(clusterManager);
    sshServer->setAssetManager(assetManager);
    sshServer->setNodeRegistry(nodeRegistry);
    const int rateLimitPerMinute = runtimeConfig.security.maxConnectionsPerMinute;
    sshServer->setConnectionRateLimitPerMinute(rateLimitPerMinute);

    if (rateLimitPerMinute <= 0) {
        LOG_INFO("Connection rate limit disabled");
    } else {
        LOG_INFO("Connection rate limit set to " +
                 std::to_string(rateLimitPerMinute) +
                 " per minute per IP");
    }
    
    if (!sshServer->start()) {
        LOG_FATAL("Failed to start SSH server");
        removePidFile(pidFile);
        ssh_finalize();
        return 1;
    }
    
    LOG_INFO("SSH Server started on port " + std::to_string(sshConfig.port));
    LOG_INFO("JumpServer-style interactive access enabled");
    LOG_INFO("Direct connect: ssh -p " + std::to_string(sshConfig.port) + " username@<server> <asset>");
    LOG_INFO("Interactive: ssh -p " + std::to_string(sshConfig.port) + " username@<server>");
    
    // 定时采集运行指标。会话截止时间由所属 I/O 线程执行。
    TimerThread cleanupTimer;
    cleanupTimer.start();
    cleanupTimer.scheduleRepeat(std::chrono::seconds(30), [&sshServer]() {
        sshServer->reportMetrics();
    });
    
    // 主事件循环

    while (g_running != 0) {
        eventLoop->poll(100);  // 100ms 超时
    }
    
    LOG_INFO("Shutting down...");
    
    // 停止服务
    LOG_INFO("Stopping services...");
    
    cleanupTimer.stop();
    sshServer->stop();
    clusterManager->stop();
    
    removePidFile(pidFile);
    ssh_finalize();
    
    LOG_INFO("SSH Jump Server stopped");
    
    return 0;
}
