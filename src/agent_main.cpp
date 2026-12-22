/**
 * @file agent_main.cpp
 * @brief 内网机器Agent客户端主程序
 * 
 * 此程序运行在内网机器上，用于向跳板机注册并提供服务
 */

#include "common.h"
#include "cluster_manager.h"

#include <getopt.h>
#include <sys/stat.h>

using namespace sshjump;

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
              << "  -s, --server <addr>     Jump server address (required)\n"
              << "  -p, --port <port>       Jump server cluster port (default: 8888)\n"
              << "  -i, --id <id>           Agent ID (default: auto-generated)\n"
              << "  -t, --token <token>     Authentication token (required)\n"
              << "      --token-file <path> Read authentication token from file\n"
              << "  -n, --hostname <name>   Hostname to register\n"
              << "  -I, --ip <ip>           Local IP address to report (auto-detect if not set)\n"
              << "      --forward-task-threads <n>  Dial workers (4)\n"
              << "      --bridge-idle-timeout-seconds <n>  Relay idle limit (300)\n"
              << "      --queue-capacity <n>  Pending dial limit (256)\n"
              << "      --queue-timeout-ms <n>  Max queue time (3000)\n"
              << "      --cluster-tls       Use TLS for control channel\n"
              << "      --cluster-tls-ca <path> CA certificate for verifying server (required with --cluster-tls if server uses non-system CA)\n"
              << "      --cluster-tls-cert <path> Client certificate for mTLS (requires --cluster-tls-key)\n"
              << "      --cluster-tls-key <path> Client private key for mTLS (requires --cluster-tls-cert)\n"
              << "  -d, --daemon            Run as daemon\n"
              << "  -v, --verbose           Verbose output\n"
              << "  -h, --help              Show this help message\n"
              << "  -V, --version           Show version information\n"
              << "\nExamples:\n"
              << "  " << program << " -s jump.example.com --token-file /etc/ssh_jump/node_token\n"
              << "  " << program << " -s 192.168.1.100 -p 8888 -i web-01 --token-file /etc/ssh_jump/node_token -I 192.168.1.10\n"
              << "  " << program << " -s jump.example.com --token-file /etc/ssh_jump/node_token -d\n";
}

// 打印版本信息
void printVersion() {
    std::cout << "SSH Jump Agent v" << VERSION << "\n"
              << "Copyright (c) 2024\n";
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

    const int fd0 = open("/dev/null", O_RDONLY);
    const int fd1 = open("/dev/null", O_WRONLY);
    const int fd2 = open("/dev/null", O_WRONLY);
    if (fd0 < 0 || fd1 < 0 || fd2 < 0) {
        LOG_ERROR("Failed to redirect standard streams");
        return false;
    }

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

int main(int argc, char* argv[]) {
    // 配置参数
    std::string serverAddr;
    int serverPort = DEFAULT_CLUSTER_PORT;
    int threads = 4, idle = 300, capacity = 256, queueMs = 3000;
    std::string agentId = generateUUID().substr(0, 8);
    std::string authToken;
    std::string hostname;
    std::string localIp;
    bool useClusterTls = false;
    std::string clusterTlsCaFile;
    std::string clusterTlsCertFile;
    std::string clusterTlsKeyFile;
    bool runAsDaemon = false;
    bool verbose = false;
    
    // 命令行参数解析
    static struct option longOptions[] = {
        {"server", required_argument, nullptr, 's'},
        {"port", required_argument, nullptr, 'p'},
        {"id", required_argument, nullptr, 'i'},
        {"token", required_argument, nullptr, 't'},
        {"token-file", required_argument, nullptr, 1001},
        {"hostname", required_argument, nullptr, 'n'},
        {"ip", required_argument, nullptr, 'I'},
        {"forward-task-threads", required_argument, nullptr, 1006},
        {"bridge-idle-timeout-seconds", required_argument, nullptr, 1007},
        {"queue-capacity", required_argument, nullptr, 1008},
        {"queue-timeout-ms", required_argument, nullptr, 1009},
        {"cluster-tls", no_argument, nullptr, 1002},
        {"cluster-tls-ca", required_argument, nullptr, 1003},
        {"cluster-tls-cert", required_argument, nullptr, 1004},
        {"cluster-tls-key", required_argument, nullptr, 1005},
        {"daemon", no_argument, nullptr, 'd'},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {"version", no_argument, nullptr, 'V'},
        {nullptr, 0, nullptr, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "s:p:i:t:n:I:dvhV", longOptions, nullptr)) != -1) {
        switch (opt) {
            case 's':
                serverAddr = optarg;
                break;
            case 'p':
                serverPort = safeStringToInt(optarg, DEFAULT_CLUSTER_PORT);
                if (serverPort <= 0 || serverPort > 65535) {
                    std::cerr << "Invalid port: " << optarg << '\n';
                    return 1;
                }
                break;
            case 'i':
                agentId = optarg;
                break;
            case 't':
                authToken = optarg;
                break;
            case 1001: {
                std::string token = readTokenFromFile(trimString(optarg));
                if (token.empty()) {
                    return 1;
                }
                authToken = token;
                break;
            }
            case 'n':
                hostname = optarg;
                break;
            case 'I':
                localIp = optarg;
                break;
            case 1002:
                useClusterTls = true;
                break;
            case 1003:
                clusterTlsCaFile = optarg;
                break;
            case 1004:
                clusterTlsCertFile = optarg;
                break;
            case 1005:
                clusterTlsKeyFile = optarg;
                break;
            case 1006: threads = safeStringToInt(optarg, -1); break;
            case 1007: idle = safeStringToInt(optarg, -1); break;
            case 1008: capacity = safeStringToInt(optarg, -1); break;
            case 1009: queueMs = safeStringToInt(optarg, -1); break;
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
    
    // 设置日志级别
    if (verbose) {
        g_logLevel = LogLevel::DEBUG;
    }
    
    // 打印版本信息
    printVersion();
    std::cout << '\n';
    
    // 验证必需参数
    if (threads < 1 || threads > 256 || idle < 1 || idle > 86400 ||
        capacity < 1 || capacity > 65536 || queueMs < 1 || queueMs > 60000) {
        std::cerr << "Invalid Agent forwarding limits\n";
        return 1;
    }
    if (serverAddr.empty()) {
        std::cerr << "Error: Server address is required (-s option)" << '\n';
        printUsage(argv[0]);
        return 1;
    }
    
    if (authToken.empty()) {
        const char* envToken = std::getenv("SSH_JUMP_AGENT_TOKEN");
        if (envToken != nullptr && envToken[0] != '\0') {
            authToken = trimString(envToken);
        }
    }

    if (authToken.empty()) {
        std::cerr << "Error: Authentication token is required (-t or --token-file option, or SSH_JUMP_AGENT_TOKEN env)" << '\n';
        printUsage(argv[0]);
        return 1;
    }

    // mTLS 客户端证书与私钥必须成对提供；提供证书时隐含启用 TLS
    if (clusterTlsCertFile.empty() != clusterTlsKeyFile.empty()) {
        std::cerr << "Error: --cluster-tls-cert and --cluster-tls-key must be used together" << '\n';
        return 1;
    }
    if (!clusterTlsCertFile.empty() && !useClusterTls) {
        useClusterTls = true;
        LOG_INFO("Client certificate provided, enabling control channel TLS (mTLS)");
    }
    
    // 如果没有指定主机名，使用Agent ID
    if (hostname.empty()) {
        hostname = "agent-" + agentId;
    }
    
    // 打印配置信息
    LOG_INFO("Agent Configuration:");
    LOG_INFO("  Server: " + serverAddr + ":" + std::to_string(serverPort));
    LOG_INFO("  Agent ID: " + agentId);
    LOG_INFO("  Hostname: " + hostname);
    LOG_INFO("  Local IP: " + (localIp.empty() ? std::string("(auto-detect)") : localIp));
    if (useClusterTls) {
        LOG_INFO("  Control channel: TLS");
    }
    
    // 守护进程化
    if (runAsDaemon) {
        LOG_INFO("Running as daemon...");
        if (!daemonize()) {
            LOG_FATAL("Failed to daemonize");
            return 1;
        }
    }
    
    // 设置信号处理
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    signal(SIGPIPE, SIG_IGN);
    
    // 创建Agent客户端
    ClusterAgentClient agent;
    
    if (!agent.initialize(serverAddr, serverPort, agentId, authToken, hostname, localIp)) {
        LOG_FATAL("Failed to initialize agent");
        return 1;
    }

    if (useClusterTls) {
        agent.setTlsOptions(true, clusterTlsCaFile, clusterTlsCertFile,
                            clusterTlsKeyFile);
    }

    // 注册到集群
    LOG_INFO("Registering to cluster...");
    if (!agent.registerToCluster({})) {
        LOG_FATAL("Failed to register to cluster");
        return 1;
    }
    
    // 启动Agent
    LOG_INFO("Starting agent worker...");
    if (!agent.start(threads, idle, capacity, queueMs)) return 1;
    LOG_INFO("Agent started successfully");
    while (g_running != 0) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    // Worker owns reconnect. Join it before unregistering.
    agent.stop();
    
    LOG_INFO("Agent stopped");
    
    return 0;
}
