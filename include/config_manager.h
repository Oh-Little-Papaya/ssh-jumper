/**
 * @file config_manager.h
 * @brief 配置管理器
 */

#ifndef SSH_JUMP_CONFIG_MANAGER_H
#define SSH_JUMP_CONFIG_MANAGER_H

#include "common.h"

namespace sshjump {

// ============================================
// SSH 配置
// ============================================
struct SSHConfig {
    std::string listenAddress = "0.0.0.0";
    int port = DEFAULT_SSH_PORT;
    std::string hostKeyPath = "/etc/ssh_jump/host_key";
    std::string authMethods = "password,publickey";
    bool permitRootLogin = false;
    int maxAuthTries = 3;
    int idleTimeout = 300;
    int ioThreads = 4;
    int queueTimeoutMs = 5000;
    int queueCapacity = 256;
};

// ============================================
// 集群配置
// ============================================
struct ClusterConfig {
    std::string listenAddress = "0.0.0.0";
    int port = DEFAULT_CLUSTER_PORT;
    std::string agentTokenFile = "/etc/ssh_jump/agent_tokens.conf";
    int heartbeatInterval = 30;
    int heartbeatTimeout = 90;
    int reverseTunnelPortStart = 38000;
    int reverseTunnelPortEnd = 38199;
    int reverseTunnelRetries = 3;
    int reverseTunnelAcceptTimeoutMs = 7000;
    int forwardTaskThreads = 4;
    int bridgeIdleTimeoutSeconds = 300;

    // TLS for agent/admin control channel
    bool tlsEnabled = false;
    std::string tlsCertFile;
    std::string tlsKeyFile;
    std::string tlsCaFile;
};

// ============================================
// 资产配置
// ============================================
struct AssetsConfig {
    int refreshInterval = 30;
    std::string permissionsFile = "/etc/ssh_jump/user_permissions.conf";
};

// ============================================
// 日志配置
// ============================================
struct LoggingConfig {
    std::string level = "info";
    std::string logFile = "/var/log/ssh_jump/server.log";
    std::string auditLog = "/var/log/ssh_jump/audit.log";
    bool sessionRecording = true;
    bool recordingRequired = false;
    bool recordInput = false;
    std::string sessionPath = "/var/log/ssh_jump/sessions/";
};

// ============================================
// Tmux 会话配置
// ============================================
struct TmuxConfig {
    bool enabled = false;
    std::string sessionPrefix = "sj";
};

// ============================================
// 安全配置
// ============================================
struct SecurityConfig {
    bool commandAudit = true;
    std::vector<std::string> allowedCommands;
    std::vector<std::string> forbiddenCommands;
    bool allowPortForwarding = false;
    bool allowSftp = false;
    int maxConnectionsPerMinute = 0;  // 0 表示不限流
    int maxConnections = 10000;       // 全局最大并发 SSH 连接数
    std::string usersFile = "/etc/ssh_jump/users.conf";  // 用户认证文件路径
    std::string targetKnownHostsFile = "/var/lib/ssh_jump/target_known_hosts";
    bool targetHostKeyTrustOnFirstUse = false;

    // 目标连接凭据配置（用于连接到 Agent）
    std::string defaultTargetUser;                    // 默认目标用户（不再默认 root，必须显式指定）
    std::string defaultTargetPassword;                // 默认目标密码（建议使用私钥）
    std::string defaultTargetPrivateKey;              // 默认目标私钥路径
    std::string defaultTargetPrivateKeyPassword;      // 私钥密码（如果有）
};

// ============================================
// 公网管理节点配置
// ============================================
struct ManagementConfig {
    std::string childNodesFile = "/etc/ssh_jump/child_nodes.conf";
};

// ============================================
// 用户认证信息
// ============================================
struct UserAuthInfo {
    std::string username;
    std::string passwordHash;      // PBKDF2 或旧 SHA256 哈希
    std::string publicKey;         // 可选的公钥
    bool enabled = true;
    bool mustChangePassword = false;  // 首次登录强制修改密码

    // 检查密码哈希格式是否为新版 PBKDF2
    bool isPbkdf2Hash() const {
        return passwordHash.find("PBKDF2$") == 0;
    }
};

// ============================================
// 服务器配置
// ============================================
struct ServerConfig {
    SSHConfig ssh;
    ClusterConfig cluster;
    AssetsConfig assets;
    LoggingConfig logging;
    TmuxConfig tmux;
    SecurityConfig security;
    ManagementConfig management;
    std::unordered_map<std::string, UserAuthInfo> users;  // 用户认证信息
};

// ============================================
// 配置管理器
// ============================================
class ConfigManager : public Singleton<ConfigManager> {
public:
    ConfigManager();
    ~ConfigManager();
    
    // 从文件加载配置
    bool loadFromFile(const std::string& path);
    
    // 加载用户认证配置
    bool loadUsers(const std::string& path);
    
    // 验证用户密码
    bool verifyUserPassword(const std::string& username, const std::string& password);
    
    // 验证用户公钥
    bool verifyUserPublicKey(const std::string& username, const std::string& publicKey);
    
    // 检查用户是否存在
    bool userExists(const std::string& username);

    // 获取服务器配置快照（线程安全）
    ServerConfig getServerConfig() const;

    // 以写锁方式更新配置
    void updateServerConfig(const std::function<void(ServerConfig&)>& updater);

    // 用户配置线程安全 CRUD
    std::vector<UserAuthInfo> listUsers() const;
    std::optional<UserAuthInfo> getUser(const std::string& username) const;
    bool createUser(const UserAuthInfo& user);
    bool updateUser(const std::string& username, const std::function<bool(UserAuthInfo&)>& updater);
    bool deleteUser(const std::string& username);
    bool persistUsers();
    bool changeRequiredPassword(const std::string& username, const std::string& previousHash,
                                const std::string& password);
    bool grantApproval(const std::string& username, const std::string& assetId);
    bool acquireSession(const std::string& username, const std::string& assetId, int limit, bool approval);
    void releaseSession(const std::string& username);
    
    // 验证配置
    bool validate();
    
    // 打印配置
    void printConfig();
    
private:
    bool saveUsersUnlocked();
    static bool saveUsersToFile(const std::string& path,
                                const std::vector<UserAuthInfo>& users);

    // 解析配置行
    static void parseLine(const std::string& line, const std::string& currentSection, ServerConfig& config);
    
    // 计算密码 SHA256 哈希
    std::string hashPassword(const std::string& password);

    // 使用 PBKDF2-HMAC-SHA512 计算密码哈希
    std::string hashPasswordPbkdf2(const std::string& password);

    // 验证 PBKDF2 密码哈希
    bool verifyPbkdf2Password(const std::string& password, const std::string& storedHash);

    // 验证旧版 SHA256 密码哈希（向后兼容）
    bool verifySha256Password(const std::string& password, const std::string& storedHash);

    // 生成随机盐值
    static std::string generateSalt(size_t length = 32);

    // 服务器配置
    ServerConfig serverConfig_;
    std::unordered_map<std::string, size_t> activeSessions_;
    std::unordered_map<std::string, std::unordered_map<std::string,
        std::chrono::steady_clock::time_point>> approvals_;
    mutable std::shared_mutex configMutex_;  // 读写锁保护 serverConfig_
};

} // namespace sshjump

#endif // SSH_JUMP_CONFIG_MANAGER_H
