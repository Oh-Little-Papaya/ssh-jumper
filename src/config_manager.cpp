/**
 * @file config_manager.cpp
 * @brief 配置管理器实现
 */

#include "config_manager.h"
#include "password_utils.h"
#include <cstdio>
#include <filesystem>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <iomanip>
#include <sys/stat.h>

namespace sshjump {

namespace fs = std::filesystem;

// PBKDF2 配置常量
constexpr int PBKDF2_ITERATIONS = 100000;
constexpr int PBKDF2_SALT_LENGTH = 32;
constexpr int PBKDF2_HASH_LENGTH = 64;

bool parseAuthMethodsMask(const std::string& raw, bool& hasUnknown) {
    hasUnknown = false;
    int methodCount = 0;

    for (const auto& tokenRaw : splitString(raw, ',')) {
        const std::string token = trimString(tokenRaw);
        if (token.empty()) {
            continue;
        }

        if (token == "password" || token == "publickey" || token == "public_key") {
            ++methodCount;
        } else {
            hasUnknown = true;
            LOG_ERROR("Unsupported auth method: " + token);
        }
    }

    return methodCount > 0;
}

bool decodeBase64String(const std::string& input, std::vector<uint8_t>& out) {
    out.clear();
    if (input.empty()) {
        return false;
    }

    out.resize((input.size() * 3) / 4 + 3);
    const int decodedLen = EVP_DecodeBlock(
        out.data(),
        reinterpret_cast<const unsigned char*>(input.data()),
        static_cast<int>(input.size()));
    if (decodedLen < 0) {
        out.clear();
        return false;
    }

    size_t trimLen = static_cast<size_t>(decodedLen);
    if (!input.empty() && input.back() == '=') {
        trimLen--;
        if (input.size() > 1 && input[input.size() - 2] == '=') {
            trimLen--;
        }
    }
    out.resize(trimLen);
    return true;
}

bool decodeOpenSshPublicKeyBlob(const std::string& keyValue,
                                std::vector<uint8_t>& blob) {
    std::istringstream iss(keyValue);
    std::string keyType;
    std::string base64Blob;
    iss >> keyType >> base64Blob;

    if (keyType.empty() || base64Blob.empty()) {
        return false;
    }
    if (!(keyType.rfind("ssh-", 0) == 0 || keyType.rfind("ecdsa-", 0) == 0)) {
        return false;
    }

    return decodeBase64String(base64Blob, blob);
}

std::string sha256HexFromBytes(const uint8_t* data, size_t len) {
    if (!data || len == 0) {
        return "";
    }

    unsigned char digest[SHA256_DIGEST_LENGTH] = {0};
    if (!SHA256(data, len, digest)) {
        return "";
    }
    return bytesToHex(digest, sizeof(digest));
}

std::string normalizePublicKeyForVerification(const std::string& rawValue) {
    std::string value = trimString(rawValue);
    if (value.empty()) {
        return "";
    }

    // 如果是 OpenSSH 公钥原文，转换为 SHA256(hex) 指纹，便于和运行时对比。
    if (value.rfind("ssh-", 0) == 0 || value.rfind("ecdsa-", 0) == 0) {
        std::vector<uint8_t> blob;
        if (decodeOpenSshPublicKeyBlob(value, blob)) {
            const std::string digestHex = sha256HexFromBytes(blob.data(), blob.size());
            if (!digestHex.empty()) {
                return digestHex;
            }
        }
    }

    return value;
}

std::string sha256TagFromHexDigest(const std::string& hexDigest) {
    std::vector<uint8_t> digest;
    if (!hexToBytes(hexDigest, digest) || digest.size() != SHA256_DIGEST_LENGTH) {
        return "";
    }

    std::string base64;
    base64.resize(((digest.size() + 2) / 3) * 4);
    const int encodedLen = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(&base64[0]),
        digest.data(),
        static_cast<int>(digest.size()));
    if (encodedLen <= 0) {
        return "";
    }
    base64.resize(static_cast<size_t>(encodedLen));

    while (!base64.empty() && base64.back() == '=') {
        base64.pop_back();
    }
    return "SHA256:" + base64;
}

ConfigManager::ConfigManager() {
}

ConfigManager::~ConfigManager() {
}

bool ConfigManager::saveUsersToFile(const std::string& path,
                                    const std::vector<UserAuthInfo>& users) {
    if (path.empty()) {
        return true;
    }

    std::error_code ec;
    const fs::path filePath(path);
    const fs::path parentPath = filePath.parent_path();
    if (!parentPath.empty()) {
        fs::create_directories(parentPath, ec);
        if (ec) {
            LOG_ERROR("Failed to create users directory: " + parentPath.string() +
                      ", err=" + ec.message());
            return false;
        }
    }

    std::vector<UserAuthInfo> sortedUsers = users;
    std::sort(sortedUsers.begin(), sortedUsers.end(), [](const UserAuthInfo& a,
                                                         const UserAuthInfo& b) {
        return a.username < b.username;
    });

    const fs::path tempPath = filePath.string() + ".tmp." + std::to_string(::getpid());
    std::ofstream file(tempPath, std::ios::out | std::ios::trunc);
    if (!file.is_open()) {
        LOG_ERROR("Failed to open users file for write: " + tempPath.string());
        return false;
    }

    file << "# SSH Jump users\n";
    file << "# Format: username = password_hash[:public_key][:must_change][:disabled]\n\n";
    for (const auto& user : sortedUsers) {
        file << user.username << " = " << user.passwordHash;
        if (!user.publicKey.empty()) {
            file << ":" << user.publicKey;
        }
        if (user.mustChangePassword) {
            file << ":must_change";
        }
        if (!user.enabled) {
            file << ":disabled";
        }
        file << "\n";
    }
    file.close();

    if (!file) {
        fs::remove(tempPath, ec);
        LOG_ERROR("Failed to flush users file: " + tempPath.string());
        return false;
    }

    chmod(tempPath.c_str(), 0600);
    if (::rename(tempPath.c_str(), path.c_str()) != 0) {
        const std::string error = std::strerror(errno);
        fs::remove(tempPath, ec);
        LOG_ERROR("Failed to replace users file: " + path + ", err=" + error);
        return false;
    }
    chmod(path.c_str(), 0600);
    return true;
}

bool ConfigManager::saveUsersUnlocked() {
    std::vector<UserAuthInfo> users;
    users.reserve(serverConfig_.users.size());
    for (const auto& pair : serverConfig_.users) {
        users.push_back(pair.second);
    }
    return saveUsersToFile(serverConfig_.security.usersFile, users);
}

bool ConfigManager::loadFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        LOG_WARN("Failed to open config file: " + path);
        return false;
    }

    ServerConfig loadedConfig;
    std::string line;
    std::string currentSection;

    while (std::getline(file, line)) {
        line = trimString(line);

        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        // 解析节
        if (line[0] == '[' && line[line.size() - 1] == ']') {
            currentSection = line.substr(1, line.size() - 2);
            continue;
        }

        parseLine(line, currentSection, loadedConfig);
    }

    file.close();

    {
        std::unique_lock<std::shared_mutex> lock(configMutex_);
        serverConfig_ = loadedConfig;
        serverConfig_.users.clear();
    }

    LOG_INFO("Config loaded from: " + path);

    // 加载用户认证配置（保持兼容：即使加载失败，主配置加载仍视为成功）
    loadUsers(loadedConfig.security.usersFile);
    return true;
}

ServerConfig ConfigManager::getServerConfig() const {
    std::shared_lock<std::shared_mutex> lock(configMutex_);
    return serverConfig_;
}

void ConfigManager::updateServerConfig(const std::function<void(ServerConfig&)>& updater) {
    if (!updater) {
        return;
    }
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    updater(serverConfig_);
}

std::vector<UserAuthInfo> ConfigManager::listUsers() const {
    std::shared_lock<std::shared_mutex> lock(configMutex_);
    std::vector<UserAuthInfo> users;
    users.reserve(serverConfig_.users.size());
    for (const auto& pair : serverConfig_.users) {
        users.push_back(pair.second);
    }
    std::sort(users.begin(), users.end(), [](const UserAuthInfo& a, const UserAuthInfo& b) {
        return a.username < b.username;
    });
    return users;
}

std::optional<UserAuthInfo> ConfigManager::getUser(const std::string& username) const {
    if (username.empty()) {
        return std::nullopt;
    }
    std::shared_lock<std::shared_mutex> lock(configMutex_);
    auto it = serverConfig_.users.find(username);
    if (it == serverConfig_.users.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool ConfigManager::createUser(const UserAuthInfo& user) {
    if (user.username.empty() || user.passwordHash.empty()) {
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(configMutex_);
    if (serverConfig_.users.find(user.username) != serverConfig_.users.end()) {
        return false;
    }
    serverConfig_.users[user.username] = user;
    if (!saveUsersUnlocked()) {
        serverConfig_.users.erase(user.username);
        return false;
    }
    return true;
}

bool ConfigManager::updateUser(const std::string& username, const std::function<bool(UserAuthInfo&)>& updater) {
    if (username.empty() || !updater) {
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(configMutex_);
    auto it = serverConfig_.users.find(username);
    if (it == serverConfig_.users.end()) {
        return false;
    }
    const UserAuthInfo original = it->second;
    if (!updater(it->second)) {
        it->second = original;
        return false;
    }
    if (!saveUsersUnlocked()) {
        it->second = original;
        return false;
    }
    approvals_.erase(username);
    return true;
}

bool ConfigManager::changeRequiredPassword(const std::string& username, const std::string& previousHash,
                                           const std::string& password) {
    if (password.size() < 12 || password.size() > 256 || verifyUserPassword(username, password)) return false;
    const auto hash = hashPasswordPbkdf2(password);
    if (hash.empty()) return false;
    return updateUser(username, [&](UserAuthInfo& u) {
        if (!u.enabled || !u.mustChangePassword || u.passwordHash != previousHash) return false;
        u.passwordHash = hash;
        u.mustChangePassword = false;
        return true;
    });
}

bool ConfigManager::grantApproval(const std::string& username, const std::string& assetId) {
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    auto user = serverConfig_.users.find(username);
    if (assetId.empty() || user == serverConfig_.users.end() || !user->second.enabled) return false;
    auto& grants = approvals_[username];
    const auto now = std::chrono::steady_clock::now();
    for (auto it = grants.begin(); it != grants.end();) {
        if (it->second <= now) it = grants.erase(it);
        else ++it;
    }
    if (grants.size() >= 1024 && !grants.count(assetId)) return false;
    grants[assetId] = now + std::chrono::minutes(5);
    return true;
}

bool ConfigManager::acquireSession(const std::string& username, const std::string& assetId, int limit, bool approval) {
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    auto user = serverConfig_.users.find(username);
    if (user == serverConfig_.users.end() || !user->second.enabled || user->second.mustChangePassword ||
        limit <= 0 || activeSessions_[username] >= static_cast<size_t>(limit)) return false;
    if (approval) {
        auto& grants = approvals_[username];
        auto it = grants.find(assetId);
        if (it == grants.end() || it->second <= std::chrono::steady_clock::now()) return false;
        grants.erase(it);
    }
    ++activeSessions_[username];
    return true;
}

void ConfigManager::releaseSession(const std::string& username) {
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    auto it = activeSessions_.find(username);
    if (it != activeSessions_.end() && --it->second == 0) activeSessions_.erase(it);
}

bool ConfigManager::deleteUser(const std::string& username) {
    if (username.empty()) {
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    auto it = serverConfig_.users.find(username);
    if (it == serverConfig_.users.end()) {
        return false;
    }
    const UserAuthInfo original = it->second;
    approvals_.erase(username);
    serverConfig_.users.erase(it);
    if (!saveUsersUnlocked()) {
        serverConfig_.users[username] = original;
        return false;
    }
    return true;
}

bool ConfigManager::persistUsers() {
    std::unique_lock<std::shared_mutex> lock(configMutex_);
    return saveUsersUnlocked();
}

void ConfigManager::parseLine(const std::string& line, const std::string& currentSection, ServerConfig& config) {
    size_t pos = line.find('=');
    if (pos == std::string::npos) {
        return;
    }

    std::string key = trimString(line.substr(0, pos));
    std::string value = trimString(line.substr(pos + 1));

    if (value.size() >= 2 && value[0] == '"' && value[value.size() - 1] == '"') {
        value = value.substr(1, value.size() - 2);
    }

    if (currentSection == "ssh") {
        if (key == "listen_address") config.ssh.listenAddress = value;
        else if (key == "port") config.ssh.port = safeStringToInt(value, DEFAULT_SSH_PORT);
        else if (key == "host_key_path") config.ssh.hostKeyPath = value;
        else if (key == "auth_methods") config.ssh.authMethods = value;
        else if (key == "permit_root_login") config.ssh.permitRootLogin = (value == "true");
        else if (key == "max_auth_tries") config.ssh.maxAuthTries = safeStringToInt(value, 3);
        else if (key == "idle_timeout") config.ssh.idleTimeout = safeStringToInt(value, 300);
    }
    else if (currentSection == "cluster") {
        if (key == "listen_address") config.cluster.listenAddress = value;
        else if (key == "port") config.cluster.port = safeStringToInt(value, DEFAULT_CLUSTER_PORT);
        else if (key == "agent_token_file") config.cluster.agentTokenFile = value;
        else if (key == "heartbeat_interval") config.cluster.heartbeatInterval = safeStringToInt(value, DEFAULT_HEARTBEAT_INTERVAL);
        else if (key == "heartbeat_timeout") config.cluster.heartbeatTimeout = safeStringToInt(value, 90);
        else if (key == "reverse_tunnel_port_start") config.cluster.reverseTunnelPortStart = safeStringToInt(value, 38000);
        else if (key == "reverse_tunnel_port_end") config.cluster.reverseTunnelPortEnd = safeStringToInt(value, 38199);
        else if (key == "reverse_tunnel_retries") config.cluster.reverseTunnelRetries = safeStringToInt(value, 3);
        else if (key == "reverse_tunnel_accept_timeout_ms") config.cluster.reverseTunnelAcceptTimeoutMs = safeStringToInt(value, 7000);
        else if (key == "forward_task_threads") config.cluster.forwardTaskThreads = safeStringToInt(value, 4);
        else if (key == "bridge_idle_timeout_seconds") config.cluster.bridgeIdleTimeoutSeconds = safeStringToInt(value, 300);
    }
    else if (currentSection == "assets") {
        if (key == "refresh_interval") config.assets.refreshInterval = safeStringToInt(value, 30);
        else if (key == "permissions_file") config.assets.permissionsFile = value;
    }
    else if (currentSection == "logging") {
        if (key == "level") config.logging.level = value;
        else if (key == "log_file") config.logging.logFile = value;
        else if (key == "audit_log") config.logging.auditLog = value;
        else if (key == "session_recording") config.logging.sessionRecording = (value == "true");
        else if (key == "session_path") config.logging.sessionPath = value;
    }
    else if (currentSection == "tmux") {
        if (key == "enabled") config.tmux.enabled = (value == "true");
        else if (key == "session_prefix") config.tmux.sessionPrefix = value;
    }
    else if (currentSection == "security") {
        if (key == "command_audit") config.security.commandAudit = (value == "true");
        else if (key == "allow_port_forwarding") config.security.allowPortForwarding = (value == "true");
        else if (key == "allow_sftp") config.security.allowSftp = (value == "true");
        else if (key == "max_connections_per_minute") config.security.maxConnectionsPerMinute = safeStringToInt(value, 0);
        else if (key == "users_file") config.security.usersFile = value;
        else if (key == "target_known_hosts_file") config.security.targetKnownHostsFile = value;
        else if (key == "target_host_key_trust_on_first_use") config.security.targetHostKeyTrustOnFirstUse = (value == "true");
        else if (key == "default_target_user") config.security.defaultTargetUser = value;
        else if (key == "default_target_password") config.security.defaultTargetPassword = value;
        else if (key == "default_target_private_key") config.security.defaultTargetPrivateKey = value;
        else if (key == "default_target_key_password") config.security.defaultTargetPrivateKeyPassword = value;
    }
    else if (currentSection == "management") {
        if (key == "child_nodes_file") config.management.childNodesFile = value;
    }
}

bool ConfigManager::loadUsers(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        LOG_ERROR("Failed to open users file: " + path);
        LOG_ERROR("Please create users using the user_tool utility");
        LOG_ERROR("Example: ./ssh_jump_user_tool --create-user admin --password 'YourSecurePassword'");
        return false;
    }

    std::unordered_map<std::string, UserAuthInfo> loadedUsers;
    std::string line;
    while (std::getline(file, line)) {
        line = trimString(line);

        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        // 格式: username = password_hash [:public_key] [:must_change] [:disabled]
        size_t pos = line.find('=');
        if (pos == std::string::npos) {
            return false;
        }

        std::string username = trimString(line.substr(0, pos));
        std::string value = trimString(line.substr(pos + 1));

        if (username.empty() || value.empty() || loadedUsers.count(username)) {
            return false;
        }

        UserAuthInfo user;
        user.username = username;

        std::vector<std::string> parts = splitString(value, ':');
        if (parts.empty() || trimString(parts[0]).empty()) {
            return false;
        }

        user.passwordHash = trimString(parts[0]);
        for (size_t i = 1; i < parts.size(); i++) {
            std::string part = trimString(parts[i]);
            if (part == "must_change") {
                user.mustChangePassword = true;
            } else if (part == "disabled") {
                user.enabled = false;
            } else if (part == "SHA256" && i + 1 < parts.size()) {
                std::string suffix = trimString(parts[i + 1]);
                if (!suffix.empty()) {
                    user.publicKey = "SHA256:" + suffix;
                    i++;
                }
            } else if (part.rfind("SHA256:", 0) == 0) {
                user.publicKey = part;
            } else if (part.rfind("ssh-rsa", 0) == 0 ||
                       part.rfind("ssh-ed", 0) == 0 ||
                       part.rfind("ssh-ed25519", 0) == 0 ||
                       part.rfind("ecdsa-", 0) == 0) {
                user.publicKey = part;
            } else if (part.length() >= 32) {
                user.publicKey = part;
            }
        }

        if (!user.publicKey.empty()) {
            user.publicKey = normalizePublicKeyForVerification(user.publicKey);
        }

        loadedUsers[username] = user;
        // 旧版无盐 SHA256 哈希已废弃，加载时提醒轮换（登录成功后也会自动升级为 PBKDF2）
        if (!user.isPbkdf2Hash()) {
            LOG_WARN("User " + username +
                     " uses deprecated unsalted SHA256 password hash; "
                     "please rotate the password to upgrade to PBKDF2");
        }
        LOG_INFO("Loaded user: " + username);
    }

    if (file.bad()) return false;
    file.close();

    {
        std::unique_lock<std::shared_mutex> lock(configMutex_);
        approvals_.clear();
        serverConfig_.security.usersFile = path;
        serverConfig_.users = std::move(loadedUsers);
        LOG_INFO("Users loaded from: " + path + ", total: " + std::to_string(serverConfig_.users.size()));
    }

    return true;
}

std::string ConfigManager::hashPassword(const std::string& password) {
    // 默认使用 PBKDF2-HMAC-SHA512
    return hashPasswordPbkdf2(password);
}

std::string ConfigManager::hashPasswordPbkdf2(const std::string& password) {
    return security::hashPasswordPbkdf2(password);
}

bool ConfigManager::verifyPbkdf2Password(const std::string& password, const std::string& storedHash) {
    // 解析存储的哈希: PBKDF2$iterations$salt_hex$hash_hex
    auto parts = splitString(storedHash, '$');
    if (parts.size() != 4 || parts[0] != "PBKDF2") {
        LOG_ERROR("Invalid PBKDF2 hash format");
        return false;
    }

    constexpr int kMaxPbkdf2Iterations = 500000;
    const int iterations = safeStringToInt(parts[1], -1);
    if (iterations <= 0 || iterations > kMaxPbkdf2Iterations) {
        LOG_ERROR("Invalid or excessive PBKDF2 iteration count: " + std::to_string(iterations));
        return false;
    }
    std::string saltHex = parts[2];
    std::string expectedHashHex = parts[3];

    // 十六进制转字节
    auto hexToBytes = [](const std::string& hex) -> std::vector<unsigned char> {
        std::vector<unsigned char> bytes;
        if (hex.length() % 2 != 0) return bytes;
        for (size_t i = 0; i < hex.length(); i += 2) {
            unsigned int byte;
            std::stringstream ss;
            ss << std::hex << hex.substr(i, 2);
            ss >> byte;
            bytes.push_back(static_cast<unsigned char>(byte));
        }
        return bytes;
    };

    std::vector<unsigned char> salt = hexToBytes(saltHex);
    std::vector<unsigned char> expectedHash = hexToBytes(expectedHashHex);

    if (salt.empty() || expectedHash.empty()) {
        LOG_ERROR("Failed to parse PBKDF2 hash components");
        return false;
    }

    // 使用相同参数计算哈希
    std::vector<unsigned char> computedHash(expectedHash.size());
    int ret = PKCS5_PBKDF2_HMAC(
        password.c_str(), password.length(),
        salt.data(), salt.size(),
        iterations,
        EVP_sha512(),
        computedHash.size(), computedHash.data()
    );

    if (ret != 1) {
        LOG_ERROR("PKCS5_PBKDF2_HMAC verification failed");
        return false;
    }

    // 常量时间比较，防止时序攻击
    if (computedHash.size() != expectedHash.size()) {
        return false;
    }

    unsigned char diff = 0;
    for (size_t i = 0; i < computedHash.size(); i++) {
        diff |= computedHash[i] ^ expectedHash[i];
    }

    return diff == 0;
}

bool ConfigManager::verifySha256Password(const std::string& password, const std::string& storedHash) {
    // 旧版 SHA256 哈希验证（向后兼容）
    unsigned char hash[SHA256_DIGEST_LENGTH];
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }

    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, password.c_str(), password.length());
    EVP_DigestFinal_ex(ctx, hash, nullptr);
    EVP_MD_CTX_free(ctx);

    std::stringstream ss;
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }

    // 使用常量时间比较，避免通过时序侧信道枚举哈希
    return timingSafeEqual(ss.str(), storedHash);
}

std::string ConfigManager::generateSalt(size_t length) {
    std::string salt(length, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&salt[0]), length) != 1) {
        LOG_ERROR("RAND_bytes failed to generate salt");
        return "";
    }
    return salt;
}

bool ConfigManager::verifyUserPassword(const std::string& username, const std::string& password) {
    bool isPbkdf2 = false;
    std::string storedHash;

    {
        std::shared_lock<std::shared_mutex> lock(configMutex_);
        auto it = serverConfig_.users.find(username);
        if (it == serverConfig_.users.end()) {
            return false;
        }
        if (!it->second.enabled) {
            return false;
        }
        storedHash = it->second.passwordHash;
        isPbkdf2 = it->second.isPbkdf2Hash();
    }

    if (isPbkdf2) {
        return verifyPbkdf2Password(password, storedHash);
    }

    // 旧版 SHA256 格式（向后兼容，已废弃，登录成功后自动升级）
    bool valid = verifySha256Password(password, storedHash);
    if (!valid) {
        return false;
    }

    LOG_WARN("User " + username +
             " authenticated with deprecated SHA256 hash; upgrading to PBKDF2");
    std::string newHash = hashPasswordPbkdf2(password);
    if (!newHash.empty()) {
        std::unique_lock<std::shared_mutex> lock(configMutex_);
        auto it = serverConfig_.users.find(username);
        if (it != serverConfig_.users.end() && it->second.enabled && it->second.passwordHash == storedHash) {
            it->second.passwordHash = newHash;
            if (!saveUsersUnlocked()) {
                LOG_WARN("Failed to persist upgraded password hash for user " + username);
            } else {
                LOG_INFO("Upgraded password hash for user " + username + " to PBKDF2");
            }
        }
    }
    return true;
}

bool ConfigManager::verifyUserPublicKey(const std::string& username, const std::string& publicKey) {
    std::shared_lock<std::shared_mutex> lock(configMutex_);

    auto it = serverConfig_.users.find(username);
    if (it == serverConfig_.users.end()) {
        return false;
    }

    if (!it->second.enabled) {
        return false;
    }

    // 必须配置了公钥才能验证
    if (it->second.publicKey.empty()) {
        LOG_WARN("User " + username + " has no public key configured, public key authentication denied");
        return false;
    }

    const std::string configuredKey =
        normalizePublicKeyForVerification(it->second.publicKey);
    const std::string presentedKey =
        normalizePublicKeyForVerification(publicKey);

    if (configuredKey.empty() || presentedKey.empty()) {
        return false;
    }

    // 优先做同格式严格匹配
    if (timingSafeEqual(configuredKey, presentedKey)) {
        return true;
    }

    // 兼容 SHA256:base64 与 SHA256(hex) 两种指纹格式
    if (configuredKey.rfind("SHA256:", 0) == 0) {
        const std::string converted = sha256TagFromHexDigest(presentedKey);
        return !converted.empty() && timingSafeEqual(configuredKey, converted);
    }
    if (presentedKey.rfind("SHA256:", 0) == 0) {
        const std::string converted = sha256TagFromHexDigest(configuredKey);
        return !converted.empty() && timingSafeEqual(converted, presentedKey);
    }

    return false;
}

bool ConfigManager::userExists(const std::string& username) {
    std::shared_lock<std::shared_mutex> lock(configMutex_);
    auto it = serverConfig_.users.find(username);
    return it != serverConfig_.users.end() && it->second.enabled;
}

bool ConfigManager::validate() {
    std::shared_lock<std::shared_mutex> lock(configMutex_);

    // 验证必要配置
    if (serverConfig_.ssh.port <= 0 || serverConfig_.ssh.port > 65535) {
        LOG_ERROR("Invalid SSH port");
        return false;
    }

    if (serverConfig_.cluster.port <= 0 || serverConfig_.cluster.port > 65535) {
        LOG_ERROR("Invalid cluster port");
        return false;
    }

    if (serverConfig_.cluster.reverseTunnelPortStart <= 0 ||
        serverConfig_.cluster.reverseTunnelPortStart > 65535 ||
        serverConfig_.cluster.reverseTunnelPortEnd <= 0 ||
        serverConfig_.cluster.reverseTunnelPortEnd > 65535 ||
        serverConfig_.cluster.reverseTunnelPortStart > serverConfig_.cluster.reverseTunnelPortEnd) {
        LOG_ERROR("Invalid reverse tunnel port range");
        return false;
    }

    if (serverConfig_.cluster.reverseTunnelRetries <= 0 ||
        serverConfig_.cluster.reverseTunnelRetries > 20) {
        LOG_ERROR("Invalid reverse tunnel retries");
        return false;
    }

    if (serverConfig_.cluster.reverseTunnelAcceptTimeoutMs <= 0 ||
        serverConfig_.cluster.reverseTunnelAcceptTimeoutMs > 120000) {
        LOG_ERROR("Invalid reverse tunnel accept timeout");
        return false;
    }

    if (serverConfig_.cluster.forwardTaskThreads <= 0 ||
        serverConfig_.cluster.forwardTaskThreads > 256) {
        LOG_ERROR("Invalid forward task thread count");
        return false;
    }

    if (serverConfig_.cluster.bridgeIdleTimeoutSeconds <= 0 ||
        serverConfig_.cluster.bridgeIdleTimeoutSeconds > 86400) {
        LOG_ERROR("Invalid bridge idle timeout");
        return false;
    }

    if (serverConfig_.security.maxConnectionsPerMinute < 0 ||
        serverConfig_.security.maxConnectionsPerMinute > 100000) {
        LOG_ERROR("Invalid max connections per minute");
        return false;
    }

    if (serverConfig_.security.targetKnownHostsFile.empty()) {
        LOG_ERROR("Invalid target known_hosts file path");
        return false;
    }

    bool hasUnknownAuthMethod = false;
    if (!parseAuthMethodsMask(serverConfig_.ssh.authMethods, hasUnknownAuthMethod) || hasUnknownAuthMethod) {
        LOG_ERROR("Invalid ssh.auth_methods, expected a comma-separated list of password/publickey");
        return false;
    }

    // 检查是否至少有一个用户
    if (serverConfig_.users.empty()) {
        LOG_ERROR("No users configured!");
        LOG_ERROR("Please create users using the user_tool utility:");
        LOG_ERROR("  ./ssh_jump_user_tool --create-user admin --password 'YourPassword'");
        return false;
    }

    return true;
}

void ConfigManager::printConfig() {
    std::shared_lock<std::shared_mutex> lock(configMutex_);

    LOG_INFO("=== Server Configuration ===");
    LOG_INFO("SSH:");
    LOG_INFO("  Listen: " + serverConfig_.ssh.listenAddress + ":" + std::to_string(serverConfig_.ssh.port));
    LOG_INFO("  Host Key: " + serverConfig_.ssh.hostKeyPath);
    LOG_INFO("  Auth Methods: " + serverConfig_.ssh.authMethods);
    LOG_INFO("Cluster:");
    LOG_INFO("  Listen: " + serverConfig_.cluster.listenAddress + ":" + std::to_string(serverConfig_.cluster.port));
    LOG_INFO("  Token File: " + serverConfig_.cluster.agentTokenFile);
    LOG_INFO("  Reverse Tunnel Port Range: " +
             std::to_string(serverConfig_.cluster.reverseTunnelPortStart) + "-" +
             std::to_string(serverConfig_.cluster.reverseTunnelPortEnd));
    LOG_INFO("  Reverse Tunnel Retries: " + std::to_string(serverConfig_.cluster.reverseTunnelRetries));
    LOG_INFO("  Reverse Tunnel Accept Timeout(ms): " + std::to_string(serverConfig_.cluster.reverseTunnelAcceptTimeoutMs));
    LOG_INFO("  Forward Task Threads: " + std::to_string(serverConfig_.cluster.forwardTaskThreads));
    LOG_INFO("  Bridge Idle Timeout(s): " + std::to_string(serverConfig_.cluster.bridgeIdleTimeoutSeconds));
    LOG_INFO("Tmux:");
    LOG_INFO("  Enabled: " + std::string(serverConfig_.tmux.enabled ? "true" : "false"));
    LOG_INFO("  Session Prefix: " + serverConfig_.tmux.sessionPrefix);
    LOG_INFO("Security:");
    if (serverConfig_.security.maxConnectionsPerMinute <= 0) {
        LOG_INFO("  Max Connections Per Minute: unlimited");
    } else {
        LOG_INFO("  Max Connections Per Minute: " + std::to_string(serverConfig_.security.maxConnectionsPerMinute));
    }
    LOG_INFO("  Target Known Hosts File: " + serverConfig_.security.targetKnownHostsFile);
    LOG_INFO("  Target Host Key Trust On First Use: " +
             std::string(serverConfig_.security.targetHostKeyTrustOnFirstUse ? "true" : "false"));
    LOG_INFO("Management:");
    LOG_INFO("  Child Nodes File: " + serverConfig_.management.childNodesFile);
    LOG_INFO("Users: " + std::to_string(serverConfig_.users.size()));
    for (const auto& pair : serverConfig_.users) {
        LOG_INFO("  - " + pair.first + (pair.second.enabled ? "" : " [disabled]"));
    }
    LOG_INFO("============================");
}

} // namespace sshjump
