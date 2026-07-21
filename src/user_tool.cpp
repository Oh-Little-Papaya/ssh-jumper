/**
 * @file user_tool.cpp
 * @brief SSH Jump Server 用户管理命令行工具
 *
 * 用法:
 *   ./ssh_jump_user_tool --create-user <username> --password <password> [--users-file <path>]
 *   ./ssh_jump_user_tool --delete-user <username> [--users-file <path>]
 *   ./ssh_jump_user_tool --list-users [--users-file <path>]
 *   ./ssh_jump_user_tool --change-password <username> --password <password> [--users-file <path>]
 *   ./ssh_jump_user_tool --set-public-key <username> --key <public_key> [--users-file <path>]
 *   ./ssh_jump_user_tool --enable-user <username> [--users-file <path>]
 *   ./ssh_jump_user_tool --disable-user <username> [--users-file <path>]
 */

#include "password_utils.h"

#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <cstring>
#include <cerrno>
#include <filesystem>
#include <iomanip>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

constexpr const char* DEFAULT_USERS_FILE = "/etc/ssh_jump/users.conf";

// 简单的字符串处理函数
std::string trimString(const std::string& str) {
    size_t start = str.find_first_not_of(" \t\n\r");
    if (start == std::string::npos) return "";
    size_t end = str.find_last_not_of(" \t\n\r");
    return str.substr(start, end - start + 1);
}

// 从文件读取令牌/密码并移除首尾空白（包括结尾换行）
std::string readTokenFromFile(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        std::cerr << "Failed to read file: " << path << " (" << std::strerror(errno) << ")" << std::endl;
        return "";
    }
    std::string token((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return trimString(token);
}

std::vector<std::string> splitString(const std::string& str, char delimiter) {
    std::vector<std::string> tokens;
    std::stringstream ss(str);
    std::string token;
    while (std::getline(ss, token, delimiter)) {
        if (!token.empty()) {
            tokens.push_back(token);
        }
    }
    return tokens;
}

// 用户信息结构
struct UserInfo {
    std::string username;
    std::string passwordHash;
    std::string publicKey;
    bool enabled = true;
    bool mustChangePassword = false;
};

// 加载用户文件
std::vector<UserInfo> loadUsers(const std::string& path) {
    std::vector<UserInfo> users;
    std::ifstream file(path);
    if (!file.is_open()) {
        return users;
    }

    std::string line;
    while (std::getline(file, line)) {
        line = trimString(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        size_t pos = line.find('=');
        if (pos == std::string::npos) {
            continue;
        }

        UserInfo user;
        user.username = trimString(line.substr(0, pos));
        std::string value = trimString(line.substr(pos + 1));

        std::vector<std::string> parts = splitString(value, ':');
        if (parts.empty()) {
            continue;
        }

        user.passwordHash = trimString(parts[0]);
        for (size_t i = 1; i < parts.size(); i++) {
            std::string part = trimString(parts[i]);
            if (part == "must_change") {
                user.mustChangePassword = true;
            } else if (part == "disabled") {
                user.enabled = false;
            } else if (!part.empty()) {
                user.publicKey = part;
            }
        }

        users.push_back(user);
    }

    return users;
}

// 原子写文件：先写入临时文件，设置权限后再 rename 到目标路径
bool atomicWriteFile(const std::string& path, const std::string& content) {
    const fs::path targetPath(path);
    const fs::path tempPath = targetPath.parent_path() /
                              (std::string(".") + targetPath.filename().string() +
                               ".tmp." + std::to_string(getpid()));
    try {
        std::ofstream file(tempPath, std::ios::out | std::ios::trunc);
        if (!file.is_open()) {
            std::cerr << "Error: Cannot open temp file for writing: " << tempPath << std::endl;
            return false;
        }
        file << content;
        file.close();

        if (chmod(tempPath.c_str(), 0600) != 0) {
            std::cerr << "Warning: Failed to set secure permissions on " << tempPath << std::endl;
        }

        fs::rename(tempPath, targetPath);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error: Failed to write " << path << ": " << e.what() << std::endl;
        try { fs::remove(tempPath); } catch (...) {}
        return false;
    }
}

// 保存用户文件
bool saveUsers(const std::string& path, const std::vector<UserInfo>& users) {
    // 确保目录存在
    std::string dir = path;
    size_t lastSlash = dir.find_last_of('/');
    if (lastSlash != std::string::npos) {
        dir = dir.substr(0, lastSlash);
        if (!dir.empty()) {
            if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
                std::cerr << "Error: Failed to create directory: " << dir << std::endl;
                return false;
            }
            chmod(dir.c_str(), 0700);
        }
    }

    std::ostringstream oss;
    oss << "# SSH Jump Server Users Configuration\n";
    oss << "# Format: username = password_hash [:public_key] [:must_change] [:disabled]\n";
    oss << "# Use this tool to manage users - do not edit manually\n\n";

    for (const auto& user : users) {
        oss << user.username << " = " << user.passwordHash;
        if (!user.publicKey.empty()) {
            oss << " : " << user.publicKey;
        }
        if (user.mustChangePassword) {
            oss << " : must_change";
        }
        if (!user.enabled) {
            oss << " : disabled";
        }
        oss << "\n";
    }

    if (!atomicWriteFile(path, oss.str())) {
        return false;
    }

    if (chmod(path.c_str(), 0600) != 0) {
        std::cerr << "Warning: Failed to set secure permissions on " << path << std::endl;
    }
    return true;
}

// 创建用户
bool createUser(const std::string& usersFile, const std::string& username,
                const std::string& password, bool mustChange = false) {
    auto users = loadUsers(usersFile);

    // 检查用户是否已存在
    for (const auto& user : users) {
        if (user.username == username) {
            std::cerr << "Error: User '" << username << "' already exists" << std::endl;
            return false;
        }
    }

    // 创建新用户
    UserInfo newUser;
    newUser.username = username;
    newUser.passwordHash = sshjump::security::hashPasswordPbkdf2(password);
    newUser.mustChangePassword = mustChange;
    newUser.enabled = true;

    if (newUser.passwordHash.empty()) {
        std::cerr << "Error: Failed to hash password" << std::endl;
        return false;
    }

    users.push_back(newUser);

    if (saveUsers(usersFile, users)) {
        std::cout << "User '" << username << "' created successfully" << std::endl;
        if (mustChange) {
            std::cout << "User must change password on first login" << std::endl;
        }
        return true;
    }
    return false;
}

// 删除用户
bool deleteUser(const std::string& usersFile, const std::string& username) {
    auto users = loadUsers(usersFile);
    bool found = false;

    std::vector<UserInfo> newUsers;
    for (const auto& user : users) {
        if (user.username != username) {
            newUsers.push_back(user);
        } else {
            found = true;
        }
    }

    if (!found) {
        std::cerr << "Error: User '" << username << "' not found" << std::endl;
        return false;
    }

    if (saveUsers(usersFile, newUsers)) {
        std::cout << "User '" << username << "' deleted successfully" << std::endl;
        return true;
    }
    return false;
}

// 列出用户
void listUsers(const std::string& usersFile) {
    auto users = loadUsers(usersFile);

    if (users.empty()) {
        std::cout << "No users configured" << std::endl;
        return;
    }

    std::cout << "Configured users (" << users.size() << "):" << std::endl;
    std::cout << std::string(60, '-') << std::endl;

    for (const auto& user : users) {
        std::cout << "  " << user.username;
        if (!user.enabled) {
            std::cout << " [disabled]";
        }
        if (user.mustChangePassword) {
            std::cout << " [must_change]";
        }
        if (!user.publicKey.empty()) {
            std::cout << " [has_key]";
        }
        if (user.passwordHash.find("PBKDF2$") == 0) {
            std::cout << " [PBKDF2]";
        } else {
            std::cout << " [SHA256]";
        }
        std::cout << std::endl;
    }
}

// 修改密码
bool changePassword(const std::string& usersFile, const std::string& username,
                    const std::string& newPassword, bool mustChange = false) {
    auto users = loadUsers(usersFile);
    bool found = false;

    for (auto& user : users) {
        if (user.username == username) {
            user.passwordHash = sshjump::security::hashPasswordPbkdf2(newPassword);
            user.mustChangePassword = mustChange;
            found = true;
            break;
        }
    }

    if (!found) {
        std::cerr << "Error: User '" << username << "' not found" << std::endl;
        return false;
    }

    if (saveUsers(usersFile, users)) {
        std::cout << "Password changed for user '" << username << "'" << std::endl;
        return true;
    }
    return false;
}

// 设置公钥
bool setPublicKey(const std::string& usersFile, const std::string& username,
                  const std::string& publicKey) {
    auto users = loadUsers(usersFile);
    bool found = false;

    for (auto& user : users) {
        if (user.username == username) {
            user.publicKey = publicKey;
            found = true;
            break;
        }
    }

    if (!found) {
        std::cerr << "Error: User '" << username << "' not found" << std::endl;
        return false;
    }

    if (saveUsers(usersFile, users)) {
        std::cout << "Public key set for user '" << username << "'" << std::endl;
        return true;
    }
    return false;
}

// 启用/禁用用户
bool setUserStatus(const std::string& usersFile, const std::string& username, bool enabled) {
    auto users = loadUsers(usersFile);
    bool found = false;

    for (auto& user : users) {
        if (user.username == username) {
            user.enabled = enabled;
            found = true;
            break;
        }
    }

    if (!found) {
        std::cerr << "Error: User '" << username << "' not found" << std::endl;
        return false;
    }

    if (saveUsers(usersFile, users)) {
        std::cout << "User '" << username << "' " << (enabled ? "enabled" : "disabled") << std::endl;
        return true;
    }
    return false;
}

// 打印帮助信息
void printHelp(const char* programName) {
    std::cout << "SSH Jump Server User Management Tool" << std::endl;
    std::cout << std::endl;
    std::cout << "Usage:" << std::endl;
    std::cout << "  " << programName << " --create-user <username> --password <password> [options]" << std::endl;
    std::cout << "  " << programName << " --create-user <username> --password-file <path> [options]" << std::endl;
    std::cout << "  " << programName << " --delete-user <username> [options]" << std::endl;
    std::cout << "  " << programName << " --list-users [options]" << std::endl;
    std::cout << "  " << programName << " --change-password <username> --password <password> [options]" << std::endl;
    std::cout << "  " << programName << " --change-password <username> --password-file <path> [options]" << std::endl;
    std::cout << "  " << programName << " --set-public-key <username> --key <public_key> [options]" << std::endl;
    std::cout << "  " << programName << " --enable-user <username> [options]" << std::endl;
    std::cout << "  " << programName << " --disable-user <username> [options]" << std::endl;
    std::cout << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  --users-file <path>     Users configuration file (default: " << DEFAULT_USERS_FILE << ")" << std::endl;
    std::cout << "  --password-file <path>  Read password from file" << std::endl;
    std::cout << "  --must-change           User must change password on first login" << std::endl;
    std::cout << "  --help, -h              Show this help message" << std::endl;
    std::cout << std::endl;
    std::cout << "Examples:" << std::endl;
    std::cout << "  " << programName << " --create-user admin --password 'SecureP@ss123'" << std::endl;
    std::cout << "  " << programName << " --create-user temp --password 'Temp123' --must-change" << std::endl;
    std::cout << "  " << programName << " --set-public-key admin --key 'ssh-rsa AAAA...'" << std::endl;
    std::cout << "  " << programName << " --list-users" << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printHelp(argv[0]);
        return 1;
    }

    std::string usersFile = DEFAULT_USERS_FILE;
    std::string username;
    std::string password;
    std::string publicKey;
    std::string command;
    bool mustChange = false;

    // 解析命令行参数
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            printHelp(argv[0]);
            return 0;
        } else if (arg == "--create-user" && i + 1 < argc) {
            command = "create";
            username = argv[++i];
        } else if (arg == "--delete-user" && i + 1 < argc) {
            command = "delete";
            username = argv[++i];
        } else if (arg == "--list-users") {
            command = "list";
        } else if (arg == "--change-password" && i + 1 < argc) {
            command = "change-password";
            username = argv[++i];
        } else if (arg == "--set-public-key" && i + 1 < argc) {
            command = "set-key";
            username = argv[++i];
        } else if (arg == "--enable-user" && i + 1 < argc) {
            command = "enable";
            username = argv[++i];
        } else if (arg == "--disable-user" && i + 1 < argc) {
            command = "disable";
            username = argv[++i];
        } else if (arg == "--password" && i + 1 < argc) {
            password = argv[++i];
        } else if (arg == "--password-file" && i + 1 < argc) {
            password = readTokenFromFile(argv[++i]);
        } else if (arg == "--key" && i + 1 < argc) {
            publicKey = argv[++i];
        } else if (arg == "--users-file" && i + 1 < argc) {
            usersFile = argv[++i];
        } else if (arg == "--must-change") {
            mustChange = true;
        }
    }

    // 环境变量兜底
    if (password.empty()) {
        const char* envPassword = std::getenv("SSH_JUMP_USER_PASSWORD");
        if (envPassword && envPassword[0] != '\0') {
            password = envPassword;
        }
    }

    // 执行命令
    if (command == "create") {
        if (username.empty() || password.empty()) {
            std::cerr << "Error: --create-user requires --password or --password-file" << std::endl;
            return 1;
        }
        return createUser(usersFile, username, password, mustChange) ? 0 : 1;
    } else if (command == "delete") {
        if (username.empty()) {
            std::cerr << "Error: --delete-user requires username" << std::endl;
            return 1;
        }
        return deleteUser(usersFile, username) ? 0 : 1;
    } else if (command == "list") {
        listUsers(usersFile);
        return 0;
    } else if (command == "change-password") {
        if (username.empty() || password.empty()) {
            std::cerr << "Error: --change-password requires --password or --password-file" << std::endl;
            return 1;
        }
        return changePassword(usersFile, username, password, mustChange) ? 0 : 1;
    } else if (command == "set-key") {
        if (username.empty() || publicKey.empty()) {
            std::cerr << "Error: --set-public-key requires --key" << std::endl;
            return 1;
        }
        return setPublicKey(usersFile, username, publicKey) ? 0 : 1;
    } else if (command == "enable") {
        if (username.empty()) {
            std::cerr << "Error: --enable-user requires username" << std::endl;
            return 1;
        }
        return setUserStatus(usersFile, username, true) ? 0 : 1;
    } else if (command == "disable") {
        if (username.empty()) {
            std::cerr << "Error: --disable-user requires username" << std::endl;
            return 1;
        }
        return setUserStatus(usersFile, username, false) ? 0 : 1;
    } else {
        std::cerr << "Error: No command specified" << std::endl;
        printHelp(argv[0]);
        return 1;
    }
}
