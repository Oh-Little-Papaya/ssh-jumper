/**
 * @file test_config.cpp
 * @brief 配置管理模块测试 - 使用真实的 ConfigManager
 */

#include "test_framework.h"
#include "../include/config_manager.h"
#include "../include/password_utils.h"
#include <fstream>
#include <cstdio>
#include <openssl/sha.h>

using namespace sshjump;

// ============================================
// 配置加载测试
// ============================================
TEST(config_load_valid_file, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users.conf");
  // 创建测试配置文件
  const std::string testFile = tempDir.filePath("test_config_valid.conf");
  std::ofstream file(testFile);
  file << "# Test configuration\n";
  file << "[ssh]\n";
  file << "listen_address = 127.0.0.1\n";
  file << "port = 3333\n";
  file << "host_key_path = " << tempDir.filePath("host_key") << "\n";
  file << "auth_methods = publickey,password\n";
  file << "permit_root_login = true\n";
  file << "max_auth_tries = 5\n";
  file << "idle_timeout = 600\n";
  file << "\n";
  file << "[cluster]\n";
  file << "port = 9999\n";
  file << "heartbeat_interval = 60\n";
  file << "reverse_tunnel_port_start = 42000\n";
  file << "reverse_tunnel_port_end = 42010\n";
  file << "reverse_tunnel_retries = 5\n";
  file << "reverse_tunnel_accept_timeout_ms = 9000\n";
  file << "forward_task_threads = 12\n";
  file << "bridge_idle_timeout_seconds = 900\n";
  file << "\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file << "target_known_hosts_file = " << tempDir.filePath("target_known_hosts") << "\n";
  file << "target_host_key_trust_on_first_use = false\n";
  file.close();

  // 创建空的用户文件，避免创建默认用户
  std::ofstream ufile(userFile);
  ufile
      << "admin = 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n";  // "password"
                                                                                        // 的 SHA256
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_EQ("127.0.0.1", config.getServerConfig().ssh.listenAddress);
  ASSERT_EQ(3333, config.getServerConfig().ssh.port);
  ASSERT_EQ(tempDir.filePath("host_key"), config.getServerConfig().ssh.hostKeyPath);
  ASSERT_EQ("publickey,password", config.getServerConfig().ssh.authMethods);
  ASSERT_TRUE(config.getServerConfig().ssh.permitRootLogin);
  ASSERT_EQ(5, config.getServerConfig().ssh.maxAuthTries);
  ASSERT_EQ(600, config.getServerConfig().ssh.idleTimeout);
  ASSERT_EQ(9999, config.getServerConfig().cluster.port);
  ASSERT_EQ(60, config.getServerConfig().cluster.heartbeatInterval);
  ASSERT_EQ(42000, config.getServerConfig().cluster.reverseTunnelPortStart);
  ASSERT_EQ(42010, config.getServerConfig().cluster.reverseTunnelPortEnd);
  ASSERT_EQ(5, config.getServerConfig().cluster.reverseTunnelRetries);
  ASSERT_EQ(9000, config.getServerConfig().cluster.reverseTunnelAcceptTimeoutMs);
  ASSERT_EQ(12, config.getServerConfig().cluster.forwardTaskThreads);
  ASSERT_EQ(900, config.getServerConfig().cluster.bridgeIdleTimeoutSeconds);
  ASSERT_EQ(tempDir.filePath("target_known_hosts"),
            config.getServerConfig().security.targetKnownHostsFile);
  ASSERT_FALSE(config.getServerConfig().security.targetHostKeyTrustOnFirstUse);

  return true;
}

TEST(config_load_invalid_file, "配置管理") {
  TempDirectory tempDir;
  ConfigManager config;
  bool result = config.loadFromFile("/nonexistent/path/config.conf");
  // 即使主配置文件不存在，也会创建默认用户
  ASSERT_FALSE(result);
  return true;
}

TEST(config_default_values, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_default.conf");
  // 创建空的配置文件，只设置用户文件路径
  const std::string testFile = tempDir.filePath("test_config_default.conf");
  std::ofstream file(testFile);
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  // 创建用户文件
  std::ofstream ufile(userFile);
  ufile << "testuser = 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n";
  ufile.close();

  ConfigManager config;
  config.loadFromFile(testFile);

  // 检查默认值
  ASSERT_EQ("0.0.0.0", config.getServerConfig().ssh.listenAddress);
  ASSERT_EQ(2222, config.getServerConfig().ssh.port);
  ASSERT_EQ("password,publickey", config.getServerConfig().ssh.authMethods);
  ASSERT_FALSE(config.getServerConfig().ssh.permitRootLogin);
  ASSERT_EQ(3, config.getServerConfig().ssh.maxAuthTries);
  ASSERT_EQ(300, config.getServerConfig().ssh.idleTimeout);
  ASSERT_EQ(8888, config.getServerConfig().cluster.port);
  ASSERT_EQ(30, config.getServerConfig().cluster.heartbeatInterval);
  ASSERT_EQ(38000, config.getServerConfig().cluster.reverseTunnelPortStart);
  ASSERT_EQ(38199, config.getServerConfig().cluster.reverseTunnelPortEnd);
  ASSERT_EQ(3, config.getServerConfig().cluster.reverseTunnelRetries);
  ASSERT_EQ(7000, config.getServerConfig().cluster.reverseTunnelAcceptTimeoutMs);
  ASSERT_EQ(4, config.getServerConfig().cluster.forwardTaskThreads);
  ASSERT_EQ(300, config.getServerConfig().cluster.bridgeIdleTimeoutSeconds);
  ASSERT_EQ("info", config.getServerConfig().logging.level);
  ASSERT_TRUE(config.getServerConfig().logging.sessionRecording);
  ASSERT_EQ(0, config.getServerConfig().security.maxConnectionsPerMinute);
  ASSERT_EQ("/var/lib/ssh_jump/target_known_hosts",
            config.getServerConfig().security.targetKnownHostsFile);
  ASSERT_FALSE(config.getServerConfig().security.targetHostKeyTrustOnFirstUse);

  return true;
}

TEST(config_parse_quoted_values, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_quoted.conf");
  const std::string testFile = tempDir.filePath("test_config_quoted.conf");
  std::ofstream file(testFile);
  file << "[ssh]\n";
  file << "listen_address = \"192.168.1.1\"\n";
  file << "[logging]\n";
  file << "level = \"debug\"\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_EQ("192.168.1.1", config.getServerConfig().ssh.listenAddress);
  ASSERT_EQ("debug", config.getServerConfig().logging.level);

  return true;
}

TEST(config_parse_comments_and_empty_lines, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_comments.conf");
  const std::string testFile = tempDir.filePath("test_config_comments.conf");
  std::ofstream file(testFile);
  file << "# This is a comment\n";
  file << "\n";
  file << "; This is also a comment\n";
  file << "[ssh]\n";
  file << "# Port configuration\n";
  file << "port = 4444\n";
  file << "\n";
  file << "[cluster]\n";
  file << "port = 7777\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_EQ(4444, config.getServerConfig().ssh.port);
  ASSERT_EQ(7777, config.getServerConfig().cluster.port);

  return true;
}

TEST(config_validate_port_range, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_port.conf");
  const std::string testFile = tempDir.filePath("test_config_port.conf");
  std::ofstream file(testFile);
  file << "[ssh]\n";
  file << "port = 22\n";
  file << "[cluster]\n";
  file << "port = 1\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_EQ(22, config.getServerConfig().ssh.port);
  ASSERT_EQ(1, config.getServerConfig().cluster.port);

  return true;
}

TEST(config_security_settings, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_security.conf");
  const std::string testFile = tempDir.filePath("test_config_security.conf");
  std::ofstream file(testFile);
  file << "[security]\n";
  file << "command_audit = true\n";
  file << "allow_port_forwarding = false\n";
  file << "allow_sftp = false\n";
  file << "max_connections_per_minute = 120\n";
  file << "users_file = " << userFile << "\n";
  file << "target_known_hosts_file = " << tempDir.filePath("security_known_hosts") << "\n";
  file << "target_host_key_trust_on_first_use = true\n";
  file.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_TRUE(config.getServerConfig().security.commandAudit);
  ASSERT_FALSE(config.getServerConfig().security.allowPortForwarding);
  ASSERT_FALSE(config.getServerConfig().security.allowSftp);
  ASSERT_EQ(120, config.getServerConfig().security.maxConnectionsPerMinute);
  ASSERT_EQ(tempDir.filePath("security_known_hosts"),
            config.getServerConfig().security.targetKnownHostsFile);
  ASSERT_TRUE(config.getServerConfig().security.targetHostKeyTrustOnFirstUse);

  return true;
}

TEST(config_management_settings, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_mgmt.conf");
  const std::string testFile = tempDir.filePath("test_config_mgmt.conf");
  std::ofstream file(testFile);
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file << "[management]\n";
  file << "child_nodes_file = " << tempDir.filePath("child_nodes.conf") << "\n";
  file.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);
  ASSERT_EQ(tempDir.filePath("child_nodes.conf"),
            config.getServerConfig().management.childNodesFile);
  return true;
}

TEST(config_cluster_reverse_tunnel_validate, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_cluster_reverse_tunnel.conf");
  const std::string testFile = tempDir.filePath("test_config_cluster_reverse_tunnel.conf");
  std::ofstream file(testFile);
  file << "[cluster]\n";
  file << "reverse_tunnel_port_start = 45000\n";
  file << "reverse_tunnel_port_end = 45020\n";
  file << "reverse_tunnel_retries = 4\n";
  file << "reverse_tunnel_accept_timeout_ms = 12000\n";
  file << "forward_task_threads = 16\n";
  file << "bridge_idle_timeout_seconds = 1200\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_EQ(45000, config.getServerConfig().cluster.reverseTunnelPortStart);
  ASSERT_EQ(45020, config.getServerConfig().cluster.reverseTunnelPortEnd);
  ASSERT_EQ(4, config.getServerConfig().cluster.reverseTunnelRetries);
  ASSERT_EQ(12000, config.getServerConfig().cluster.reverseTunnelAcceptTimeoutMs);
  ASSERT_EQ(16, config.getServerConfig().cluster.forwardTaskThreads);
  ASSERT_EQ(1200, config.getServerConfig().cluster.bridgeIdleTimeoutSeconds);
  ASSERT_TRUE(config.validate());
  return true;
}

TEST(config_cluster_reverse_tunnel_invalid_range, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_cluster_reverse_tunnel_invalid.conf");
  const std::string testFile = tempDir.filePath("test_config_cluster_reverse_tunnel_invalid.conf");
  std::ofstream file(testFile);
  file << "[cluster]\n";
  file << "reverse_tunnel_port_start = 46010\n";
  file << "reverse_tunnel_port_end = 46000\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_FALSE(config.validate());
  return true;
}

TEST(config_cluster_forward_runtime_invalid, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_cluster_forward_runtime_invalid.conf");
  const std::string testFile = tempDir.filePath("test_config_cluster_forward_runtime_invalid.conf");

  std::ofstream file(testFile);
  file << "[cluster]\n";
  file << "forward_task_threads = 0\n";
  file << "bridge_idle_timeout_seconds = -5\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_FALSE(config.validate());
  return true;
}

TEST(config_security_rate_limit_invalid, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_security_rate_limit_invalid.conf");
  const std::string testFile = tempDir.filePath("test_config_security_rate_limit_invalid.conf");

  std::ofstream file(testFile);
  file << "[security]\n";
  file << "max_connections_per_minute = -1\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_FALSE(config.validate());
  return true;
}

TEST(config_security_target_known_hosts_invalid, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile =
      tempDir.filePath("test_users_security_target_known_hosts_invalid.conf");
  const std::string testFile =
      tempDir.filePath("test_config_security_target_known_hosts_invalid.conf");

  std::ofstream file(testFile);
  file << "[security]\n";
  file << "target_known_hosts_file = \n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_FALSE(config.validate());
  return true;
}

// ============================================
// 用户认证功能测试
// ============================================
TEST(config_user_auth_password, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_auth.conf");
  const std::string testFile = tempDir.filePath("test_config_user_auth.conf");

  std::ofstream configFile(testFile);
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  // 创建用户文件 - 密码为 "unit-test-fixture-only" 的 SHA256 哈希
  // unit-test-fixture-only 的 SHA256:
  // cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c
  std::ofstream ufile(userFile);
  ufile << "admin = cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c\n";
  ufile << "user1 = cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  ASSERT_TRUE(result);

  // 测试用户存在检查
  ASSERT_TRUE(config.userExists("admin"));
  ASSERT_TRUE(config.userExists("user1"));
  ASSERT_FALSE(config.userExists("nonexistent"));
  ASSERT_FALSE(config.userExists(""));

  // 测试密码验证
  ASSERT_TRUE(config.verifyUserPassword("admin", "unit-test-fixture-only"));
  ASSERT_TRUE(config.verifyUserPassword("user1", "unit-test-fixture-only"));
  ASSERT_FALSE(config.verifyUserPassword("admin", "wrongpassword"));
  ASSERT_FALSE(config.verifyUserPassword("admin", ""));
  ASSERT_FALSE(config.verifyUserPassword("nonexistent", "unit-test-fixture-only"));

  return true;
}

TEST(config_user_auth_publickey, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_pubkey.conf");
  const std::string testFile = tempDir.filePath("test_config_pubkey.conf");

  std::ofstream configFile(testFile);
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  // 创建用户文件，包含公钥指纹
  // 注意：配置文件使用 : 作为分隔符，所以公钥指纹不能包含 :
  // 这里使用纯十六进制格式的指纹（64个字符）
  const std::string fingerprint =
      "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
  std::ofstream ufile(userFile);
  ufile << "admin = "
           "cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c:"
        << fingerprint << "\n";
  ufile << "user1 = hash123\n";  // 没有公钥
  ufile.close();

  ConfigManager config;
  config.loadFromFile(testFile);

  // 测试公钥验证（现在仅使用完全匹配，移除了不安全的后缀匹配）
  ASSERT_TRUE(config.verifyUserPublicKey("admin", fingerprint));
  ASSERT_FALSE(config.verifyUserPublicKey("admin", "prefix-" + fingerprint));
  ASSERT_FALSE(config.verifyUserPublicKey("user1", "any-key"));
  ASSERT_FALSE(config.verifyUserPublicKey("admin", "0" + fingerprint.substr(1)));
  ASSERT_FALSE(config.verifyUserPublicKey("nonexistent", fingerprint));

  return true;
}

TEST(config_user_auth_sha256_fingerprint_format, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_pubkey_sha256.conf");
  const std::string testFile = tempDir.filePath("test_config_pubkey_sha256.conf");

  std::ofstream configFile(testFile);
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123:SHA256:abcDEF123456\n";
  ufile.close();

  ConfigManager config;
  ASSERT_TRUE(config.loadFromFile(testFile));

  const auto runtimeConfig = config.getServerConfig();
  auto it = runtimeConfig.users.find("admin");
  ASSERT_TRUE(it != runtimeConfig.users.end());
  ASSERT_EQ("SHA256:abcDEF123456", it->second.publicKey);

  ASSERT_TRUE(config.verifyUserPublicKey("admin", "SHA256:abcDEF123456"));
  ASSERT_FALSE(config.verifyUserPublicKey("admin", "SHA256:other"));
  return true;
}

TEST(config_user_auth_openssh_key_normalization, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_pubkey_openssh.conf");
  const std::string testFile = tempDir.filePath("test_config_pubkey_openssh.conf");

  std::ofstream configFile(testFile);
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  // "AQID" => bytes {0x01, 0x02, 0x03}
  std::ofstream ufile(userFile);
  ufile << "admin = hash123:ssh-rsa AQID\n";
  ufile.close();

  ConfigManager config;
  ASSERT_TRUE(config.loadFromFile(testFile));

  unsigned char blob[] = {0x01, 0x02, 0x03};
  unsigned char digest[SHA256_DIGEST_LENGTH] = {0};
  SHA256(blob, sizeof(blob), digest);

  std::stringstream ss;
  for (size_t i = 0; i < sizeof(digest); i++) {
    ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(digest[i]);
  }
  const std::string expectedFingerprint = ss.str();

  ASSERT_TRUE(config.verifyUserPublicKey("admin", expectedFingerprint));
  ASSERT_FALSE(config.verifyUserPublicKey("admin", "0000"));
  return true;
}

TEST(config_default_admin_user, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_nonexistent.conf");
  const std::string testFile = tempDir.filePath("test_config_default_admin.conf");

  std::ofstream configFile(testFile);
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  // 确保用户文件不存在

  ConfigManager config;
  bool result = config.loadFromFile(testFile);

  // 当用户文件不存在时，不会创建默认用户（安全行为）
  // loadFromFile 会返回 true（配置文件加载成功），但没有用户
  ASSERT_TRUE(result);
  ASSERT_FALSE(config.userExists("admin"));  // 不会自动创建 admin 用户
  ASSERT_FALSE(config.verifyUserPassword("admin", "unit-test-fixture-only"));

  return true;
}

TEST(config_load_users_from_file, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_load_users.conf");

  std::ofstream ufile(userFile);
  ufile << "# User configuration file\n";
  ufile << "\n";
  ufile << "admin = cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c\n";
  ufile
      << "developer = 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n";  // password
  ufile << "operator = hash456:ssh-rsa KEY123\n";
  ufile.close();

  ConfigManager config;
  bool result = config.loadUsers(userFile);

  ASSERT_TRUE(result);
  ASSERT_TRUE(config.userExists("admin"));
  ASSERT_TRUE(config.userExists("developer"));
  ASSERT_TRUE(config.userExists("operator"));
  ASSERT_EQ(3, config.getServerConfig().users.size());

  return true;
}

TEST(config_validate_config, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_validate.conf");
  ConfigManager config;

  // 创建有效的配置
  const std::string testFile = tempDir.filePath("test_config_validate.conf");

  std::ofstream configFile(testFile);
  configFile << "[ssh]\n";
  configFile << "port = 2222\n";
  configFile << "[cluster]\n";
  configFile << "port = 8888\n";
  configFile << "[security]\n";
  configFile << "users_file = " << userFile << "\n";
  configFile.close();

  std::ofstream ufile(userFile);
  ufile << "admin = hash123\n";
  ufile.close();

  config.loadFromFile(testFile);

  // 验证配置
  ASSERT_TRUE(config.validate());

  return true;
}

TEST(config_validate_creates_default_user, "配置管理") {
  TempDirectory tempDir;
  ConfigManager config;

  // 不加载任何配置，直接验证
  // validate 会检查是否有用户，没有用户时返回 false（安全行为）
  ASSERT_FALSE(config.validate());  // 没有用户，验证失败

  // 不会创建默认用户
  ASSERT_FALSE(config.userExists("admin"));

  return true;
}

TEST(config_user_disabled, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_disabled.conf");
  ConfigManager config;

  std::ofstream ufile(userFile);
  ufile << "active_user = cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c\n";
  ufile << "disabled_user = "
           "cb833cb6970bf0bb79cdd93bfb7e301084ffe39d0636df9540eab27b8bff498c:disabled\n";
  ufile.close();

  config.loadUsers(userFile);

  // 激活用户可以认证
  ASSERT_TRUE(config.verifyUserPassword("active_user", "unit-test-fixture-only"));
  ASSERT_TRUE(config.userExists("active_user"));

  // disabled 标记应生效
  ASSERT_FALSE(config.verifyUserPassword("disabled_user", "unit-test-fixture-only"));
  ASSERT_FALSE(config.userExists("disabled_user"));

  return true;
}

TEST(config_validate_auth_methods_invalid, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_auth_methods_invalid.conf");
  const std::string testFile = tempDir.filePath("test_config_auth_methods_invalid.conf");

  std::ofstream file(testFile);
  file << "[ssh]\n";
  file << "auth_methods = keyboard-interactive\n";
  file << "[security]\n";
  file << "users_file = " << userFile << "\n";
  file.close();

  std::ofstream users(userFile);
  users << "admin = hash123\n";
  users.close();

  ConfigManager config;
  bool loaded = config.loadFromFile(testFile);

  ASSERT_TRUE(loaded);
  ASSERT_FALSE(config.validate());
  return true;
}

TEST(config_verify_pbkdf2_invalid_iterations, "配置管理") {
  TempDirectory tempDir;
  ConfigManager config;
  config.updateServerConfig([](ServerConfig& serverConfig) {
    UserAuthInfo user;
    user.username = "badpbkdf2";
    user.enabled = true;
    user.passwordHash = "PBKDF2$not-a-number$0011$2233";
    serverConfig.users[user.username] = user;
  });

  ASSERT_FALSE(config.verifyUserPassword("badpbkdf2", "any-password"));
  return true;
}

TEST(config_crud_persists_users_file, "配置管理") {
  TempDirectory tempDir;
  const std::string userFile = tempDir.filePath("test_users_persist.conf");

  ConfigManager config;
  config.updateServerConfig([&](ServerConfig& serverConfig) {
    serverConfig.security.usersFile = userFile;
    serverConfig.users.clear();
  });

  UserAuthInfo user;
  user.username = "persisted";
  user.passwordHash = "PBKDF2$100000$0011$2233";
  user.publicKey = "SHA256:abc123";
  user.mustChangePassword = true;
  user.enabled = true;

  ASSERT_TRUE(config.createUser(user));

  ConfigManager reloaded;
  ASSERT_TRUE(reloaded.loadUsers(userFile));
  auto created = reloaded.getUser("persisted");
  ASSERT_TRUE(created.has_value());
  ASSERT_TRUE(created->mustChangePassword);
  ASSERT_TRUE(created->enabled);
  ASSERT_EQ(std::string("SHA256:abc123"), created->publicKey);

  ASSERT_TRUE(config.updateUser("persisted", [](UserAuthInfo& current) {
    current.enabled = false;
    current.mustChangePassword = false;
    current.publicKey.clear();
    return true;
  }));

  ConfigManager updated;
  ASSERT_TRUE(updated.loadUsers(userFile));
  auto updatedUser = updated.getUser("persisted");
  ASSERT_TRUE(updatedUser.has_value());
  ASSERT_FALSE(updatedUser->enabled);
  ASSERT_FALSE(updatedUser->mustChangePassword);
  ASSERT_TRUE(updatedUser->publicKey.empty());

  ASSERT_TRUE(config.deleteUser("persisted"));

  ConfigManager deleted;
  ASSERT_TRUE(deleted.loadUsers(userFile));
  ASSERT_FALSE(deleted.getUser("persisted").has_value());
  return true;
}

TEST(config_pbkdf2_strict_fields, "配置管理") {
  ConfigManager config;
  const std::string password("abc\0xyz", 7);
  const auto valid = security::hashPasswordPbkdf2(password);
  ASSERT_FALSE(valid.empty());
  const auto saltStart = valid.find('$', 7) + 1;
  const auto digestStart = valid.rfind('$') + 1;
  auto verify = [&](const std::string& hash) {
    config.updateServerConfig([&](ServerConfig& server) {
      auto& user = server.users["test"];
      user.enabled = true;
      user.passwordHash = hash;
    });
    return config.verifyUserPassword("test", password);
  };
  ASSERT_TRUE(verify(valid));
  ASSERT_FALSE(config.verifyUserPassword("test", "abc"));
  // Use matching digests so a rejection cannot be explained by a password mismatch.
  for (const int count : {1, 500000, 500001}) {
    const unsigned char salt[] = {0x01, 0x02};
    unsigned char digest[security::kPbkdf2HashLength] = {};
    ASSERT_EQ(1, PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt,
                                   sizeof(salt), count, EVP_sha512(), sizeof(digest), digest));
    const auto hash =
        "PBKDF2$" + std::to_string(count) + "$0102$" + security::bytesToHex(digest, sizeof(digest));
    ASSERT_EQ(count <= 500000, verify(hash));
  }
  const auto suffix = valid.substr(saltStart - 1);
  for (const auto* count : {"0", "-1", "2147483648", "100000x", "+100000", " 100000", "100000 "}) {
    ASSERT_FALSE(verify(std::string("PBKDF2$") + count + suffix));
  }
  ASSERT_FALSE(verify(valid + "$"));
  ASSERT_FALSE(verify(std::string(valid).insert(saltStart, "$")));
  ASSERT_FALSE(verify(std::string(valid).replace(saltStart, 2, "gg")));
  ASSERT_FALSE(verify(std::string(valid).replace(digestStart, 2, "1x")));
  ASSERT_FALSE(verify(valid.substr(0, valid.size() - 1)));
  return true;
}
