# Agent 开发指南

本文件面向需要修改、构建、测试 `ssh-jumper` 的开发者/Agent。

## 项目概览

- **语言**: C++17
- **构建系统**: CMake >= 3.16
- **主要依赖**:
  - libssh >= 0.10.0（优先系统包；系统版本过低时通过 FetchContent 从源码构建）
  - OpenSSL >= 3.0（推荐；1.1.1 已 EOL，仍可构建但 CMake 会告警，未来版本将移除支持）
  - nlohmann/json
  - Folly（可选，`ENABLE_FOLLY=AUTO/ON/OFF`，默认自动检测）
  - Catch2 v2（已 vendored 到 `tests/catch2/`，仅测试使用）

## 快速构建

```bash
# 基本构建（关闭 Folly，使用本地 nlohmann_json）
cmake -B build -DENABLE_FOLLY=OFF -DBUILD_TESTING=ON \
      -DCMAKE_PREFIX_PATH=/tmp/nlohmann-json-local/usr
cmake --build build -j$(nproc)
```

常用选项：

| 选项 | 说明 |
|------|------|
| `-DENABLE_FOLLY=AUTO` | 自动检测并使用 Folly（默认） |
| `-DENABLE_FOLLY=ON/OFF` | 强制启用/禁用 Folly |
| `-DENABLE_ASAN=ON` | 开启 AddressSanitizer |
| `-DBUILD_TESTING=ON/OFF` | 是否构建测试（默认 ON） |
| `-DBUILD_BENCHMARKS=ON` | 构建性能基准 |
| `-DALLOW_FETCHCONTENT=ON/OFF` | 允许/禁止 FetchContent（默认 ON） |

## 运行测试

```bash
# 全量测试
ctest --test-dir build --output-on-failure

# 仅单元测试
./build/ssh_jump_tests

# 仅功能测试（会实际启动 server/agent 进程）
./build/ssh_jump_func_tests
```

单元测试与功能测试均已迁移到 Catch2。测试源文件仍保留旧的 `TEST(...)` / `FUNC_TEST_WITH_TIMEOUT(...)` 宏签名，由 `tests/test_framework.h` 和 `func_tests/func_test_framework.h` 转发到 Catch2。

## 代码规范

- 使用 `.clang-format` 进行格式化（如本地有 clang-format）。
- 提交前建议运行 `.clang-tidy` 检查：
  ```bash
  cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ...
  clang-tidy -p build src/*.cpp
  ```
- 保持最小改动；安全相关改动需同步更新文档与测试。
- **Skill 同步**：任何构建命令、CLI 参数、协议、架构、部署或测试流程的变化，除更新 `docs/` 外，还需同步更新项目 skill `.kimi-code/skills/ssh-jumper/`（`SKILL.md` 及 `references/` 下对应文件），保持速查信息与实现一致。

## 关键安全约定

- **Token 不得出现在命令行示例/文档中**；优先使用环境变量或文件。
- **控制通道 TLS**: 生产环境应启用 `--cluster-tls-cert`/`--cluster-tls-key`，Agent/管理工具对应启用 `--cluster-tls`/`--tls-ca`；服务端加 `--cluster-tls-ca` 启用 mTLS 时，Agent 需 `--cluster-tls-cert`/`--cluster-tls-key`、管理工具需 `--tls-cert`/`--tls-key` 提供客户端证书。客户端按 `--server` 地址校验服务器证书主机名（支持 IP SAN），证书 SAN 必须覆盖实际连接地址。
- **默认目标用户**: `--default-target-user` 为必填项，不再默认 `root`。
- **文件持久化**: 配置文件/用户文件写入使用临时文件 + `chmod` + `rename` 原子写入。

## 目录结构

```
include/        # 公共头文件
src/            # 源码
  main.cpp              # 服务端入口
  agent_main.cpp        # Agent 入口
  cluster_admin_tool.cpp# 管理 CLI
  cluster_manager.cpp   # 集群控制面服务端(ClusterManager/AgentConnection)
  agent_client.cpp      # Agent 控制通道客户端(ClusterAgentClient)
  cluster_forward.cpp   # 转发共享(协议编解码/执行器/桥接)
  tls_transport.cpp     # TLS 传输层封装
  ...
tests/          # 单元测试（Catch2）
func_tests/     # 功能测试（Catch2）
docs/           # 文档
scripts/        # 安装/依赖脚本
config/         # 配置示例（已标记为弃用，仅 CLI 驱动）
```

## 提交建议

改动较多时，建议按主题拆分 commit：

1. 构建系统 / CMake
2. 源码安全与并发加固
3. TLS/mTLS 控制通道
4. 测试框架迁移与测试改进
5. 文档/配置更新
