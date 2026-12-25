# 构建与测试

来源:`AGENTS.md`、`CMakeLists.txt`、`docs/performance.md`。

## 构建

```bash
./scripts/install_folly.sh --ensure-deps
cmake -B build -DBUILD_TESTING=ON
cmake --build build -j$(nproc)
```

常用选项:

| 选项 | 说明 |
|------|------|
| `-DENABLE_ASAN=ON` | 开启 AddressSanitizer |
| `-DBUILD_TESTING=ON/OFF` | 是否构建测试(默认 ON) |
| `-DBUILD_BENCHMARKS=ON` | 构建性能基准 |
| `-DALLOW_FETCHCONTENT=ON/OFF` | 允许/禁止 FetchContent(默认 ON) |
| `-DUSE_SYSTEM_LIBSSH=ON/OFF` | 优先系统 libssh(默认 ON,找不到自动回退 FetchContent) |

## 依赖

- CMake >= 3.16;单配置生成器缺省构建类型为 RelWithDebInfo
- libssh >= 0.10.0;FetchContent 构建 0.11.4 并自动套用 `cmake/patches/libssh-0.11.x-bnctx-leak.patch`(OpenSSL < 3.0 路径的 BN_CTX 泄漏,上游未修)
- OpenSSL:优先 >= 3.0;回退 1.1.1 时 configure 告警(EOL,未来移除)
- nlohmann/json 和 Folly 均为必需依赖。非默认安装位置通过 `CMAKE_PREFIX_PATH` 指定。
- 加固 flags(-fstack-protector-strong、-fPIE/-pie、-Wl,-z,relro,-znow、Release 下 -D_FORTIFY_SOURCE=2)只加在自有 target 上,不影响 _deps

## 测试

```bash
ctest --test-dir build --output-on-failure   # 全量
./build/ssh_jump_tests                       # 仅单元测试(Catch2)
./build/ssh_jump_func_tests                  # 仅功能测试(真实拉起 server/agent 进程,含 TLS)
```

- 测试框架:Catch2 v2(vendored 在 `tests/catch2/`);旧 `TEST(...)` / `FUNC_TEST_WITH_TIMEOUT(...)` 宏由 `tests/test_framework.h`、`func_tests/func_test_framework.h` 转发到 Catch2
- 功能测试:`test_integration.cpp`(注册/多 Agent/错误 token)、`test_mtls.cpp`(mTLS 注册成功/无证书失败)、`test_e2e_ssh.cpp`(本机临时 sshd 的端到端会话 + NAT 回拨链路)
- 功能测试环境:`func_tests/test_env.h` 生成测试 CA + CA 签发的服务端/客户端证书(SAN 含 DNS:localhost, IP:127.0.0.1)
- `ci.yml` 按推送中的提交去重，调用 `test-commit.yml`。Debug、Release、ASan（含泄漏检查）、TSan 均使用 Folly 并执行完整 CTest，检查跳过和漏注册，上传 JUnit 报告。`release-perf` 单独用 `bash tests/perf/run.sh compare` 对比当前提交和第一父提交的 Folly Release 性能。开启 `BUILD_BENCHMARKS` 会同时构建 `ssh_jump_perf_bench` 和 `ssh_jump_load`。
- 缓存 Folly 时，`scripts/install_folly.sh --ensure-deps` 确保新运行器仍安装系统依赖。Docker E2E 独立执行。格式检查与静态分析分别报告，任一失败都会阻断 CI。
- 按 `docs/performance.md` 的命令运行 LLVM 14。clang-format 覆盖自有源码和测试，clang-tidy 对生产源码及其引用的项目头文件启用警告即错误。在 Actions 的 `<提交 SHA>-lint-<运行尝试次数>` 制品中查看日志，保留 7 天。显式启用 `ENABLE_CLANG_TIDY` 时，缺少工具会导致配置失败。
- 微基准:`tests/benchmark_forward_executor.cpp`(`-DBUILD_BENCHMARKS=ON`);Folly Release 单版测试用 `./docker/perf-compare.sh`

## 产物

`build/` 下:`ssh_jump_server`、`ssh_jump_agent`、`ssh_jump_cluster_admin_tool`、`ssh_jump_user_tool`、`ssh_jump_node_tool`、`ssh_jump_tests`、`ssh_jump_func_tests`。

## 验证构建

缺少 Folly 时配置失败。微基准必须输出 `MODE=folly`。`-DENABLE_TSAN=ON` 与 ASan 分开构建。测试需 Python 3、OpenSSH、可用的 PTY 和 OpenSSL CLI。基准使用生产 ForwardExecutor，分别输出调度吞吐和本机转发往返延时。

## 凭据检查

推送和 PR 触发独立的 Credential checks 工作流。本地可安装 Gitleaks 8.28.0，按仓库根目录 CREDENTIALS.md 启用暂存区检查。禁止提交主机私钥、用户配置和实际令牌。
