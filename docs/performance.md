# 性能与回归测试

## 持续集成

[GitHub Actions](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/ci.yml) 在推送到任意分支或标签时启动。一次推送中，CI 为事件中的每个提交和分支最新版本去重后分别运行测试。单次超过 256 个版本时任务会明确报错，请分批推送。PR 测试合并结果，也可在 Actions 页面手动选择分支运行。

- Debug、Release + Folly、ASan（含泄漏检查）、TSan 各执行完整 CTest。任一组失败不会取消其他组。缺少核心测试、测试被跳过或测试失败都会使 CI 失败。
- 每个版本和构建都有独立的 JUnit 报告及日志，在运行页面的 Artifacts 中保留 7 天。Debug 和 Folly 另跑转发基准，不以机器速度设阈值。
- Docker 在单独的临时运行器上运行 `docker/test.sh`，每次生成临时凭据，验证四个 Agent、权限、回拨、会话、节点管理和客户端交互。无需配置仓库密钥。容器入口通过 `stdbuf -oL` 按行输出服务端日志，测试会检查每个 Agent 的注册事件和目标节点的新回拨事件。
- clang-format 和 clang-tidy 只报告问题，不阻断 CI。手动 NAT 环境验证和大规模性能对比可按需另行执行。

## 测量范围

`ssh_jump_perf_bench` 使用和 Agent 相同的 `ForwardExecutor`。标准库构建使用固定线程池，Folly 构建使用 `CPUThreadPoolExecutor`。调度测试在队列满时等待可用名额，输出每轮耗时与任务吞吐。`RELAY_RTT_US_P50/P95/P99` 来自生产中继上的两对本机 socketpair，预热 10 次再测 1000 次单字节往返。该数字不包含网络、目标 SSH 握手和终端渲染。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_FOLLY=OFF -DBUILD_BENCHMARKS=ON
cmake --build build -j4
./build/ssh_jump_perf_bench --tasks 10000 --work 200 --rounds 5
ctest --test-dir build --output-on-failure
```

显式 `ENABLE_FOLLY=ON` 时找不到 Folly 会配置失败。`AUTO` 允许回退。过去每任务新建线程的旧基准不能与当前结果直接比较。

## 在线指标

每 30 秒采样一次 `SSH metrics`。`active` 包含握手、认证和已建立的连接。`pending` 是待接入队列，`setup_pending` 是等待拨号的任务数。`ready_us_p95` 和 `ready_us_p99` 使用本周期最近至多 4096 条从接入至首次交互处理完成的样本。直连仅计到开始建连。`bytes_per_sec` 统计双向转发的业务字节。`threads`、`open_fds` 和 `rss_bytes` 从 Linux 的 `/proc/self` 读取。

`--max-connections` 只设接入上限。评估实际容量时还要记录客户端首次看到菜单的时间、拒绝与过期数量、慢读端占比、审计写入耗时和目标连接超时。

## 测试环境

- CTest 的 `SSHSessions` 需要 Python 3、OpenSSH 客户端和可用的 `/dev/ptmx`。它验证一轮 12 个真实菜单连接、容量拒绝、并发正常退出时的客户端返回码、活动和空闲、重启、强制改密、带未完成握手的退出，以及经 Agent 转发到第二个 SSH 会话的初始 PTY 和窗口变化。
- `FunctionalTests` 使用临时证书、节点独立凭据和临时 OpenSSH 服务。设置 `SSHJUMP_REQUIRE_E2E=1` 可将缺少 sshd 等依赖视为失败。默认无 PTY 用例验证加密私钥、输出续期和录制。允许目标 sshd 分配终端及维护登录记录的环境还可设置 `SSHJUMP_TEST_PTY=1`。
- 分别建立 `-DENABLE_ASAN=ON` 和 `-DENABLE_TSAN=ON` 构建目录，二者不可同时启用。运行同一套 CTest。检查 Folly 编译宏时应在 `compile_commands.json` 中确认 `-DSSHJUMP_USE_FOLLY`。

## Docker 内对比测试

项目提供了 Folly ON/OFF 同环境基准对比脚本:

```bash
./docker/perf-compare.sh
```

可选参数:

- `TASKS` 默认 `30000`
- `WORK` 默认 `200`
- `ROUNDS` 默认 `5`
- `KEEP_ARTIFACTS=1` 保留对比镜像和构建缓存（默认自动清理）

示例:

```bash
TASKS=50000 WORK=300 ROUNDS=7 ./docker/perf-compare.sh
```
