# 性能与回归测试

## 持续集成

[GitHub Actions](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/ci.yml) 在推送到任意分支或标签时启动。一次推送中，CI 为事件中的每个提交和分支最新版本去重后分别运行测试。单次超过 256 个版本时任务会明确报错，请分批推送。PR 测试合并结果，也可在 Actions 页面手动选择分支运行。

- Debug、Release、ASan（含泄漏检查）、TSan 全部使用 Folly，各执行完整 CTest。任一组失败不会取消其他组。缺少核心测试、测试被跳过或测试失败都会使 CI 失败。
- 每个版本和构建都有独立的 JUnit 报告及日志，在运行页面的 Artifacts 中保留 7 天。另有 `release-perf` 任务在同一台机器上串行测试两版 Folly Release 构建，汇总和原始指标保留 30 天。
- Docker 在单独的临时运行器上运行 `docker/test.sh`，每次生成临时凭据，验证四个 Agent、权限、回拨、会话、节点管理和客户端交互。无需配置仓库密钥。容器入口通过 `stdbuf -oL` 按行输出服务端日志，测试会检查每个 Agent 的注册事件和目标节点的新回拨事件。
- lint 使用 LLVM 14，格式错误、静态分析警告和工具执行错误都会使 CI 失败。即使格式检查失败，仍会运行静态分析。工具安装成功后，已执行步骤的格式检查、CMake 配置和静态分析日志会按提交分别保存到同一个 lint 制品中，保留 7 天。外部 NAT 环境仍需单独验证。

### 本地复现 lint

安装构建依赖、Ninja、clang-format-14 和 clang-tidy-14 后，在仓库根目录执行以下命令。格式检查覆盖自有 C++ 源文件和头文件，跳过随仓库分发的 Catch2。静态分析检查生产代码及其引用的项目头文件。

```bash
clang-format-14 --dry-run --Werror \
  src/*.cpp src/*.h include/*.h tests/*.cpp tests/*.h tests/perf/*.cpp \
  func_tests/*.cpp func_tests/*.h
cmake -S . -B build-lint -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
clang-tidy-14 -p build-lint --warnings-as-errors='*' \
  --header-filter="^$PWD/(src|include)/" src/*.cpp
```

## 每次提交的 Release 对比

运行 `bash tests/perf/run.sh compare`。需要 Linux、至少两层 Git 历史、可用的 CMake / Ninja / ccache 和 Folly、Python 3.10+、OpenSSH 客户端与 `/usr/sbin/sshd`，以及至少 10,256 个可用文件描述符的硬限制。使用干净的检出目录。比较对象为当前工作区和 `HEAD^1`，脚本将父提交检出到临时目录。结果在 `perf-results/`，可用 `PERF_RESULTS` 改写。

1. 当前版本和第一父提交均使用 Release 配置，微基准必须输出 `MODE=folly`。SSH 测试先运行父版本，再运行当前版本。两次测量均使用当前版本的压测客户端。报告列出两版数值和相对变化。
2. 每个版本运行 5 组微基准，每组交换两版的测量顺序。每组 5 轮，每轮 100,000 个任务，每个任务工作量 200。报告取组内任务吞吐中位数的中位数，以及五组本机中继延迟各分位数的中位数。
3. 在环回地址启动独立服务端、Agent 和仅接受临时密钥的 OpenSSH 目标。临时文件放在运行账户主目录下的 0700 目录中，以保留 sshd 严格权限校验。加压前先双向传输 4 KiB 验证链路。`ssh_jump_load` 以最多 24 个工作线程分批建立 100、1,000、10,000 个同时在线的 SSH 菜单会话。每档统计新增 100、900、9,000 个会话从建连、公钥认证到读完首屏的 P50/P95/P99。每档在全部会话上刷新菜单至少 3 次且持续至少 1 秒，每轮核对目标资产，以整个窗口计算刷新吞吐和 CPU 利用率，降低计时颗粒度造成的误差。10,000 指同时保持的菜单数，不代表同时启动 10,000 次握手或文件传输。
4. 各档从 `/proc` 读取服务端和 Agent 的 CPU 时间增量、阶段结束时 RSS、线程和 FD 数。CPU 100% 对应单核。每次登录 CPU 时间按新增会话数均摊。服务端和客户端共享运行器，结果受机器负载影响。
5. 保持 10,000 个菜单连接，另开真实 SSH 会话，经 Agent 回拨至受限 sshd，传输 64 MiB 随机文件，3 轮上传和下载分别取中位数。就绪时间包括启动 OpenSSH 客户端、两段认证和目标程序启动。吞吐计时从目标就绪后开始，包含读写与会话收尾。上传由目标返回 SHA-256，下载由本地校验。传输使用无 PTY 二进制流，关闭会话录制。
6. 每个构建继续保活至少 30 秒并复查所有会话。连接丢失、内容不符、进程异常或结果不完整直接失败。CI 在 Actions 摘要中展示对比表，`*-release-perf-*` 产物含两版原始 JSON、分时 JSONL、运行器信息和 `summary.md`。

### 退化检查

`tests/perf/report.py` 将当前版本与同机第一父版本比较。共享运行器有噪声，以下是初始报警阈值，可按实测波动调整。触发任一项即使任务失败。

- 调度吞吐、上传或下载吞吐下降超过 35%，本机中继 P95 或目标 SSH 就绪时间增加超过 60%。
- 10,000 档新增登录吞吐下降超过 35%、登录 P95 增加超过 60%、每次登录 CPU 时间增加超过 50%、全量刷新吞吐下降超过 40% 或服务端 RSS 增加超过 30%。

### 24 小时稳定性

[SSH stability 工作流](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/soak.yml) 每周日北京时间 06:17 定时触发，也可手动启动。当前提交的 Folly Release 构建保持 100 个会话，约每 30 秒刷新全部菜单，每 5 分钟及结束时做 1 MiB 双向传输。期间服务器或 Agent 相对预热后增长超过 8 个 FD、4 个线程或 64 MiB RSS 会失败。

- 默认 `hosted-segments` 在同一提交上依次完成 6 个 4 小时任务。每段使用新的运行器和进程。累计 24 小时不能证明单个进程跨段无泄漏。
- `continuous-self-hosted` 仅允许在 `main` 手动启动。需带 `ssh-jumper-perf` 标签的隔离 Linux x64 专用运行器，预装上述依赖。也可在专用机器直接执行 `bash tests/perf/run.sh soak 86400`，每个构建保持同一组进程和会话至少 24 小时。先用 `bash tests/perf/run.sh soak 65` 可快速检查采样。

## 测量范围

`ssh_jump_perf_bench` 使用和 Agent 相同的 `ForwardExecutor`。任务统一由 `folly::CPUThreadPoolExecutor` 执行。调度测试在队列满时等待可用名额，输出每轮耗时与任务吞吐。`RELAY_RTT_US_P50/P95/P99` 来自生产中继上的两对本机 socketpair，预热 10 次再测 1000 次单字节往返。该数字不包含网络、目标 SSH 握手和终端渲染。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCHMARKS=ON
cmake --build build -j4
./build/ssh_jump_perf_bench --tasks 10000 --work 200 --rounds 5
ctest --test-dir build --output-on-failure
```

找不到 Folly 会配置失败。可先运行 `./scripts/install_folly.sh --ensure-deps`。过去每任务新建线程的旧基准不能与当前结果直接比较。

## 在线指标

每 30 秒采样一次 `SSH metrics`。`active` 包含握手、认证和已建立的连接。`pending` 是待接入队列，`setup_pending` 是等待拨号的任务数。`ready_us_p95` 和 `ready_us_p99` 使用本周期最近至多 4096 条从接入至首次交互处理完成的样本。直连仅计到开始建连。`bytes_per_sec` 统计双向转发的业务字节。`threads`、`open_fds` 和 `rss_bytes` 从 Linux 的 `/proc/self` 读取。

`--max-connections` 只设接入上限。评估实际容量时还要记录客户端首次看到菜单的时间、拒绝与过期数量、慢读端占比、审计写入耗时和目标连接超时。

## 测试环境

- CTest 的 `SSHSessions` 需要 Python 3、OpenSSH 客户端和可用的 `/dev/ptmx`。它验证一轮 12 个真实菜单连接、容量拒绝、并发正常退出时的客户端返回码、活动和空闲、重启、强制改密、带未完成握手的退出，以及经 Agent 转发到第二个 SSH 会话的初始 PTY 和窗口变化。
- `FunctionalTests` 使用临时证书、节点独立凭据和临时 OpenSSH 服务。设置 `SSHJUMP_REQUIRE_E2E=1` 可将缺少 sshd 等依赖视为失败。默认无 PTY 用例验证加密私钥、输出续期和录制。允许目标 sshd 分配终端及维护登录记录的环境还可设置 `SSHJUMP_TEST_PTY=1`。
- 分别建立 `-DENABLE_ASAN=ON` 和 `-DENABLE_TSAN=ON` 构建目录，二者不可同时启用。运行同一套 CTest。

## Docker 内微基准

在 Docker builder 中运行当前版本的 Folly Release 微基准。跨版本对比使用 `bash tests/perf/run.sh compare`。

```bash
./docker/perf-compare.sh
```

可选参数:

- `TASKS` 默认 `30000`
- `WORK` 默认 `200`
- `ROUNDS` 默认 `5`
- `KEEP_ARTIFACTS=1` 保留本次镜像。默认只移除脚本创建的镜像标签，保留构建缓存。

示例:

```bash
TASKS=50000 WORK=300 ROUNDS=7 ./docker/perf-compare.sh
```

## 凭据检查

推送和 PR 触发独立的 Credential checks 工作流。本地可安装 Gitleaks 8.28.0，按仓库根目录 CREDENTIALS.md 启用暂存区检查。禁止提交主机私钥、用户配置和实际令牌。
