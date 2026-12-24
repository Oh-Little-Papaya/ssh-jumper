# 测试环境

来源:`docker/README.md`、`docker-compose.yml`、`docs/nat-test-matrix.md`。

## 测试金字塔

| 层 | 命令 | 说明 |
|----|------|------|
| 单元测试 | `./build/ssh_jump_tests` | Catch2,不依赖外部进程 |
| 功能测试 | `./build/ssh_jump_func_tests` | 真实拉起 server/agent 子进程:注册、多 Agent、错误 token、TLS、mTLS、端到端 SSH 会话(含 NAT 回拨,依赖本机 ssh/sshd,缺失自动 SKIP) |
| Docker E2E | `cd docker && ./test.sh` | 完整多容器环境,含 NAT 回拨链路检查 |

## Release 性能测试

`bash tests/perf/run.sh compare` 在同一 Linux 主机串行对比当前提交和第一父提交的 Folly Release 构建。需要至少两层 Git 历史、CMake、Ninja、ccache、Folly、Python 3.10+、OpenSSH 和 10,256 个文件描述符的硬限制。每档验证 100、1,000、10,000 个活跃菜单，记录登录耗时和资源。全量刷新至少运行 3 轮且持续 1 秒以上，微基准交替测量父版本和当前版本。运行器主目录应可写且符合 sshd 严格权限校验。先做 4 KiB 预检，再对 64 MiB 文件做 Agent 回拨双向校验。结果在 `perf-results/`。

每周的 `soak.yml` 默认串行跑 6 段各 4 小时，每段重新启动。专用隔离运行器可从 main 手动选择连续模式，等同 `bash tests/perf/run.sh soak 86400`，详见 `docs/performance.md`。

## Docker 环境

CI 使用独立的临时运行器，自动生成、掩码并传入 Compose 所需凭据，不读取生产密钥。四个 Agent 复用一个镜像。服务端以 `stdbuf -oL` 启动，确保测试能在运行中读到注册和回拨日志。客户端搜索测试需输入序号确认候选，回车取消选择。

- `docker-compose.yml` 一键拉起 server + 多 agent + 客户端容器;先 `cp .env.example .env` 并替换为强随机值
- `docker/test.sh` 自动化测试;`docker/manual-test.sh` 手工;`docker/perf-compare.sh` Folly Release 基准(参数 `TASKS`/`WORK`/`ROUNDS`,`KEEP_ARTIFACTS=1` 保留现场)
- 客户端容器内 `ssh` 连接可看到 4 个资产的交互菜单;密码取 `.env` 的 `JUMP_PASS`
- NAT 打洞矩阵见 `docs/nat-test-matrix.md`:覆盖各 NAT 类型下回拨成功率与失败回退直连的验证

## 功能测试环境(func_tests/test_env.h)

- 临时目录生成全套配置:用户文件、agent 配置、测试 CA 及 CA 签发的服务端/客户端证书(SAN 含 `DNS:localhost, IP:127.0.0.1`)
- server 以 `--cluster-tls-cert/key` 启动;agent 以 `--cluster-tls --cluster-tls-ca` 启动
- 端口随机分配,测试结束自动清理

## SSH 回归

`ctest --test-dir build -R SSHSessions --output-on-failure` 验证 12 个真实菜单、并发退出码、重启、审批接口、空闲回收和 PTY 变化。功能环境显式传入临时权限及录制目录。`SSHJUMP_REQUIRE_E2E=1` 使缺少依赖时失败。目标 sshd 可管理 PTY 时可附加 `SSHJUMP_TEST_PTY=1`。运行说明见 `docs/performance.md`。
