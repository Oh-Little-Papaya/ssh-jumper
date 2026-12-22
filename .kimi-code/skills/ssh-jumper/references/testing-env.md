# 测试环境

来源:`docker/README.md`、`docker-compose.yml`、`docs/nat-test-matrix.md`。

## 测试金字塔

| 层 | 命令 | 说明 |
|----|------|------|
| 单元测试 | `./build/ssh_jump_tests` | Catch2,不依赖外部进程 |
| 功能测试 | `./build/ssh_jump_func_tests` | 真实拉起 server/agent 子进程:注册、多 Agent、错误 token、TLS、mTLS、端到端 SSH 会话(含 NAT 回拨,依赖本机 ssh/sshd,缺失自动 SKIP) |
| Docker E2E | `cd docker && ./test.sh` | 完整多容器环境,含 NAT 回拨链路检查 |

## Docker 环境

CI 使用独立的临时运行器，自动生成、掩码并传入 Compose 所需凭据，不读取生产密钥。四个 Agent 复用一个镜像。服务端以 `stdbuf -oL` 启动，确保测试能在运行中读到注册和回拨日志。客户端搜索测试需输入序号确认候选，回车取消选择。

- `docker-compose.yml` 一键拉起 server + 多 agent + 客户端容器;先 `cp .env.example .env` 并替换为强随机值
- `docker/test.sh` 自动化测试;`docker/manual-test.sh` 手工;`docker/perf-compare.sh` Folly ON/OFF 基准(参数 `TASKS`/`WORK`/`ROUNDS`,`KEEP_ARTIFACTS=1` 保留现场)
- 客户端容器内 `ssh` 连接可看到 4 个资产的交互菜单;密码取 `.env` 的 `JUMP_PASS`
- NAT 打洞矩阵见 `docs/nat-test-matrix.md`:覆盖各 NAT 类型下回拨成功率与失败回退直连的验证

## 功能测试环境(func_tests/test_env.h)

- 临时目录生成全套配置:用户文件、agent 配置、测试 CA 及 CA 签发的服务端/客户端证书(SAN 含 `DNS:localhost, IP:127.0.0.1`)
- server 以 `--cluster-tls-cert/key` 启动;agent 以 `--cluster-tls --cluster-tls-ca` 启动
- 端口随机分配,测试结束自动清理

## SSH 回归

`ctest --test-dir build -R SSHSessions --output-on-failure` 验证 12 个真实菜单、并发退出码、重启、审批接口、空闲回收和 PTY 变化。功能环境显式传入临时权限及录制目录。`SSHJUMP_REQUIRE_E2E=1` 使缺少依赖时失败。目标 sshd 可管理 PTY 时可附加 `SSHJUMP_TEST_PTY=1`。运行说明见 `docs/performance.md`。
