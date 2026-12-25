---
name: ssh-jumper
description: ssh-jumper 项目关键知识速查——构建/测试命令、服务端与 Agent 的 CLI 参数、控制通道协议要点、TLS/mTLS 配置、架构与线程模型、Docker 测试环境
whenToUse: 当用户在 ssh-jumper 仓库中构建/测试/部署、修改控制通道协议或转发逻辑、配置 TLS/mTLS、排查运行问题时
type: prompt
---

# ssh-jumper 项目速查

C++17 SSH 跳板机:服务端 `ssh_jump_server` + Agent `ssh_jump_agent` + 管理工具 `ssh_jump_cluster_admin_tool`。细节优先查阅本 skill 目录 `references/` 下对应文件与仓库 `docs/`、`AGENTS.md`。

## 构建与测试(详见 references/build-test.md)

```bash
./scripts/install_folly.sh --ensure-deps
cmake -B build -DBUILD_TESTING=ON
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure   # 单元 + 功能 + SSH 会话测试
```

- CI 强制执行 clang-format-14 和 clang-tidy-14，各提交的 lint 日志保留 7 天，复现命令见 `docs/performance.md`。
- 依赖:libssh>=0.10(系统包优先,否则 FetchContent 0.11.4 + BN_CTX 泄漏补丁)、OpenSSL 优先 3.0(1.1.1 回退有 EOL 告警)、nlohmann/json、Folly 必需
- 默认构建类型 RelWithDebInfo;CMake >= 3.16;加固 flags(stack-protector/PIE/relro/FORTIFY)仅作用于自有 target

## 运行要点(详见 references/run-deploy.md)

- 端口:`-p 2222`(用户 SSH)、`-a 8888`(Agent 控制通道);回拨端口池默认 38000-38199
- 日常启动需持久化用户库、独立管理凭据、有效权限文件和 `--default-target-user`。配置目标密钥、独立口令及已核对的 known_hosts。
- 秘密一律用 `--token-file`/环境变量,不进命令行;token 永不写日志
- 权限文件缺失或语法错误时拒绝启动。`--user` 和 `--user-hash` 仅在用户库不存在时引导。已配置的 Agent 仅使用对应 ID 的凭据。
- TLS:服务端 `--cluster-tls-cert/--cluster-tls-key`(加 `--cluster-tls-ca` 即 mTLS);Agent `--cluster-tls [--cluster-tls-ca] [--cluster-tls-cert/--cluster-tls-key]`;管理工具 `--tls-ca [--tls-cert/--tls-key]`;客户端按 `--server` 地址校验主机名(DNS SAN/IP SAN)+ SNI,证书 SAN 必须覆盖实际连接地址

## 协议要点(详见 references/protocol.md)

- 二进制帧:Magic `0x4A534853`("JSHS") + Type(1B) + Length(4B 大端) + JSON payload,上限 1MB
- 类型:0x01 REGISTER / 0x02 HEARTBEAT / 0x03 UNREGISTER / 0x06 FORWARD_REQUEST
- 2.0 起 REGISTER/FORWARD_REQUEST 必须 AES-256-GCM `secure` 封装(token 派生密钥,camelCase 字段,ts+nonce 防重放);明文 snake_case 是 1.x 旧协议,服务端会拒绝
- 心跳 30s 一次、payload 为空,服务端 90s 未收心跳下线 Agent;响应是 `OK:`/`ERR:` 文本(非 JSON)
- NAT 回拨:FORWARD_REQUEST 携带一次性 `callbackToken`,targetHost 强制 loopback;重试 3 次后回退直连

## 架构要点(详见 references/architecture.md,完整版 docs/architecture.md)

- 服务端单 epoll 事件循环承载控制面全部 IO,回调内禁止阻塞(TLS 握手为非阻塞状态机)
- 控制面 epoll 和 SSH 接入独立。Server 与 Agent 各有有界拨号池和 IoReactor，已连接的会话由固定 I/O 线程推进。
- 用户通过认证及授权后进入目标 SSH 状态机。退出时关闭通道后异步等待客户端断开，最长 1 秒。服务端拨号池等待回拨，Agent 中继两端的 TCP 数据。
- 并发约定:连接级 mutex 串行化 TLS 读写;close 在 manager 锁外;改 epoll 订阅前校验 fd 归属

## 测试环境(详见 references/testing-env.md)

GitHub Actions 对推送中的各提交、PR 合并结果和手动指定版本运行全套 CTest 和 Docker E2E。另在同一运行器比较当前提交和第一父提交的 Folly Release 构建，覆盖 10,000 个在线会话与 SSH 文件传输。具体触发条件与报告见 `docs/performance.md`。

- `ctest --test-dir build --output-on-failure` 覆盖单元、进程级功能与 Python SSHSessions 测试。ASan、TSan 使用独立构建目录。
- Docker 完整环境:`docker-compose.yml` + `docker/test.sh`(自动化)、`docker/perf-compare.sh`(Folly Release 基准)

## 凭据检查

推送和 PR 触发独立的 Credential checks 工作流。本地可安装 Gitleaks 8.28.0，按仓库根目录 CREDENTIALS.md 启用暂存区检查。禁止提交主机私钥、用户配置和实际令牌。
