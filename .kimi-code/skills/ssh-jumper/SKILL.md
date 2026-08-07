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
cmake -B build -DENABLE_FOLLY=OFF -DBUILD_TESTING=ON \
      -DCMAKE_PREFIX_PATH=/tmp/nlohmann-json-local/usr
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure   # 单元 + 功能测试
```

- 依赖:libssh>=0.10(系统包优先,否则 FetchContent 0.11.4 + BN_CTX 泄漏补丁)、OpenSSL 优先 3.0(1.1.1 回退有 EOL 告警)、nlohmann/json、Folly 可选(默认 AUTO)
- 默认构建类型 RelWithDebInfo;CMake >= 3.16;加固 flags(stack-protector/PIE/relro/FORTIFY)仅作用于自有 target

## 运行要点(详见 references/run-deploy.md)

- 端口:`-p 2222`(用户 SSH)、`-a 8888`(Agent 控制通道);回拨端口池默认 38000-38199
- 必填:`--token`(集群)、`--admin-token`(管理,与集群 token 分离)、`--user`/`--user-hash`、`--default-target-user`(不再默认 root)
- 秘密一律用 `--token-file`/环境变量,不进命令行;token 永不写日志
- 权限 fail-closed:权限文件缺失才兜底 allow_all 并告警
- TLS:服务端 `--cluster-tls-cert/--cluster-tls-key`(加 `--cluster-tls-ca` 即 mTLS);Agent `--cluster-tls [--cluster-tls-ca] [--cluster-tls-cert/--cluster-tls-key]`;管理工具 `--tls-ca [--tls-cert/--tls-key]`;客户端按 `--server` 地址校验主机名(DNS SAN/IP SAN)+ SNI,证书 SAN 必须覆盖实际连接地址

## 协议要点(详见 references/protocol.md)

- 二进制帧:Magic `0x4A534853`("JSHS") + Type(1B) + Length(4B 大端) + JSON payload,上限 10MB
- 类型:0x01 REGISTER / 0x02 HEARTBEAT / 0x03 UNREGISTER / 0x06 FORWARD_REQUEST
- 2.0 起 REGISTER/FORWARD_REQUEST 必须 AES-256-GCM `secure` 封装(token 派生密钥,camelCase 字段,ts+nonce 防重放);明文 snake_case 是 1.x 旧协议,服务端会拒绝
- 心跳 30s 一次、payload 为空,服务端 90s 未收心跳下线 Agent;响应是 `OK:`/`ERR:` 文本(非 JSON)
- NAT 回拨:FORWARD_REQUEST 携带一次性 `callbackToken`,targetHost 强制 loopback;重试 3 次后回退直连

## 架构要点(详见 references/architecture.md,完整版 docs/architecture.md)

- 服务端单 epoll 事件循环承载控制面全部 IO,回调内禁止阻塞(TLS 握手为非阻塞状态机)
- 线程:主事件循环 / checkAgentHealth 定时器 / SSH accept 线程 / ThreadPool×8 / DataBridge×2 每会话;Agent 侧 workerLoop + submitForwardTask 转发执行器
- 数据流:用户 SSH → InteractiveSession → establishForwardConnection → 控制通道下发 FORWARD_REQUEST → Agent 连本地 sshd → DataBridge 双向转发(半关闭传播)
- 并发约定:连接级 mutex 串行化 TLS 读写;close 在 manager 锁外;改 epoll 订阅前校验 fd 归属

## 测试环境(详见 references/testing-env.md)

- `./build/ssh_jump_tests` 单元测试 / `./build/ssh_jump_func_tests` 功能测试(真实拉起 server+agent,含 TLS)
- Docker 完整环境:`docker-compose.yml` + `docker/test.sh`(自动化)、`docker/perf-compare.sh`(Folly ON/OFF 基准)
