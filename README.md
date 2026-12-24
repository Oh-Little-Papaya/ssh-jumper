# SSH Jump Server

[![CI](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/ci.yml)

## 功能介绍

SSH Jump Server 是一个轻量级跳板机系统，包含服务端（`ssh_jump_server`）与 Agent（`ssh_jump_agent`），用于统一接入和管理内网主机。

- 统一 SSH 入口：用户只需连接 jump-server，即可访问后端资产。
- Agent 使用独立凭据注册。共享注册需要显式开启。
- 资产目录与选择：支持交互式菜单和按资产名直连两种访问方式。
- 运行时集群管理：`ssh_jump_cluster_admin_tool` 同时支持用户和集群节点 CRUD。
- 安全增强：管理 token 与集群 token 分离、无默认弱口令、管理请求与 agent 注册负载加密传输；控制通道可选 TLS 1.2+ 传输层加密。

## 1) 安装与编译

服务端和 Agent 均使用 Folly 线程池，节点注册表使用 `F14FastMap`。一键安装会自动安装 Folly、编译并安装二进制。

```bash
git clone https://github.com/Oh-Little-Papaya/ssh-jumper.git
cd ssh-jumper
./scripts/install_project.sh
```

手动构建时，CMake 通过 Folly 包或 pkg-config 查找依赖，找不到时会停止配置。自定义安装目录可通过 `CMAKE_PREFIX_PATH` 指定。升级旧构建目录时可用 `cmake -S . -B build -UENABLE_FOLLY` 清除原开关。

- 安装完成后可直接使用 `/usr/local/bin/ssh_jump_server` 与 `/usr/local/bin/ssh_jump_agent`。

## 2) 准备配置

轮换主机密钥、用户密码和节点令牌时，按[凭据轮换说明](CREDENTIALS.md)核对实际生效的文件和环境变量。

**升级前请阅读[首次部署与升级](docs/quickstart.md)**。服务要求有效的权限文件、持久化用户库、独立管理凭据和默认目标用户。访问目标还需要目标登录凭据和经过核对的主机公钥。已有用户库优先，原来的初始化参数不会覆盖它。

```ini
[user:ops]
allowed_assets = web-01
target_user = deploy
max_sessions = 3
need_approval = false
```

将这段规则放入 `/etc/ssh_jump/user_permissions.conf`。在跳板机和目标机分别执行下列命令。证书路径和节点凭据的准备方法见[快速开始](docs/quickstart.md)。

```bash
ssh_jump_server -p 2222 -a 8888 \
  --users-file /etc/ssh_jump/users.conf \
  --permissions-file /etc/ssh_jump/user_permissions.conf \
  --agent-token-file /etc/ssh_jump/agent_tokens.conf \
  --admin-token-file /etc/ssh_jump/admin_token \
  --cluster-tls-cert /etc/ssh_jump/cluster_cert.pem \
  --cluster-tls-key /etc/ssh_jump/cluster_key.pem \
  --host-key-path /var/lib/ssh_jump/host_key \
  --default-target-user deploy \
  --default-target-private-key /etc/ssh_jump/target_key \
  --default-target-key-password-file /etc/ssh_jump/target_key.pass \
  --target-known-hosts-file /etc/ssh_jump/target_known_hosts \
  --recording required --session-path /var/log/ssh_jump/sessions
```

```bash
ssh_jump_agent -s jump.example.com -p 8888 -i web-01 -n web-01.internal \
  --token-file /etc/ssh_jump/node_token \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem \
  --forward-task-threads 4 --bridge-idle-timeout-seconds 300
```

## 3) 登录与管理

```bash
ssh -p 2222 ops@jump.example.com
ssh -t -p 2222 ops@jump.example.com web-01
ssh -t -p 2222 ops@jump.example.com @1
```

管理工具使用单独的管理凭据。下面用 Bash 数组复用连接参数，按需选择操作。

```bash
admin=(ssh_jump_cluster_admin_tool --server jump.example.com --port 8888 \
  --admin-token-file /etc/ssh_jump/admin_token --tls-ca /etc/ssh_jump/ca.pem)
"${admin[@]}" --list-users
"${admin[@]}" --get-user ops
"${admin[@]}" --update-user ops --password-file /etc/ssh_jump/new_password --must-change
"${admin[@]}" --list-nodes
"${admin[@]}" --get-node web-01
"${admin[@]}" --approve-session ops web-01
```

`--add-user`、`--update-user` 支持 `--password-file`。`--add-node`、`--update-node` 支持 `--node-token-file`。删除前先用对应的 `--get-user` 或 `--get-node` 核对身份。一次性审批仅在 `need_approval = true` 时消费，不能扩大资产授权范围。

## 4) 验证与运维

```bash
./scripts/install_folly.sh --ensure-deps
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DBUILD_BENCHMARKS=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
./build/ssh_jump_perf_bench --tasks 10000 --rounds 3
```

每次提交自动对比当前版本与第一父提交的 Folly Release 性能，覆盖 10,000 个 SSH 菜单会话和 64 MiB 双向文件传输。查看 [CI 报告](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/ci.yml)及[长时间稳定性测试](https://github.com/Oh-Little-Papaya/ssh-jumper/actions/workflows/soak.yml)。

详见[配置](docs/configuration.md)、[部署](docs/deployment.md)、[架构](docs/architecture.md)、[协议](docs/protocol.md)、[性能与回归测试](docs/performance.md)和 [Docker 测试环境](docker/README.md)。
