# SSH Jump Server

## 功能介绍

SSH Jump Server 是一个轻量级跳板机系统，包含服务端（`ssh_jump_server`）与 Agent（`ssh_jump_agent`），用于统一接入和管理内网主机。

- 统一 SSH 入口：用户只需连接 jump-server，即可访问后端资产。
- Agent 自动接入：子节点通过集群 token 注册到服务端。
- 资产目录与选择：支持交互式菜单和按资产名直连两种访问方式。
- 运行时集群管理：`ssh_jump_cluster_admin_tool` 同时支持用户和集群节点 CRUD。
- 安全增强：管理 token 与集群 token 分离、无默认弱口令、管理请求与 agent 注册负载加密传输；控制通道可选 TLS 1.2+ 传输层加密。

## 1) 安装与编译

一键安装整个项目（自动安装 Folly、编译并安装二进制）：

```bash
git clone <repository-url>
cd ssh-jumper
./scripts/install_project.sh
```

说明：
- 安装完成后可直接使用 `/usr/local/bin/ssh_jump_server` 与 `/usr/local/bin/ssh_jump_agent`。

## 2) 启动 jump-server

```bash
ssh_jump_server \
  -p 2222 \
  -a 8888 \
  --listen-address 0.0.0.0 \
  --cluster-listen-address 0.0.0.0 \
  --token-file /etc/ssh_jump/cluster_token \
  --admin-token-file /etc/ssh_jump/admin_token \
  --host-key-path /etc/ssh_jump/host_key \
  --user admin:<GENERATE_STRONG_PASSWORD> \
  --default-target-user root
```

说明：
- `--token-file` 指向仅用于 Agent 注册认证的集群 token 文件；也可用环境变量 `SSH_JUMP_CLUSTER_TOKEN`。
- `--admin-token-file` 指向仅用于运行时管理接口认证（`ssh_jump_cluster_admin_tool`）的 admin token 文件；也可用环境变量 `SSH_JUMP_ADMIN_TOKEN`。
- `--host-key-path` 指向持久化 SSH 主机密钥；如文件不存在，服务端会自动生成并设置为 `0600`。
- 控制通道支持 `--cluster-tls-cert`/`--cluster-tls-key` 启用 TLS，Agent/管理工具通过 `--cluster-tls`/`--tls-ca` 连接。
- 启动时必须通过 `--user` 或 `--user-hash` 提供至少一个账户，不再自动创建历史默认弱口令账户。
- 实际部署时请将 token 文件内容与 `<GENERATE_STRONG_PASSWORD>` 设为强随机值，不要提交到代码仓库或 systemd 单元文件中。
- 默认并发上限 10000（`--max-connections` 可调）；按 IP 限流可用 `--max-connections-per-minute <n>`（默认 0 不限）。

## 3) 启动 jump-agent

```bash
ssh_jump_agent \
  -s <jump-server-ip> \
  -p 8888 \
  -i web-server-01 \
  -t <CLUSTER_TOKEN> \
  -n web-server-01
```

## 4) SSH 登录

```bash
# 交互菜单
ssh -p 2222 admin@<jump-server-ip>

# 直接指定资产
ssh -p 2222 admin@<jump-server-ip> web-server-01
```

## 5) 用户与集群节点管理（运行时 CRUD）

`ssh_jump_cluster_admin_tool` 可以直接管理用户和节点。

### 5.1 用户管理

```bash
# 列表
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --list-users

# 新增（明文密码由服务端加密保存）
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> \
  --add-user ops --password '<GENERATE_STRONG_PASSWORD>' --must-change

# 查询
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --get-user ops

# 更新（改密/启用禁用/公钥）
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> \
  --update-user ops --password '<GENERATE_STRONG_PASSWORD>' --enabled

# 删除
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --delete-user ops
```

### 5.2 节点管理

```bash
# 列表
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --list-nodes

# 新增
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> \
  --add-node web-01 --ip 10.0.0.21 --node-token <NODE_TOKEN> --hostname web-server-01

# 查询
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --get-node web-01

# 更新
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> \
  --update-node web-01 --ip 10.0.0.22 --hostname web-server-01-new

# 删除
ssh_jump_cluster_admin_tool --server 127.0.0.1 --port 8888 --admin-token <ADMIN_TOKEN> --delete-node web-01
```

说明：
- 该工具直接与运行中的 `ssh_jump_server` 通信。
- 管理请求使用 `--admin-token` 加密封装后传输。
- 节点返回数据不再暴露 node token；用户返回数据不再回显公钥原文。
- 运行时对用户和节点的增删改会持久化到用户文件与 agent token 文件；默认路径分别是 `/etc/ssh_jump/users.conf` 与 `/etc/ssh_jump/agent_tokens.conf`，也可通过 `--users-file` 和 `--agent-token-file` 指定。
- 使用 `--user` 或 `--user-hash` 启动引导的账户也会写入用户文件，便于后续重启继续使用。
