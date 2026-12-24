# SSH Jump Server 部署指南

## 系统要求

### 服务器要求

- **操作系统**: Linux (推荐 Ubuntu 20.04+ / Debian 12+ / RHEL 8+ / CentOS Stream 8+)
- **CPU**: 2 核以上
- **内存**: 4GB 以上
- **磁盘**: 20GB 以上（根据会话录制需求调整）
- **网络**: 至少两个可用端口（SSH 和 Agent）

### Agent 要求

- **操作系统**: Linux (kernel >= 4.0)
- **内存**: 128MB 以上
- **网络**: 能够访问服务器 Agent 端口

## 生产环境部署

### 1. 系统准备

下面命令以 Debian/Ubuntu 为例；如果你使用 RHEL / CentOS Stream / Rocky / AlmaLinux / Fedora，请改用 `dnf` 或 `yum` 安装对应软件包，或直接执行 `./scripts/install_project.sh`。

```bash
# 更新系统
sudo apt-get update && sudo apt-get upgrade -y

# 安装依赖
sudo apt-get install -y cmake build-essential libssh-dev libssl-dev pkg-config

# 创建运行用户
sudo useradd -r -s /bin/false sshjump

# 创建目录
sudo mkdir -p /etc/ssh_jump
sudo mkdir -p /var/log/ssh_jump
sudo mkdir -p /var/log/ssh_jump/sessions
sudo mkdir -p /opt/ssh_jump

# 设置权限
sudo chown -R sshjump:sshjump /var/log/ssh_jump
sudo chmod 750 /var/log/ssh_jump
sudo chmod 750 /var/log/ssh_jump/sessions
```

### 2. 编译安装

使用动态库时，服务端和 Agent 的运行主机都需要安装与构建时匹配的 Folly 及依赖库。可在各主机使用同一版本的安装脚本，或直接使用项目 Docker 镜像。

```bash
# 下载源码
git clone <repository-url> /tmp/ssh_jump_build
cd /tmp/ssh_jump_build

# 为服务端和 Agent 安装 Folly 及其依赖
./scripts/install_folly.sh --ensure-deps

# 编译
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)

# 安装
sudo cp ssh_jump_server /opt/ssh_jump/
sudo cp ssh_jump_agent /opt/ssh_jump/
sudo chmod +x /opt/ssh_jump/*

# 创建符号链接
sudo ln -sf /opt/ssh_jump/ssh_jump_server /usr/local/bin/
sudo ln -sf /opt/ssh_jump/ssh_jump_agent /usr/local/bin/

# 清理
rm -rf /tmp/ssh_jump_build
```

### 3. 主机密钥

`ssh_jump_server` 使用持久化 SSH 主机密钥。默认以 root 运行时路径为 `/etc/ssh_jump/host_key`；也可以通过 `--host-key-path <path>` 指定。文件不存在时服务端会自动生成 RSA 主机密钥，并尝试生成可选的 ECDSA 主机密钥。

### 4. 准备运行参数

按[快速开始](quickstart.md)配置持久化用户库、独立节点凭据、明确的资产授权、目标登录私钥、目标 known_hosts 和控制面 TLS 证书。先用服务账户前台启动核对文件权限。旧版升级请先完成文末的迁移检查。

### 5. Systemd 服务配置

服务端 `/etc/systemd/system/ssh-jump-server.service` 示例使用本机服务账户 `sshjump`。服务需要写入用户及节点文件的父目录，建议将运行时可变文件与只读凭据分别挂载。

```ini
[Unit]
Description=SSH Jump Server
After=network-online.target

[Service]
User=sshjump
Group=sshjump
UMask=0077
RuntimeDirectory=ssh_jump
ExecStart=/opt/ssh_jump/ssh_jump_server -p 2222 -a 8888 --users-file /etc/ssh_jump/users.conf --permissions-file /etc/ssh_jump/user_permissions.conf --agent-token-file /etc/ssh_jump/agent_tokens.conf --admin-token-file /etc/ssh_jump/admin_token --cluster-tls-cert /etc/ssh_jump/cluster_cert.pem --cluster-tls-key /etc/ssh_jump/cluster_key.pem --host-key-path /var/lib/ssh_jump/host_key --default-target-user deploy --default-target-private-key /etc/ssh_jump/target_key --default-target-key-password-file /etc/ssh_jump/target_key.pass --target-known-hosts-file /etc/ssh_jump/target_known_hosts --recording required --session-path /var/log/ssh_jump/sessions --pid-file /run/ssh_jump/server.pid
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

目标机 `/etc/systemd/system/ssh-jump-agent@.service` 通过实例名选择节点。例如 `ssh-jump-agent@web-01.service` 使用 `/etc/ssh_jump/web-01.token`。

```ini
[Unit]
Description=SSH Jump Agent %i
After=network-online.target

[Service]
User=sshjump
Group=sshjump
ExecStart=/opt/ssh_jump/ssh_jump_agent -s jump.example.com -p 8888 -i %i -n %i --token-file /etc/ssh_jump/%i.token --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem --forward-task-threads 4 --bridge-idle-timeout-seconds 300
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

在两端分别执行 `systemctl daemon-reload`，然后启用对应服务。使用 `journalctl -u ssh-jump-server` 检查服务端日志。回拨端口段默认 38000–38199，仅向受管节点开放。

### 6. 防火墙配置

```bash
# 使用 ufw (Ubuntu)
sudo ufw allow 2222/tcp comment 'SSH Jump Server'
sudo ufw allow from 10.0.0.0/8 to any port 8888 comment 'SSH Jump Agents'

# 或使用 iptables
sudo iptables -A INPUT -p tcp --dport 2222 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 8888 -s 10.0.0.0/8 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 8888 -j DROP

# 保存规则
sudo netfilter-persistent save
```

### 7. 控制通道 TLS（推荐生产启用）

自 2.0.0 起，Agent/管理工具与 Server 之间的控制通道支持 TLS 1.2+ 传输层加密。

**生成服务器证书（测试/内网可用自签）：**

```bash
sudo openssl req -x509 -newkey rsa:2048 \
  -keyout /etc/ssh_jump/cluster_key.pem \
  -out /etc/ssh_jump/cluster_cert.pem \
  -days 365 -nodes \
  -subj '/CN=jump.example.com' \
  -addext 'subjectAltName=DNS:jump.example.com,IP:<SERVER_IP>'
sudo chmod 600 /etc/ssh_jump/cluster_key.pem
sudo chown sshjump:sshjump /etc/ssh_jump/cluster_key.pem
```

**Server 启用 TLS：**

```bash
/opt/ssh_jump/ssh_jump_server \
  ... \
  --cluster-tls-cert /etc/ssh_jump/cluster_cert.pem \
  --cluster-tls-key /etc/ssh_jump/cluster_key.pem
```

如需 mTLS，Server 额外指定 `--cluster-tls-ca <ca.pem>`（启用后要求客户端必须提供证书），并要求 Agent/管理工具提供由该 CA 签发的客户端证书。

客户端会校验服务器证书的主机名：Agent 以 `-s/--server` 地址、管理工具以 `--server` 地址作为期望主机名（支持 DNS SAN 与 IP SAN）；主机名为 DNS 名称时同时发送 SNI。因此证书 SAN 必须覆盖客户端实际连接使用的地址（域名或 IP）。

**Agent 启用 TLS：**

```bash
/opt/ssh_jump/ssh_jump_agent \
  -s jump.example.com -p 8888 -i web-01 --token-file /etc/ssh_jump/web-01.token -n web-01 \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/cluster_cert.pem
```

Server 启用 mTLS 时，Agent 需额外提供客户端证书/私钥：

```bash
/opt/ssh_jump/ssh_jump_agent \
  -s jump.example.com -p 8888 -i web-01 --token-file /etc/ssh_jump/web-01.token -n web-01 \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem \
  --cluster-tls-cert /etc/ssh_jump/agent_cert.pem \
  --cluster-tls-key /etc/ssh_jump/agent_key.pem
```

**Admin Tool 启用 TLS：**

```bash
ssh_jump_cluster_admin_tool --list-nodes \
  --admin-token-file /etc/ssh_jump/admin_token \
  --server jump.example.com --port 8888 \
  --tls-ca /etc/ssh_jump/cluster_cert.pem
```

Server 启用 mTLS 时，管理工具需额外提供客户端证书/私钥（`--tls-cert`/`--tls-key`，需与 `--tls-ca` 一起使用）。

> 注意：反向隧道数据通道当前仍使用明文 TCP + 应用层 `callbackToken` 认证；如需要全链路 TLS，建议通过 VPN/专线或额外 TLS 透传层保护。

## Agent 部署

每台目标机安装 Agent、对应的凭据文件、CA 证书与上面的模板单元。通过 `systemctl enable --now ssh-jump-agent@web-01.service` 启动示例节点。使用管理工具 `--get-node web-01` 核对在线状态、主机名和目标地址。

## 高可用部署

以下仅为网络拓扑示意。Agent 在线状态、审批与并发计数均在单实例内，普通轮询不能保证用户连接与目标 Agent 位于同一实例。多实例上线前要独立验证路由与状态同步。

### 负载均衡架构

```
                    ┌─────────────────┐
                    │  Load Balancer  │
                    │   (HAProxy)     │
                    └────────┬────────┘
                             │
            ┌────────────────┼────────────────┐
            │                │                │
     ┌──────▼──────┐  ┌──────▼──────┐  ┌──────▼──────┐
     │  Jump 01    │  │  Jump 02    │  │  Jump 03    │
     │  Master     │  │  Slave      │  │  Slave      │
     └──────┬──────┘  └──────┬──────┘  └──────┬──────┘
            │                │                │
            └────────────────┼────────────────┘
                             │
                    ┌────────▼────────┐
                    │   Shared DB     │
                    │  (Redis/etcd)   │
                    └─────────────────┘
```

### HAProxy 配置示例

```haproxy
global
    maxconn 4096

defaults
    mode tcp
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend ssh_frontend
    bind *:2222
    default_backend ssh_backend

backend ssh_backend
    balance roundrobin
    option tcp-check
    server jump01 10.0.1.10:2222 check
    server jump02 10.0.1.11:2222 check
    server jump03 10.0.1.12:2222 check

frontend agent_frontend
    bind *:8888
    default_backend agent_backend

backend agent_backend
    balance roundrobin
    option tcp-check
    server jump01 10.0.1.10:8888 check
    server jump02 10.0.1.11:8888 check
    server jump03 10.0.1.12:8888 check
```

## 监控与告警

### 会话指标与审计保留

每 30 秒的 `SSH metrics` 日志包含并发、队列、拒绝、过期、接入耗时、吞吐、线程数、文件描述符和 RSS。接入 Prometheus 需要自行配置日志采集。指标范围见[性能说明](performance.md)。

限制录制目录为服务账户可读。审计人员按需通过受控只读副本回放，记录访问。示例采用 30 天保留期，按组织要求调整。在 `/etc/tmpfiles.d/ssh-jump.conf` 中配置专用目录，检查 `systemd-tmpfiles-clean.timer` 已启用。该策略按文件时间清理目录内容，仅在确认保留期及归档方案后启用。

```text
d /var/log/ssh_jump/sessions 0700 sshjump sshjump 30d -
```

### 日志轮转

创建 `/etc/logrotate.d/ssh-jump-server`：

```
/var/log/ssh_jump/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0640 sshjump sshjump
    sharedscripts
    postrotate
        systemctl reload ssh-jump-server
    endscript
}

/var/log/ssh_jump/sessions/*.rec {
    daily
    rotate 90
    compress
    delaycompress
    missingok
    create 0600 sshjump sshjump
}
```

## 备份与恢复

### 需要备份的文件

```bash
# 配置文件
/etc/ssh_jump/

# 主机密钥
/etc/ssh_jump/host_key*

# 审计日志
/var/log/ssh_jump/audit.log

# 会话录制
/var/log/ssh_jump/sessions/
```

### 备份脚本

```bash
#!/bin/bash
BACKUP_DIR="/backup/ssh_jump/$(date +%Y%m%d)"
mkdir -p "$BACKUP_DIR"

# 备份配置
tar czf "$BACKUP_DIR/config.tar.gz" /etc/ssh_jump/

# 备份密钥
tar czf "$BACKUP_DIR/keys.tar.gz" /etc/ssh_jump/host_key*

# 备份日志
tar czf "$BACKUP_DIR/logs.tar.gz" /var/log/ssh_jump/

# 清理旧备份 (保留 30 天)
find /backup/ssh_jump -type d -mtime +30 -exec rm -rf {} \;
```

## 升级与 Token 轮换

升级版本或轮换敏感凭证时，建议按以下步骤操作：

```bash
# 1. 备份配置目录与主机密钥
sudo cp -a /etc/ssh_jump /backup/ssh_jump/etc_$(date +%Y%m%d)
sudo cp -a /etc/ssh_jump/host_key* /backup/ssh_jump/keys_$(date +%Y%m%d)

# 2. 停止服务
sudo systemctl stop ssh-jump-server

# 3. 替换二进制（从新的编译目录）
sudo cp /tmp/ssh_jump_build/build/ssh_jump_server /opt/ssh_jump/
sudo cp /tmp/ssh_jump_build/build/ssh_jump_agent /opt/ssh_jump/
sudo chmod +x /opt/ssh_jump/*

# 4. 核对持久化文件、节点独立凭据和用户权限
sudo systemctl daemon-reload
sudo systemctl start ssh-jump-server
sudo journalctl -u ssh-jump-server -n 100
```

轮换单个节点凭据时，在服务端更新该 ID 的节点配置，在目标机更换对应凭据文件并重启该 Agent。升级验收与回滚前的检查见[迁移清单](quickstart.md)。

## 故障排查

- 绑定失败时检查 `ss -ltnp`、服务用户权限及系统日志。
- 注册失败时核对节点 ID、独立凭据、证书 SAN、CA 和控制面端口。开启共享注册不会替换已配置节点的凭据。
- 认证成功但资产为空时检查权限段、Agent 在线状态和显式拒绝列表。
- 目标会话建立失败时逐项检查目标用户、私钥口令、known_hosts、回拨端口、审批及录制目录。需要调试时在前台使用同一组参数加 `-v`。
