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

```bash
# 下载源码
git clone <repository-url> /tmp/ssh_jump_build
cd /tmp/ssh_jump_build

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

`ssh_jump_server` 现在是纯 CLI 参数驱动，不再读取任何配置文件。

建议将运行参数固定在 systemd `ExecStart`（见下一节），至少配置：
- `--token`（集群共享 token）
- `--admin-token`（管理接口 token）
- `--host-key-path`（持久化 SSH 主机密钥路径，建议固定）
- `--user` / `--user-hash`（必填，可重复）
- `--child-node`（可选，可重复）

手动启动示例：

```bash
/opt/ssh_jump/ssh_jump_server \
  -p 2222 \
  -a 8888 \
  --listen-address 0.0.0.0 \
  --cluster-listen-address 0.0.0.0 \
  --token <CLUSTER_TOKEN> \
  --admin-token <ADMIN_TOKEN> \
  --user admin:<GENERATE_STRONG_PASSWORD> \
  --child-node public-mgr-01:jump.example.com:2222:8888:public-mgr-01 \
  --default-target-user root
```

**安全提示：** `<CLUSTER_TOKEN>`、`<ADMIN_TOKEN>` 和 `<GENERATE_STRONG_PASSWORD>` 必须替换为强随机值，禁止将真实 secret 提交到代码仓库或 systemd 单元文件中。生产环境请通过 `EnvironmentFile` 注入（见下节）。

### 5. Systemd 服务配置

创建环境文件 `/etc/ssh_jump/server.env`（权限 `0600`）：

```bash
sudo install -m 0600 /dev/null /etc/ssh_jump/server.env
sudo cat > /etc/ssh_jump/server.env << 'EOF'
CLUSTER_TOKEN=<GENERATE_STRONG_RANDOM_TOKEN>
ADMIN_TOKEN=<GENERATE_STRONG_RANDOM_TOKEN>
BOOTSTRAP_ADMIN_PASSWORD=<GENERATE_STRONG_PASSWORD>
EOF
sudo chmod 600 /etc/ssh_jump/server.env
sudo chown sshjump:sshjump /etc/ssh_jump/server.env
```

创建服务文件 `/etc/systemd/system/ssh-jump-server.service`：

```ini
[Unit]
Description=SSH Jump Server
After=network.target

[Service]
Type=simple
User=sshjump
Group=sshjump
EnvironmentFile=/etc/ssh_jump/server.env
ExecStart=/opt/ssh_jump/ssh_jump_server -p 2222 -a 8888 --listen-address 0.0.0.0 --cluster-listen-address 0.0.0.0 --token ${CLUSTER_TOKEN} --admin-token ${ADMIN_TOKEN} --host-key-path /etc/ssh_jump/host_key --user admin:${BOOTSTRAP_ADMIN_PASSWORD} --default-target-user root
ExecReload=/bin/kill -HUP $MAINPID
KillMode=process
Restart=on-failure
RestartSec=5s

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/ssh_jump /var/log/ssh_jump /var/lib/ssh_jump

# Resource limits
LimitNOFILE=65535
LimitNPROC=4096

[Install]
WantedBy=multi-user.target
```

> **注意：** 环境变量会在 `ExecStart` 启动时被解析为实际值并传入进程参数列表。虽然 systemd 单元文件本身不再包含明文 secret，但仍需确保 `/etc/ssh_jump/server.env` 权限为 `0600`，且仅 `root`/`sshjump` 用户可读取。若需要更高安全性，未来版本应让服务端直接从环境变量读取 token 而不再出现在命令行中。

创建 Agent 服务模板 `/etc/systemd/system/ssh-jump-agent@.service`：

```ini
[Unit]
Description=SSH Jump Agent for %i
After=network.target

[Service]
Type=simple
ExecStart=/opt/ssh_jump/ssh_jump_agent -s jump.example.com -p 8888 -i %i -t ${CLUSTER_TOKEN} -n %i --cluster-tls --cluster-tls-ca /etc/ssh_jump/cluster_cert.pem
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

启动服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable ssh-jump-server
sudo systemctl start ssh-jump-server

# 查看状态
sudo systemctl status ssh-jump-server
sudo journalctl -u ssh-jump-server -f
```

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
  -s jump.example.com -p 8888 -i web-01 -t ${CLUSTER_TOKEN} -n web-01 \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/cluster_cert.pem
```

Server 启用 mTLS 时，Agent 需额外提供客户端证书/私钥：

```bash
/opt/ssh_jump/ssh_jump_agent \
  -s jump.example.com -p 8888 -i web-01 -t ${CLUSTER_TOKEN} -n web-01 \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem \
  --cluster-tls-cert /etc/ssh_jump/agent_cert.pem \
  --cluster-tls-key /etc/ssh_jump/agent_key.pem
```

**Admin Tool 启用 TLS：**

```bash
ssh_jump_cluster_admin_tool --list-nodes \
  --admin-token ${ADMIN_TOKEN} \
  --server jump.example.com --port 8888 \
  --tls-ca /etc/ssh_jump/cluster_cert.pem
```

Server 启用 mTLS 时，管理工具需额外提供客户端证书/私钥（`--tls-cert`/`--tls-key`，需与 `--tls-ca` 一起使用）。

> 注意：反向隧道数据通道当前仍使用明文 TCP + 应用层 `callbackToken` 认证；如需要全链路 TLS，建议通过 VPN/专线或额外 TLS 透传层保护。

## Agent 部署

### 自动部署脚本

创建部署脚本 `/opt/ssh_jump/deploy-agent.sh`：

```bash
#!/bin/bash
set -e

# 配置
SERVER_ADDR="${1:-jump.example.com}"
SERVER_PORT="${2:-8888}"
AGENT_ID="${3:-$(hostname -s)}"
TOKEN="${4}"

if [ -z "$TOKEN" ]; then
    echo "Usage: $0 <server_addr> <server_port> <agent_id> <token>"
    exit 1
fi

# 安装
mkdir -p /opt/ssh_jump
cp ssh_jump_agent /opt/ssh_jump/
chmod +x /opt/ssh_jump/ssh_jump_agent

# 创建 systemd 服务
cat > /etc/systemd/system/ssh-jump-agent.service << EOF
[Unit]
Description=SSH Jump Agent
After=network.target

[Service]
Type=simple
ExecStart=/opt/ssh_jump/ssh_jump_agent -s ${SERVER_ADDR} -p ${SERVER_PORT} -i ${AGENT_ID} -t ${TOKEN} -n $(hostname -f)
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable ssh-jump-agent
systemctl start ssh-jump-agent

echo "Agent deployed successfully!"
```

运行部署：

```bash
chmod +x deploy-agent.sh
./deploy-agent.sh jump.example.com 8888 web-server-01 "your-token-here"
```

## 高可用部署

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

### Prometheus 指标

服务器支持 Prometheus 格式的监控指标（需添加 exporter）：

```
# 连接数
ssh_jump_active_connections 42
ssh_jump_total_connections 1234

# Agent 状态
ssh_jump_online_agents 15
ssh_jump_offline_agents 2

# 认证统计
ssh_jump_auth_success_total 1000
ssh_jump_auth_fail_total 10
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

# 4. 如需轮换 token/密码，编辑环境文件
sudo chmod 600 /etc/ssh_jump/server.env
sudoedit /etc/ssh_jump/server.env

# 5. 重新加载并启动
sudo systemctl daemon-reload
sudo systemctl start ssh-jump-server
sudo systemctl status ssh-jump-server
```

> **建议：** 轮换 `CLUSTER_TOKEN` 后，所有 Agent 必须同步更新 token 并重启才能重新注册到集群。

## 故障排查

### 常见问题

1. **无法绑定端口**
   ```bash
   # 检查端口占用
   sudo ss -tlnp | grep -E '2222|8888'
   
   # 检查 SELinux
   sudo setenforce 0  # 临时关闭测试
   ```

2. **Agent 无法连接**
   ```bash
   # 测试连通性
   telnet jump-server 8888
   
   # 检查防火墙
   sudo iptables -L -n | grep 8888
   ```

3. **认证失败**
   ```bash
   # 检查日志
   sudo tail -f /var/log/ssh_jump/server.log
   
   # 验证当前启动参数中是否包含正确 --token
   ps -ef | grep ssh_jump_server
   ```

### 调试模式

```bash
# 前台运行，详细日志
sudo -u sshjump /opt/ssh_jump/ssh_jump_server -p 2222 -a 8888 --listen-address 0.0.0.0 --cluster-listen-address 0.0.0.0 --token <CLUSTER_TOKEN> --admin-token <ADMIN_TOKEN> --host-key-path /etc/ssh_jump/host_key --user admin:<GENERATE_STRONG_PASSWORD> -v

# 使用 strace
sudo strace -f -e trace=network /opt/ssh_jump/ssh_jump_server -v
```
