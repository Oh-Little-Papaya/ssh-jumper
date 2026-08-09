# 运行与部署

来源:`README.md`、`docs/quickstart.md`、`docs/configuration.md`、`docs/deployment.md`。最准确的参数说明以 `--help` 为准。

## 端口

| 端口 | 用途 |
|------|------|
| 2222(`-p`) | 用户 SSH 接入 |
| 8888(`-a`) | Agent 注册/心跳/管理(控制通道) |
| 38000-38199(默认) | NAT 回拨监听池(`--reverse-tunnel-*` 可调) |

## 服务端启动(纯 CLI 驱动,不读配置文件)

```bash
ssh_jump_server \
  -p 2222 -a 8888 \
  --listen-address 0.0.0.0 --cluster-listen-address 0.0.0.0 \
  --token-file /etc/ssh_jump/cluster_token \
  --admin-token-file /etc/ssh_jump/admin_token \
  --host-key-path /etc/ssh_jump/host_key \
  --user admin:<强密码> \
  --default-target-user root
```

- `--token` 仅用于 Agent 注册;`--admin-token` 仅用于管理接口;两者分离
- `--user`/`--user-hash` 必填至少一个,不再自动创建默认弱口令账户;`--default-target-user` 必填(不再默认 root)
- token 优先 `--token-file`/`--admin-token-file` 或环境变量 `SSH_JUMP_CLUSTER_TOKEN`/`SSH_JUMP_ADMIN_TOKEN`;不要写进命令行(ps/history 可见)
- 主机密钥:不存在时自动生成 RSA(并尝试 ECDSA),权限 0600
- 其他:`--users-file`、`--agent-token-file`、`--pid-file`、`-d` 守护进程、`--max-connections` 全局并发上限(默认 10000,accept 时直接拒绝)、`--max-connections-per-minute` 限流(默认 0=关闭)、`--tmux-enabled true` 断线会话接管(目标无 tmux 自动降级)
- 服务端已禁用 SHA-1 主机密钥算法 ssh-rsa(仅 rsa-sha2-*/ecdsa/ed25519)
- 最近访问记录持久化,交互菜单支持 `@1`/`@2` 快捷重连、序号/名称/模糊/前缀后缀匹配

## Agent 启动

```bash
ssh_jump_agent -s <jump-server-ip> -p 8888 -i <agent-id> -t <token> -n <主机名>
```

断线自动指数退避重连重注册。Agent 只注册+心跳,默认转发到本机 SSH 端口 22。

## 权限与安全模型

- 用户资产权限默认拒绝(fail-closed);仅权限文件(`/etc/ssh_jump/user_permissions.conf`)完全缺失时才兜底 allow_all 并打显著 WARN
- 运行时 CRUD(user_tool/admin tool)持久化到对应文件,均为临时文件 + chmod 0600 + rename 原子写入
- 密码 PBKDF2-HMAC-SHA512(100k 迭代)存储;旧无盐 SHA256 加载时告警,登录成功自动升级
- 目标主机密钥默认严格校验;TOFU 需显式开启

## 控制通道 TLS(生产推荐)

```bash
# 证书 SAN 必须覆盖客户端实际连接地址(DNS 或 IP)
openssl req -x509 -newkey rsa:2048 -keyout cluster_key.pem -out cluster_cert.pem \
  -days 365 -nodes -subj '/CN=jump.example.com' \
  -addext 'subjectAltName=DNS:jump.example.com,IP:<SERVER_IP>'

# Server:启用 TLS;加 --cluster-tls-ca 即 mTLS(强制客户端证书)
ssh_jump_server ... --cluster-tls-cert cluster_cert.pem --cluster-tls-key cluster_key.pem \
  [--cluster-tls-ca ca.pem]

# Agent
ssh_jump_agent ... --cluster-tls --cluster-tls-ca ca.pem \
  [--cluster-tls-cert agent_cert.pem --cluster-tls-key agent_key.pem]   # mTLS 时

# 管理工具(--tls-cert/--tls-key 需与 --tls-ca 搭配)
ssh_jump_cluster_admin_tool --list-nodes --admin-token-file ... \
  --server jump.example.com --port 8888 --tls-ca ca.pem [--tls-cert c.pem --tls-key k.pem]
```

- 客户端按 `--server`/`-s` 地址校验服务器证书主机名:DNS 名走 `SSL_set1_host` + SNI;IP 字面量走 `X509_VERIFY_PARAM_set1_ip_asc`(匹配 IP SAN,不发 SNI)
- 反向隧道数据通道仍是明文 TCP + 应用层一次性 callbackToken 认证;全链路加密需 VPN/专线

## 生产部署清单

- 运行用户 `sshjump`;目录 `/etc/ssh_jump`、`/var/log/ssh_jump`(sessions 子目录存录制)、`/opt/ssh_jump`
- systemd:`EnvironmentFile=/etc/ssh_jump/server.env`(0600)注入 token;加固项 NoNewPrivileges/PrivateTmp/ProtectSystem=strict;LimitNOFILE=65535
- 防火墙:2222 开放;8888 限制来源 IP 段
- 备份:`/etc/ssh_jump/`(含 host_key*)、`/var/log/ssh_jump/`;轮换 CLUSTER_TOKEN 后所有 Agent 必须同步更新并重启

## 故障排查

- 端口占用:`ss -tlnp | grep -E '2222|8888'`
- Agent 注册失败:核对 token、防火墙、`telnet <server> 8888`
- 前台调试:加 `-v`;`strace -f -e trace=network`
