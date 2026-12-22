# 首次部署与升级

示例使用跳板域名 `jump.example.com`、跳板用户 `ops`、Agent ID `web-01`、主机名 `web-01.internal` 和目标账户 `deploy`。替换为实际值。默认端口为 SSH 2222、控制面 8888、Agent 回拨 38000–38199。控制面证书 SAN 需要覆盖连接时的域名或 IP。

## 准备账户和凭据

使用独立的服务账户运行服务。准备归该账户所有的 `/etc/ssh_jump`、`/var/lib/ssh_jump` 和 `/var/log/ssh_jump/sessions`，权限为 0700。密钥、用户库和口令文件使用 0600。运行时管理工具会原子替换用户库和节点文件，父目录也要允许该账户写入。

1. 为管理接口准备独立随机凭据 `admin_token`。在 `agent_tokens.conf` 为每个节点提供单独的一行 `节点ID = 节点凭据`，或使用下面的完整配置。将同一个节点的凭据安全分发到该节点的 `/etc/ssh_jump/node_token`。不要把示例中的占位文字当作凭据。
2. 给目标账户安装对应的 SSH 公钥。跳板机保管 `target_key` 私钥、单独的 `target_key.pass` 口令文件，以及经过独立核对的 `target_known_hosts`。主机密钥按注册主机名查找，非 22 端口使用 `[主机名]:端口`。没有口令的私钥省略口令选项。
3. 首次创建跳板账户。若已有用户库，直接检查其中的账户。用户密码文件仅在初始化时使用。

```bash
ssh_jump_user_tool --users-file /etc/ssh_jump/users.conf \
  --create-user ops --password-file /etc/ssh_jump/initial_password
```

完整节点配置示例使用 `/etc/ssh_jump/agent_tokens.conf`。将占位符换成各自的随机值，配置文件不做环境变量替换。

```ini
[agent:web-01]
token = <该节点独立凭据>
ip = 10.0.1.20
hostname = web-01.internal
service = ssh:ssh:22
```

在 `/etc/ssh_jump/user_permissions.conf` 明确授权。推荐使用稳定的资产 ID。没有规则的用户看不到资产。

```ini
[user:ops]
allowed_assets = web-01
target_user = deploy
max_sessions = 3
need_approval = false
```

## 日常启动

服务端准备 `cluster_cert.pem` 和 `cluster_key.pem`，客户端使用签发证书的 CA。下面的清单假定证书、凭据和目录已经准备好。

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

在目标机运行 Agent。线程数和桥接超时由 Agent 自己读取。

```bash
ssh_jump_agent -s jump.example.com -p 8888 -i web-01 -n web-01.internal \
  --token-file /etc/ssh_jump/node_token \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem \
  --forward-task-threads 4 --bridge-idle-timeout-seconds 300
```

## 验收

```bash
ssh_jump_cluster_admin_tool --server jump.example.com --port 8888 \
  --admin-token-file /etc/ssh_jump/admin_token --tls-ca /etc/ssh_jump/ca.pem --list-nodes
ssh -p 2222 ops@jump.example.com
ssh -t -p 2222 ops@jump.example.com web-01
```

菜单内 `1` 选择列表序号，`=123` 指定纯数字主机名，`@1` 选择最近一次获授权的资产。模糊搜索后需要按序号确认。直连只接受唯一匹配的 ID、主机名或最近记录。交互式直连加 `-t` 请求 PTY，管道输入可用 `-T`。命令位置是资产选择器。

## 从旧版升级

- 先备份持久化目录、主机密钥和原始启动参数。补齐权限文件，逐一核对所有启用账户。文件缺失、不可读、为空或字段错误都会阻止启动。
- 用户库已存在时忽略 `--user` 和 `--user-hash`。移除服务配置中的旧引导参数，避免在误删用户库后重新初始化。禁用、删除、改密和公钥变更将保留。
- 先为已配置节点分发独立凭据。共享注册默认关闭，仅在测试或短期接入未配置节点时显式指定 `--allow-shared-registration` 和 `--token-file`。已配置节点始终使用其独立凭据。结束后撤销共享注册并重启服务。
- 再核对录制目录、目标密钥及管理工具 TLS 连接。先在独立端口验证重启、授权与回放，保留原管理通道直至验收完成。详见[配置](configuration.md)与[部署](deployment.md)。
