# 运行与部署速查

完整文件布局、权限规则和升级顺序见 `docs/quickstart.md`、`docs/configuration.md`、`docs/deployment.md`。服务端的用户库仅在不存在时允许通过 CLI 引导，已有文件不会被启动参数更新。权限缺失、为空或损坏均拒绝启动。Agent 各用独立凭据，共享注册只对显式接入的新节点有效。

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
ssh_jump_agent -s jump.example.com -p 8888 -i web-01 -n web-01.internal \
  --token-file /etc/ssh_jump/node_token \
  --cluster-tls --cluster-tls-ca /etc/ssh_jump/ca.pem \
  --forward-task-threads 4 --bridge-idle-timeout-seconds 300
ssh_jump_cluster_admin_tool --server jump.example.com --port 8888 \
  --admin-token-file /etc/ssh_jump/admin_token --tls-ca /etc/ssh_jump/ca.pem --approve-session ops web-01
```

- PBKDF2 密码记录须有四个非空字段，迭代次数限十进制数字（1 至 500000，不带符号或空格），盐值和摘要使用偶数位十六进制字符串。多余分隔符会导致密码验证失败。
- `target_user` 可覆盖默认目标账户。`must_change` 需通过交互式 PTY 改密后重新登录。`max_sessions` 默认为 10，审批有效五分钟、一次尝试。
- `--ssh-io-threads` 默认为 4，`--ssh-idle-seconds` 为 300。Server 和 Agent 分别读取 `--forward-task-threads`、`--queue-capacity` 和 `--queue-timeout-ms`。Agent 的 `--bridge-idle-timeout-seconds` 为 300。
- `--recording off|optional|required` 默认 optional。原始输入需要 `--record-input`。录制目录由 `--session-path` 指定。用户目录 0700，文件 0600。
- 服务端 `--cluster-tls-ca` 开启 mTLS 后，Agent 增加 `--cluster-tls-cert`、`--cluster-tls-key`，管理工具增加 `--tls-cert`、`--tls-key`。连接地址要匹配证书 SAN。
