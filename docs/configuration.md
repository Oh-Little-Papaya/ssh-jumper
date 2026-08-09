# SSH Jump Server 配置指南

`ssh_jump_server` 和 `ssh_jump_agent` 以命令行参数启动。

关键补充：
- `ssh_jump_server` 支持 `--users-file`、`--agent-token-file`、`--pid-file`
- 并发防护:`--max-connections <n>` 设置全局最大并发 SSH 连接数(默认 10000),`--max-connections-per-minute` 按 IP 限流(默认 0 不限)
- 启动引导用户和运行时用户/节点 CRUD 会持久化到对应文件
- 最近访问记录会保存，供 `@1`、`@2` 快捷重连使用
- 可选 tmux 会话接管：`--tmux-enabled true` 开启断线重连，`--tmux-session-prefix` 可设置会话名前缀；目标机未安装 tmux 时，用户显式连接资产会自动降级为普通 Shell，会话自动接管则跳过并返回菜单
- 控制通道 TLS：`ssh_jump_server` 用 `--cluster-tls-cert/--cluster-tls-key` 启用，额外 `--cluster-tls-ca` 启用 mTLS（强制校验客户端证书）；`ssh_jump_agent` 用 `--cluster-tls [--cluster-tls-ca]` 启用，mTLS 时提供 `--cluster-tls-cert/--cluster-tls-key`；客户端会按 `--server` 地址校验服务器证书主机名（支持 IP SAN）。详见 `docs/deployment.md` 第 7 节

最准确的参数说明以 `./ssh_jump_server --help` 和 `./ssh_jump_agent --help` 为准。
