# Credential handling

## SSH host keys and credentials

Generate fresh host keys per environment. Keep them, local user files and agent tokens outside Git. Never deploy a test host key. If a key has already been distributed, replace it and verify the new fingerprint out of band before clients reconnect. See docs/performance.md for the test environment.

## 凭据轮换

先确认使用的是 Compose 示例还是原生服务。只对已部署、曾复用或无法确认已撤销的凭据做相应处理。保留独立的恢复通道，逐节点验证，避免同时失去管理入口和 SSH 入口。

### Compose 变量与持久化文件

| 对象 | 配置入口 | 切换范围 |
|---|---|---|
| SSH 主机私钥 | `--host-key-path` 和同路径的 `_ecdsa` 文件 | 无专用环境变量。检查实际挂载目录。root 默认路径为 `/etc/ssh_jump/host_key` 及 `/etc/ssh_jump/host_key_ecdsa`。如复用过测试私钥，为每个环境生成新密钥对，限定私钥访问权限。通过可信渠道核对新指纹，更新客户端对应的 known_hosts 记录，保留主机校验。 |
| 跳板用户 | `SERVER_USERS` 仅供初始化。客户端为 `JUMP_USER` / `JUMP_PASS`、`DEVELOPER_USER` / `DEVELOPER_PASS`、`OPS_USER` / `OPS_PASS` | 已存在 `/etc/ssh_jump/users.conf` 时，修改初始化变量不会更新用户。用管理工具更新真实用户库，再同步对应客户端与后续引导配置。不能把旧密码哈希直接当作新密码。 |
| 节点注册 | `CLUSTER_SHARED_TOKEN`、`AGENT_TOKEN` | 示例将同一共享值传给各 Agent。共享注册和已经持久化的节点令牌均须核对，按节点更新后确认重新连接。 |
| 管理接口 | `ADMIN_TOKEN` | 服务端与管理客户端同步更新，必须与共享注册令牌不同。 |
| 目标登录 | `AGENT_ROOT_PASSWORD`、`DEFAULT_TARGET_PASSWORD` | Compose 示例把 Agent 的 root 密码同时提供给跳板服务作为默认目标密码。若使用该方式，同步更新目标账户和跳板端。 |
| 自定义目标密钥 | `DEFAULT_TARGET_PRIVATE_KEY`、`DEFAULT_TARGET_KEY_PASSWORD` | 服务端启动脚本支持的可选配置。密钥路径和保护口令分别处理，若更换密钥还须更新目标授权公钥。 |

Compose 示例将 `docker/server-config` 挂载到 `/etc/ssh_jump`。检查实际文件、容器和客户端，按服务逐个重建以载入更新的环境。不要清空整个持久化目录。

### 原生服务与管理工具

| 用途 | 进程变量 | 文件或工具 |
|---|---|---|
| 共享注册 | `SSH_JUMP_CLUSTER_TOKEN` | 服务端 `--token-file`，按需启用共享注册。 |
| 单节点注册 | `SSH_JUMP_AGENT_TOKEN` | Agent 使用 `--token-file`。服务端 `--agent-token-file` 指向持久化节点令牌库，默认 `/etc/ssh_jump/agent_tokens.conf`。管理工具可用 `--node-token-file` 提供单节点的新令牌。 |
| 管理接口 | `SSH_JUMP_ADMIN_TOKEN` | 服务端与管理客户端均支持 `--admin-token-file`。 |
| 用户口令 | `SSH_JUMP_USER_PASSWORD` | `ssh_jump_user_tool` 支持 `--change-password`、`--password-file` 和 `--users-file`。核对实际用户文件，更新后让服务重新加载。 |

优先使用受保护的凭据文件。若已设置文件或命令行参数，先核对其优先级。轮换后从新连接验证主机指纹、用户登录、Agent 注册和管理查询，确认旧凭据不再授权。

## Local and CI checks

Install Gitleaks 8.28.0 and run git config --local core.hooksPath .githooks for staged checks. If the project uses other hooks, chain them. CI scans the checkout on pushes and pull requests, plus new commits when a baseline is available. A CI failure cannot revoke a credential or recall a push.
