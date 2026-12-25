# 配置与默认值

[部署示例](quickstart.md)使用命令行参数选择各个文件。配置文件修改后重启生效。运行时管理接口直接更新内存和持久化记录。

## 账户与权限

- `--users-file` 默认读取 `/etc/ssh_jump/users.conf`。仅在文件不存在时使用 `--user` 或 `--user-hash` 引导。文件存在但无法读取、没有账户或不是普通文件时启动失败。运行时修改账户会清除该账户的审批。
- 密码验证时，`PBKDF2$迭代次数$盐值$摘要` 必须恰有四个非空字段。迭代次数只接受十进制数字，范围为 1 至 500000。手写记录中的正号、空格需去掉。盐值和摘要都必须由完整的十六进制字节组成。多余的分隔符、非法字符或奇数位十六进制串都会导致验证失败。使用项目工具生成的正常记录无需迁移。
- `--permissions-file` 默认为 `/etc/ssh_jump/user_permissions.conf`。一人一个 `[user:名称]` 段。缺失、空文件、重复字段、未知字段或非法值均拒绝加载。未配置的账户没有资产权限。
- `denied_assets` 优先于 `allow_all`、`allowed_assets` 和 `allowed_patterns`。资产清单按 ID 匹配，模式按主机名匹配，多项用逗号分隔。布尔值接受 `true/false/1/0`。优先授权独立身份绑定的资产 ID。
- `target_user` 覆盖必填的 `--default-target-user`。目标凭据仍由服务端统一配置。需要不同密钥隔离时应使用独立实例。私钥优先，口令通过 `--default-target-key-password-file` 单独读取。
- `max_sessions` 默认每个跳板账户 10 个目标会话，包含建连阶段。`need_approval` 默认为 false。`--approve-session USER ASSET_ID` 在当前实例授予一次尝试，五分钟有效。同一对用户和资产重复批准会刷新期限。通过检查后立即消费，拨号失败也需重新批准。重启会清空审批。
- 标记 `must_change` 的账户必须用带 PTY 的交互登录修改密码并重新登录。新密码为 12 至 256 字节，不能沿用原密码。直连、公钥认证和自动恢复都不会跳过改密。
- `--tmux-enabled true` 在有 PTY 时尝试恢复最近获准的目标，手动连接在目标无 tmux 时使用普通 shell。`--tmux-session-prefix` 默认为 `sj`。

## 并发与退出

| 选项 | 生效进程 | 默认值与语义 |
| --- | --- | --- |
| `--max-connections` | Server | 10000，从接入排队至断开都占用名额 |
| `--max-connections-per-minute` | Server | 0 表示关闭按来源 IP 限流 |
| `--ssh-io-threads` | Server | 4 个 epoll 线程 |
| `--ssh-idle-seconds` | Server | 300 秒，实际输入和目标输出都会续期 |
| `--forward-task-threads` | 两者独立 | 各 4 个拨号线程 |
| `--queue-capacity` | 两者独立 | 256，分别限制拨号队列和每个 I/O 线程的待接入队列 |
| `--queue-timeout-ms` | 两者独立 | Server 5000，Agent 3000，过期任务在执行前丢弃 |
| `--bridge-idle-timeout-seconds` | Agent | 300 秒，双向均无流量时关闭。Server 上为 `--ssh-idle-seconds` 的兼容别名 |

## 审计

`--recording optional` 默认尝试录制并报告失败。`required` 要求录制目录可写且每个目标会话录制成功，写入失败会终止转发。`off` 停用录制。`--session-path` 默认 `/var/log/ssh_jump/sessions/`。文件采用现有 SREC 格式，用户子目录 0700、文件 0600。每个文件名包含独立会话 ID，创建时拒绝覆盖已有文件。

默认只记录目标输出。`--record-input` 会额外保存用户原始输入，包括终端关闭回显时输入的秘密。仅记录输出时，目标终端主动回显的文本也会进入录像。回放权限和保留周期见[部署说明](deployment.md)。
