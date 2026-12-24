# SSH Jump Server 架构

## 连接与所有权

用户 SSH 连接终止在跳板机。跳板机为通过授权的目标另建一条 SSH 会话，校验目标主机密钥并使用目标账户认证。Agent 只转发该连接的字节流。用户通道和目标通道由同一 I/O 线程持有。

```mermaid
flowchart TD
  A["SSH 客户端"] --> B["SSHServer 接入与限额"]
  B --> C["IoReactor 会话线程"]
  C --> D["认证与资产授权"]
  D --> E["Folly 拨号线程池"]
  E --> F["ClusterManager 控制面"]
  F --> G["Agent 拨号与回拨"]
  G --> H["Agent 非阻塞中继"]
  H <--> I["目标 sshd"]
  C <--> H
  E -->|已连接的 FD| C
```

## Server

- `src/main.cpp` 初始化用户库、节点凭据、资产权限、控制面和 SSH 入口。控制面由 `src/event_loop.cpp` 处理，`AgentConnection` 管理控制通道 TLS。在线信息在锁内复制为快照。替换节点连接时先切换登记，再在锁外关闭旧连接。心跳、注销及关闭按节点 ID 和当前控制连接判断归属。
- `src/ssh_server.cpp` 在接入时预留连接名额，覆盖排队、握手、认证、菜单及转发阶段。连接池保存弱引用。排队过期、入队失败和正常退出都会释放名额。
- `src/io_reactor.cpp` 将任务轮流投递到固定数量的 epoll 线程。每个线程有一个有界队列、eventfd 和定时器表。使用任务序号识别事件，回调前解除旧 FD 监听，按新状态重新注册。停机先停止生产者，再通知并等待各个 I/O 线程清理所属会话。
- `src/interactive_session.cpp` 在首次进入和刷新时同步资产。直连仅接受唯一的精确结果，菜单序号需要完整解析，最近项目和 tmux 恢复仍检查授权。选定目标后复核用户状态、授权、审批及并发配额。目标会话所有者负责释放配额。正常退出时先发送退出码、EOF 和通道关闭消息，再由原 I/O 线程异步等待客户端断开，最多等待 1 秒。
- 拨号池仅处理 TCP 建连和回拨等待。通过 eventfd 将结果通知会话线程，libssh 对象不在线程间传递。目标阶段依次完成握手、主机密钥检查、认证、通道建立、可选 PTY 和 shell。`SSH_AGAIN` 时等待下一次就绪。双向转发分别限制待写数据，写入停滞 30 秒会结束会话。
- `src/session_recorder.cpp` 以独占方式建立录制文件。密钥导入、密码计算与录制写盘仍会占用所在工作线程，容量规划应包含这些开销。

## Agent

`src/agent_client.cpp` 在首次注册后由一个控制线程处理心跳、转发请求、断线与退避重连。`src/cluster_forward.cpp` 中的 `ForwardExecutor` 与服务端拨号共用 `ThreadPool` 封装，各自持有独立的 `folly::CPUThreadPoolExecutor`。队列只统计等待中的任务，满时拒绝新任务，停机时可取消排队任务并等待已启动的任务完成。成功拨号后将套接字对交给 Agent 自己的 `IoReactor`，每个方向最多保留 16 KiB 待写数据。半关闭只向对应方向发送 EOF，另一个方向可以继续传输。退出时先停止控制线程，再等待运行中的拨号任务，最后释放中继。

协议与数据流细节见 `docs/architecture.md` 和 `docs/protocol.md`。
