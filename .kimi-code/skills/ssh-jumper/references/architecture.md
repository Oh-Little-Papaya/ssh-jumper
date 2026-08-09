# 架构要点

完整版见仓库 `docs/architecture.md`(进程组件图、模块职责表、安全架构)。此处为最常被引用的结构性事实。

## 进程

- `ssh_jump_server`(`src/main.cpp`):唯一面向用户的进程,同时承载 SSH 接入面与集群控制面
- `ssh_jump_agent`(`src/agent_main.cpp`):被纳管主机上,主动外连注册,桥接流量到本机 sshd
- `ssh_jump_cluster_admin_tool`:运行时 CRUD(admin token,与集群 token 分离)

## 服务端线程模型

```
主线程            epoll 事件循环(控制面全部 IO;ClusterManager 与 SSHServer 共用同一 IEventLoop)
timerThread_      checkAgentHealth:心跳 90s / TLS 握手 10s / 未注册 60s 超时清理
acceptThread_     ssh_bind_accept → 投递 ThreadPool
ThreadPool×8      SSHConnection:握手 → 认证(60s)→ 会话
DataBridge×2/会话  userToTargetLoop / targetToUserLoop(半关闭传播)
```

- **事件循环回调内禁止阻塞**:TLS accept 握手是非阻塞状态机(`AgentConnection::driveTlsHandshake`,WantRead/WantWrite 推进)
- `AgentConnection` 连接级 `mutex_` 串行化所有 socket/SSL 读写;`close()` 在 manager 锁外执行
- `fd_` 为 atomic;`setConnectionWriteInterest` 改 epoll 订阅前校验 fd 归属(防 fd 复用)
- SSHServer::stop 用 `shutdown(fd, SHUT_RDWR)` 打断 accept,fd 释放归 `ssh_bind_free`

## Agent 线程模型

```
主线程      初始注册、信号处理、断线检测
workerLoop  控制连接收发(心跳/FORWARD_REQUEST)、指数退避重连
转发执行器   submitForwardTask:连接目标 sshd / 回拨端口并中继(Folly 或 std 线程池)
```

`sendMessage`/`receiveMessage`/`registerToCluster` 共用一把递归锁,同一时刻只有一个线程操作控制连接。

## 用户会话数据流

```
用户 SSH 认证 → InteractiveSession 选资产
→ ClusterManager::establishForwardConnection(assetId, port)
  → 控制通道下发 FORWARD_REQUEST(AES-GCM 封装,loopback 强制,ts/nonce)
  → Agent 连本地目标,回拨或直连建立转发通道,返回 fd
→ SSHClient::connectWithSocket(fd) 把转发通道当传输层向目标 sshd 完成 SSH
→ DataBridge 双向转发(支持 TCP/SSH 半关闭)
```

## 关键源码位置

- 控制面服务端:`src/cluster_manager.cpp`(ClusterManager/AgentConnection)
- Agent 客户端:`src/agent_client.cpp`(ClusterAgentClient)
- 转发共享:`src/cluster_forward.cpp`(协议编解码/转发执行器/桥接),三者共享声明在 `src/cluster_internal.h`
- 接入面:`src/ssh_server.cpp`(含 SSHConnection 实现,无独立 ssh_connection.cpp)
- 会话/桥接:`src/interactive_session.cpp`(InteractiveSession/DataBridge/SSHClient)
- TLS:`src/tls_transport.cpp`;事件循环:`src/event_loop.cpp`;线程池:`src/thread_pool.cpp`
