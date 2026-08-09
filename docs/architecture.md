# 架构文档

本文描述 SSH Jump Server(v2.0.0)的整体架构:进程组成、模块划分、线程模型与核心数据流。阅读前建议先过目[主README](../README.md)了解功能,配合[协议文档](protocol.md)理解控制通道报文。

## 1. 系统概览

系统由三类进程组成:

```
                ┌──────────────────────────────────────────┐
                │           ssh_jump_server                │
                │                                          │
  用户 SSH ───▶ │  SSHServer      ClusterManager           │ ◀─── Agent 控制通道(TCP,可选 TLS/mTLS)
  (菜单/直连)   │     │              │    │                │ ◀─── NAT 回拨监听(反向隧道)
                │     ▼              ▼    │                │
                │  InteractiveSession  AssetManager        │
                │     │              NodeRegistry          │
                │     ▼              SessionRecorder       │
                │  DataBridge(双向转发)                   │
                └───────┬──────────────────────────────────┘
                        │ 转发通道(每会话一条)
        ┌───────────────┴───────────────┐
        ▼                               ▼
┌───────────────────┐           ┌───────────────────┐
│  ssh_jump_agent   │           │  ssh_jump_agent   │
│ ClusterAgentClient│           │ ClusterAgentClient│
│   │               │           │   │               │
│   ▼               │           │   ▼               │
│ SSHClient ──────▶ 目标 sshd   │ SSHClient ──────▶ 目标 sshd
└───────────────────┘           └───────────────────┘

ssh_jump_cluster_admin_tool ──▶ 服务端管理接口(独立于 Agent 控制端口的管理连接)
```

- **服务端**(`ssh_jump_server`,`src/main.cpp`):唯一面向用户的进程,同时承载 SSH 接入面与集群控制面。
- **Agent**(`ssh_jump_agent`,`src/agent_main.cpp`):部署在被纳管主机上,主动外连服务端注册,接受转发请求并把流量桥接到本机/内网的 sshd。
- **管理工具**(`ssh_jump_cluster_admin_tool`,`src/cluster_admin_tool.cpp`):运行时 CLI,对用户与集群节点做 CRUD。
- 辅助工具:`ssh_jump_user_tool`(离线用户管理)、`ssh_jump_node_tool`(离线节点管理)。

## 2. 服务端内部结构

### 2.1 模块职责

| 模块 | 文件 | 职责 |
|------|------|------|
| `ClusterManager` | `src/cluster_manager.cpp` | 集群控制面核心:Agent 接入/注册/心跳、报文收发、转发请求下发、NAT 回拨、TLS 握手状态机 |
| `AgentConnection` | 同上(内嵌) | 单个 Agent 控制连接:帧解析、读写缓冲、TLS 传输、健康状态 |
| `SSHServer` / `SSHConnection` | `src/ssh_server.cpp` | 用户 SSH 接入面:libssh 服务端、认证(密码/公钥)、限流、连接池 |
| `InteractiveSession` | `src/interactive_session.cpp` | 用户会话:交互式资产菜单/直连、目标连接建立、命令执行 |
| `DataBridge` | 同上(内嵌) | 用户 channel 与目标连接之间的双向数据桥(每会话一个) |
| `SSHClient` | 同上(内嵌) | libssh 客户端封装,服务端复用它把"转发通道 socket"当作 SSH 传输层去连目标 sshd |
| `AssetManager` | `src/asset_manager.cpp` | 资产目录与主机密钥管理 |
| `NodeRegistry` | `src/node_registry.cpp` | 子节点(下级服务端)注册表 |
| `SessionRecorder` | `src/session_recorder.cpp` | 会话审计录制落盘 |
| `EpollEventLoop` | `src/event_loop.cpp` | epoll 事件循环抽象(`IEventLoop` 接口) |
| `ThreadPool` | `src/thread_pool.cpp` | 固定大小线程池(SSH 连接处理) |
| `TlsTransport` | `src/tls_transport.cpp` | OpenSSL 封装:阻塞/非阻塞握手、读写、SNI 与主机名校验 |

### 2.2 两个平面共用一个事件循环

`main()` 把同一个 `EpollEventLoop` 实例交给 `ClusterManager` 和 `SSHServer`,主线程以 `eventLoop->poll(100)` 驱动:

- `ClusterManager` 的监听 fd 与所有 Agent 控制连接 fd 挂在事件循环上,`onRead/onWrite` 回调完成 accept、TLS 握手推进、报文解析与异步发送。
- **控制面回调内不允许阻塞**:TLS 握手为非阻塞状态机(`AgentConnection::driveTlsHandshake`),超时连接由健康检查线程回收。

### 2.3 线程模型

```
主线程            epoll 事件循环(控制面全部 IO)
timerThread_      checkAgentHealth:心跳超时(90s)/握手超时(10s)/未注册超时(60s)清理
acceptThread_     ssh_bind_accept 接收用户 SSH 连接,投递到 ThreadPool
ThreadPool×8      SSHConnection::start:握手 → 认证(60s 上限)→ 会话
DataBridge×2/会话  userToTargetLoop / targetToUserLoop(半关闭感知)
```

关键并发约定:

- `AgentConnection` 的收发由连接级 `mutex_` 串行化;TLS 对象非线程安全,所有 SSL 读写必须持该锁。
- 连接的 `close()` 一律在 manager 锁外执行,避免锁序颠倒。
- epoll 订阅修改(`setConnectionWriteInterest`)前校验 fd 归属,防止 fd 关闭复用后误操作无关连接。
- `SSHConnection` 状态用 `stateMutex_` 读写锁保护,`close()` 幂等。

## 3. Agent 内部结构

`ClusterAgentClient`(`src/cluster_manager.cpp`)是 Agent 侧唯一核心:

```
主线程      参数解析、初始注册、信号处理、断线检测
workerLoop  控制连接收发循环:心跳(30s)、接收 FORWARD_REQUEST、断线重连(指数退避)
转发执行器×N submitForwardTask:收到 FORWARD_REQUEST 后连接目标 sshd / 回拨端口并中继(线程数可配)
```

- 注册/心跳负载使用 token 派生密钥做 AES-256-GCM 加密(`secure` 封装,含 `ts`/`nonce` 防重放),即使不启用 TLS 报文内容也不裸奔。
- `sendMessage`/`receiveMessage`/`registerToCluster` 共用一把递归锁,任意时刻只有一个线程操作控制 socket/SSL 对象。
- 控制通道可选 TLS(`--cluster-tls --cluster-tls-ca`),校验服务端证书主机名(支持 IP SAN)并发送 SNI;mTLS 时用 `--cluster-tls-cert/--cluster-tls-key` 提供客户端证书。

## 4. 核心数据流

### 4.1 Agent 注册与心跳

1. Agent 外连服务端集群端口 → 服务端 `acceptConnection` 接入(启用 TLS 时先做非阻塞握手)。
2. Agent 发送 `REGISTER`(AES-GCM 封装:agentId、token、主机名、localIp、服务列表、ts/nonce)。
3. 服务端校验 token(常量时间比较,支持共享 token 与 per-agent token)→ 转入 `agents_` 在线表。
4. 之后每 30s 心跳;服务端 90s 未收到心跳即下线该 Agent;Agent 侧断线自动指数退避重连重注册。

### 4.2 用户会话转发(直连模式)

```
用户 → SSHServer 认证通过 → InteractiveSession 选定资产
     → ClusterManager::establishForwardConnection(assetId, port)
       → 经该 Agent 的控制通道下发 FORWARD_REQUEST(强制 loopback 目标 + ts/nonce)
       → Agent 本地 connect 目标 sshd,建立转发通道,返回一个 socket fd
     → SSHClient::connectWithSocket(fd):把转发通道当传输层,向目标 sshd 完成 SSH 握手与认证
     → DataBridge 双向转发用户 channel ⇋ 目标 channel(半关闭传播)
```

资产目标用户由资产配置/默认目标用户决定;目标主机密钥默认严格校验(TOFU 需显式开启)。

资产目录由 `AssetManager` 每 5s 从 `ClusterManager` 同步;exec 直连(`ssh user@jump <asset>`)未命中时会先 `refreshAssets()` 强制同步一次再重试,不受该同步窗口影响。

### 4.3 NAT 回拨穿透(反向隧道)

当 Agent 位于 NAT 后、服务端无法直连其 `localIp` 时:

1. 服务端在回拨端口范围(默认 38000-38199)创建监听,生成**一次性回拨 token**;
2. 经控制通道把 `{回拨地址, 端口, token}` 随 FORWARD_REQUEST 发给 Agent;
3. Agent 主动外连回拨端口,首帧发送 token 认证帧(服务端在超时窗口内循环 accept,跳过非法连接);
4. token 校验通过后该连接作为转发通道,后续流程与直连模式一致;
5. 失败则按 `reverseTunnelRetries`(默认 3)换端口重试,最终回退直连尝试。

### 4.4 管理通道

管理工具使用独立的 admin token(与集群 token 分离),请求负载同样 AES-GCM 加密;启用 `--tls-ca` 时走 TLS 并校验服务端主机名,`--tls-cert/--tls-key` 用于 mTLS 客户端证书。

## 5. 安全架构要点

- **认证与秘密**:共享/per-agent/admin 三类 token 分离;所有秘密比较走 `timingSafeEqual`(SHA256 + `CRYPTO_memcmp`);token 不出现在日志与命令行示例中,优先 `--token-file`/环境变量。
- **传输**:控制通道可选 TLS 1.2+/mTLS,客户端强制主机名校验(DNS SAN / IP SAN)与 SNI;敏感负载另有 AES-GCM + ts/nonce 应用层保护。
- **权限**:用户资产权限默认拒绝(fail-closed),仅权限文件完全缺失时才兜底 allow_all 并显著告警。
- **密码**:PBKDF2-HMAC-SHA512(100k 迭代,32 字节盐)存储,旧无盐 SHA256 加载时告警、登录成功自动升级。
- **注入面**:tmux 会话名、录制文件名等进路径/命令的组件全部白名单过滤;无 `system/popen`。
- **文件写入**:配置/用户/密钥文件统一 `umask(0077)` + 临时文件 + `chmod 0600` + `rename` 原子替换。
- **DoS 防护**:认证/握手/注册各阶段均有超时;报文长度上限 1MB;事件循环内无阻塞调用;SSH 并发连接数有全局硬顶(`--max-connections`,默认 10000)。

## 6. 目录结构映射

```
src/main.cpp                服务端入口与装配(两个平面共用事件循环)
src/agent_main.cpp          Agent 入口
src/cluster_admin_tool.cpp  管理 CLI
src/cluster_manager.cpp     控制面服务端(ClusterManager/AgentConnection)
src/agent_client.cpp        Agent 侧控制客户端(ClusterAgentClient)
src/cluster_forward.cpp     转发共享(协议编解码/执行器/桥接)
src/cluster_internal.h      上述三者的 src 内部共享声明
src/ssh_server.cpp          用户接入面(SSHServer/SSHConnection)
src/interactive_session.cpp 会话、菜单、DataBridge、SSHClient
src/tls_transport.cpp       TLS 传输封装
src/asset_manager.cpp       资产目录
src/node_registry.cpp       子节点注册表
src/session_recorder.cpp    会话录制
src/event_loop.cpp          epoll 事件循环
src/thread_pool.cpp         线程池
src/config_manager.cpp      用户/权限配置加载与持久化
include/                    上述模块的头文件
tests/                      单元测试(Catch2)
func_tests/                 功能测试(真实拉起 server/agent 进程)
docs/protocol.md            控制通道线协议
```

## 7. 构建与依赖

- C++17,CMake >= 3.16;单配置生成器默认 `RelWithDebInfo`。
- libssh >= 0.10(系统包优先,否则 FetchContent 构建 0.11.4 并自动套用 BN_CTX 泄漏补丁,见 `cmake/patches/`)。
- OpenSSL 优先 >= 3.0,回退 1.1.1 时 CMake 告警(EOL)。
- nlohmann/json 必需;Folly 可选(`ENABLE_FOLLY=AUTO/ON/OFF`),仅用于转发执行器等性能优化,缺失时自动回退 std 实现。
