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

## NAT 回拨穿透(反向隧道)

当 Agent 位于 NAT 后、服务端无法直连其 `localIp` 时:

1. 服务端在回拨端口范围(默认 38000-38199)创建监听,生成**一次性回拨 token**;
2. 经控制通道把 `{回拨地址, 端口, token}` 随 FORWARD_REQUEST 发给 Agent;
3. Agent 主动外连回拨端口,首帧发送 token 认证帧(服务端在超时窗口内循环 accept,跳过非法连接);
4. token 校验通过后该连接作为转发通道,后续流程与直连模式一致;
5. 失败则按 `reverseTunnelRetries`(默认 3)换端口重试,最终回退直连尝试。

## 管理通道

管理工具使用独立的 admin token(与集群 token 分离),请求负载同样 AES-GCM 加密;启用 `--tls-ca` 时走 TLS 并校验服务端主机名,`--tls-cert/--tls-key` 用于 mTLS 客户端证书。

## 安全架构要点

- **认证与秘密**:共享/per-agent/admin 三类 token 分离;所有秘密比较走 `timingSafeEqual`(SHA256 + `CRYPTO_memcmp`);token 不出现在日志与命令行示例中,优先 `--token-file`/环境变量。
- **传输**:控制通道可选 TLS 1.2+/mTLS,客户端强制主机名校验(DNS SAN / IP SAN)与 SNI;敏感负载另有 AES-GCM + ts/nonce 应用层保护。
- **权限**:用户资产权限默认拒绝(fail-closed),权限文件无效时拒绝启动。
- **密码**:PBKDF2-HMAC-SHA512(100k 迭代,32 字节盐)存储,旧无盐 SHA256 加载时告警、登录成功自动升级。
- **注入面**:tmux 会话名、录制文件名等进路径/命令的组件全部白名单过滤;无 `system/popen`。
- **文件写入**:配置/用户/密钥文件统一 `umask(0077)` + 临时文件 + `chmod 0600` + `rename` 原子替换。
- **DoS 防护**:认证/握手/注册各阶段均有超时;报文长度上限 1MB;SSH 并发连接数有全局硬顶(`--max-connections`,默认 10000)。

## 目录结构映射

```
src/main.cpp                服务端入口与装配(两个平面共用事件循环)
src/agent_main.cpp          Agent 入口
src/cluster_admin_tool.cpp  管理 CLI
src/cluster_manager.cpp     控制面服务端(ClusterManager/AgentConnection)
src/agent_client.cpp        Agent 侧控制客户端(ClusterAgentClient)
src/cluster_forward.cpp     转发共享(协议编解码/执行器/桥接)
src/cluster_internal.h      上述三者的 src 内部共享声明
src/ssh_server.cpp          用户接入面(SSHServer/SSHConnection)
src/interactive_session.cpp 交互与目标 SSH 状态机
src/io_reactor.cpp          有界跨线程投递、epoll 及定时器
src/tls_transport.cpp       TLS 传输封装
src/asset_manager.cpp       资产目录
src/node_registry.cpp       子节点注册表
src/session_recorder.cpp    会话录制
src/event_loop.cpp          epoll 事件循环
src/thread_pool.cpp         Folly 任务调度与队列限流
src/config_manager.cpp      用户/权限配置加载与持久化
include/                    上述模块的头文件
tests/                      单元测试(Catch2)
func_tests/                 功能测试(真实拉起 server/agent 进程)
docs/protocol.md            控制通道线协议
```

## 构建与依赖

- C++17,CMake >= 3.16;单配置生成器默认 `RelWithDebInfo`。
- libssh >= 0.10(系统包优先,否则 FetchContent 构建 0.11.4 并自动套用 BN_CTX 泄漏补丁,见 `cmake/patches/`)。
- OpenSSL 优先 >= 3.0,回退 1.1.1 时 CMake 告警(EOL)。
- nlohmann/json 与 Folly 为必需依赖。节点注册表使用 `folly::F14FastMap`。
