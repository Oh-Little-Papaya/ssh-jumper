# 控制通道协议要点

来源:`docs/protocol.md`(权威)、`src/cluster_manager.cpp` + `src/agent_client.cpp` + `src/cluster_forward.cpp`(实现)。

## 帧格式

```
| Magic (4B) | Type (1B) | Length (4B,大端) | Payload (Length B,JSON) |
```

- Magic 固定 `0x4A534853`("JSHS")
- 单条消息上限 1MB(`kMaxAgentMessageSize`,控制消息均为 KB 级,上限用于防慢速攻击内存放大)
- 可选 TLS 1.2+ 承载于 TCP 之上,与应用层 AES-GCM 可叠加(双重保护)

## 消息类型

| 值 | 名称 | 说明 |
|----|------|------|
| 0x01 | REGISTER | Agent 注册 |
| 0x02 | HEARTBEAT | 心跳(30s 间隔,payload 为空) |
| 0x03 | UNREGISTER | 注销 |
| 0x04 | COMMAND | 服务器命令 |
| 0x05 | RESPONSE | 响应(`OK:`/`ERR:` 文本,非 JSON) |
| 0x06 | FORWARD_REQUEST | 转发请求 |
| 0x07 | FORWARD_DATA | 转发数据 |

## 2.0 安全封装(必须)

REGISTER 与 FORWARD_REQUEST 的 payload 为 `{agentId, secure:{alg,salt,iv,ciphertext,tag}}`:

- `alg` = AES-256-GCM,密钥派生自预共享 token
- 解密明文为 camelCase,含 `ts`(时效窗口校验)+ `nonce`(TTL 去重防重放)
- REGISTER 明文:`{agentId, hostname, ipAddress, authToken, ts, nonce, services}`;外层 `agentId` 是明文 hint,必须与明文一致(防共享 token 下身份劫持)
- 响应:成功 `OK:Registered successfully` / `OK:Heartbeat received`;失败 `ERR:<原因>`;token 可识别时响应也走 AES-GCM 封装
- 旧 1.x 协议(snake_case 明文 JSON)已被服务端拒绝,protocol.md 中的 Python 示例仅供理解帧头

## FORWARD_REQUEST(NAT 穿透)

解密明文:`{requestId, targetHost, targetPort, connectBackPort, connectBackHost?, callbackToken, ts, nonce}`

- `targetHost` 强制回环地址(127.0.0.1/::1/localhost),`targetPort` 默认 22
- 服务端在回拨端口池(默认 38000-38199)监听;Agent 主动回拨,首帧发 `requestId + callbackToken`(一次性)认证帧
- 服务端在认证超时窗口内循环 accept,跳过 token 非法的连接;按 `reverseTunnelRetries`(默认 3)换端口重试,最终回退直连
- Agent 侧收到 FORWARD_REQUEST 后由 `submitForwardTask` 执行器线程建立连接并中继

## 健康与超时

- 心跳 30s;服务端 90s 未收心跳 → 下线 Agent
- TLS 握手 10s 超时、未注册 pending 连接 60s 超时,均由 checkAgentHealth 清理
- 用户 SSH:认证阶段 60s、认证后等待通道请求 60s;目标 connect 10s

## 节点归属和审批

注册外层 ID 必填。已配置节点仅接受独立凭据，共享注册必须通过 `--allow-shared-registration` 开启，仅适用于未配置节点。旧控制连接的心跳和注销不会改变新登记。管理操作 `approve_session` 绑定 `username` 和 `agentId`，有效五分钟，仅供一次尝试。
