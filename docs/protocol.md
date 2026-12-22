# SSH Jump Server 通信协议

## 概述

SSH Jump Server 使用自定义的 Agent 通信协议，基于 TCP 连接，采用二进制消息格式。

自 2.0.0 起，控制通道（Agent 注册、心跳、管理命令）支持可选的 **TLS 1.2+ 传输层加密**。
服务器端通过 `--cluster-tls-cert`/`--cluster-tls-key` 启用；Agent/管理工具通过 `--cluster-tls` / `--tls-ca` 启用。
TLS 与应用层 AES-GCM 加密可同时启用，形成传输层 + 应用层双重保护。反向隧道数据通道仍使用应用层一次性 callbackToken 认证，当前版本不强制 TLS。

## TLS 传输层（可选）

控制通道默认监听 TCP，可通过以下方式启用 TLS：

- **Server**: `--cluster-tls-cert <cert.pem> --cluster-tls-key <key.pem> [--cluster-tls-ca <ca.pem>]`
  - 提供 CA 证书时启用 **mTLS**，要求所有 Agent/管理工具提供由该 CA 签发的客户端证书。
- **Agent**: `--cluster-tls [--cluster-tls-ca <ca.pem>]`
  - 指定 CA 时校验服务器证书；不指定时使用系统默认证书存储。
- **Admin Tool**: `--tls-ca <ca.pem>`
  - 指定 CA 时通过 TLS 连接服务器并校验证书；否则使用明文 TCP。

连接建立后，二进制消息格式在 TLS 记录层之上传输，握手由 OpenSSL 完成，应用层无需关心。

## 协议规范

### 消息格式

所有消息采用统一的头部格式：

```
+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
|  Magic (4 bytes)  |  Type  |    Length (4 bytes)   |          Payload (Length bytes)         |
+--------+--------+--------+--------+--------+--------+--------+--------+--------+--------+
```

- **Magic** (4 bytes): 固定值 `0x4A534853` ("JSHS" 的 ASCII)
- **Type** (1 byte): 消息类型
- **Length** (4 bytes): Payload 长度（大端序）
- **Payload** (Length bytes): JSON 格式的消息内容

### 消息类型

| 类型值 | 名称 | 说明 |
|--------|------|------|
| 0x01 | REGISTER | Agent 注册请求 |
| 0x02 | HEARTBEAT | 心跳消息 |
| 0x03 | UNREGISTER | 注销请求 |
| 0x04 | COMMAND | 服务器发送的命令 |
| 0x05 | RESPONSE | 响应消息 |
| 0x06 | FORWARD_REQUEST | 转发请求 |
| 0x07 | FORWARD_DATA | 转发数据 |

### 注册流程

```
Agent                              Server
  |                                   |
  |-------- REGISTER Request -------->| Auth Token
  |                                   | Verification
  |<------- REGISTER Response --------| Success/Fail
  |                                   |
  |                                   |
  |-------- HEARTBEAT (30s) --------->| Keep Alive
  |<------- HEARTBEAT ACK ------------| Confirm
  |                                   |
```

### 注册请求 (REGISTER)

自 2.0.0 起，REGISTER 必须使用应用层 `AES-256-GCM` 安全封装（密钥派生自预共享 token），字段为 camelCase。线上 Payload：

```json
{
  "agentId": "web-server-01",
  "secure": {
    "alg": "AES-256-GCM",
    "salt": "<salt-hex>",
    "iv": "<iv-hex>",
    "ciphertext": "<ciphertext-hex>",
    "tag": "<tag-hex>"
  }
}
```

`secure.ciphertext` 解密后的明文：

```json
{
  "agentId": "web-server-01",
  "hostname": "Web Server 01",
  "ipAddress": "10.0.1.5",
  "authToken": "<该节点独立凭据>",
  "ts": 1710000000,
  "nonce": "random-nonce-hex",
  "services": []
}
```

说明：
- 外层 `agentId` 为明文 hint，必须与解密后明文中的 `agentId` 一致，否则拒绝注册（防止共享 token 下的身份劫持）。
- `ts`：秒级时间戳，服务端校验时效窗口；`nonce`：随机数，服务端按 TTL 去重以防重放。
- `jump-agent` 只负责资产注册与心跳，不需要通过命令行声明可暴露服务；`services` 通常为空数组。
- 服务端按跳板场景默认连接目标 SSH 端口 `22`。

已配置节点仅接受对应 ID 的独立凭据，完整配置优先使用预设地址、主机名和服务。共享注册仅在显式开启 `--allow-shared-registration` 后适用于未配置节点。注册必须提供非空的外层 ID，且与密文内 ID 一致。如果内层包含 `authToken`，其值必须和实际解密凭据一致。

### 注册响应

响应为非 JSON 文本：成功 `OK:Registered successfully`，失败 `ERR:<原因>`。token 可识别时响应同样使用 AES-GCM 安全封装；请求本身无法解密时返回明文 `ERR:` 文本。

### 心跳消息 (HEARTBEAT)

**请求：**

Payload 为空（长度 0）。心跳身份由已注册的控制连接确定，无需携带任何字段。

**响应：**

成功为 `OK:Heartbeat received`（token 已知时使用 AES-GCM 安全封装）；未注册的连接返回 `ERR:Not registered`。

同一 ID 的新连接成功登记后，服务端关闭旧连接。旧控制连接的心跳、显式注销和延迟关闭均不能改变新登记。

### 注销消息 (UNREGISTER)

**请求：**

```json
{
  "agent_id": "web-server-01",
  "reason": "shutdown"
}
```

## NAT 穿透转发流程（FORWARD_REQUEST）

当目标主机位于 NAT 后无法被跳板机直接访问时，服务端会通过 Agent 的控制连接发送 `FORWARD_REQUEST`，由 Agent 主动回拨建立数据通道。

```
User -> Jump Server -> Agent(control)
                       |
                       | (FORWARD_REQUEST)
                       v
                    Agent 连接本地服务 (127.0.0.1:targetPort)
                       |
                       | 主动回拨 Jump Server:connectBackPort
                       v
User <- Jump Server <- Reverse Tunnel <- Agent <- Target Service
```

`FORWARD_REQUEST` 现在要求使用与 Agent 注册相同 token 的 `AES-256-GCM` 安全封装；解密后的明文如下：

```json
{
  "requestId": "uuid",
  "targetHost": "127.0.0.1",
  "targetPort": 22,
  "connectBackPort": 38001,
  "connectBackHost": "198.51.100.10",
  "callbackToken": "one-time-random-token",
  "ts": 1710000000,
  "nonce": "random-nonce"
}
```

说明：
- `targetHost/targetPort`：Agent 本地要连接的目标服务；当前仅允许回环地址（`127.0.0.1` / `::1` / `localhost`）
- `connectBackPort`：服务端在配置端口池内选择的回拨监听端口
- `connectBackHost`：可选，服务端回拨地址（支持 IPv4/IPv6）；缺省时 Agent 使用控制连接的服务端地址
- `callbackToken`：一次性回拨认证令牌。Agent 回拨后会先发送 `requestId + callbackToken` 认证帧，再开始转发字节流
- `ts/nonce`：用于 Agent 侧的时效与重放保护
- 服务端会按 `reverse_tunnel_retries` 次数重试不同端口，超时后回退直连模式

## 服务器与 Agent 通信示例（1.x 旧协议，仅供调试参考）

> **注意**：以下示例为 1.x 旧版明文 JSON 协议（snake_case、无安全封装），**当前 2.0.0 服务端已拒绝此类明文注册**（要求 `secure` AES-GCM 封装）。这里仅保留用于说明二进制消息头的封装方式；实际字段格式请以上文 REGISTER/HEARTBEAT 章节为准。

### 连接建立

```python
import socket
import struct
import json

# 连接到服务器
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('jump.example.com', 8888))

# 构建注册消息
payload = json.dumps({
    'agent_id': 'web-server-01',
    'hostname': 'Web Server 01',
    'auth_token': '<该节点独立凭据>'
}).encode()

# 构建消息头部
magic = 0x4A534853
msg_type = 0x01  # REGISTER
length = len(payload)

header = struct.pack('>IBI', magic, msg_type, length)
message = header + payload

# 发送
sock.sendall(message)

# 接收响应
resp_header = sock.recv(9)
magic, resp_type, resp_len = struct.unpack('>IBI', resp_header)
resp_payload = sock.recv(resp_len)
response = json.loads(resp_payload.decode())

print(response)  # {'success': True, ...}
```

### 心跳循环

```python
import time

while True:
    time.sleep(30)  # heartbeat_interval
    
    heartbeat = json.dumps({
        'agent_id': 'web-server-01',
        'timestamp': int(time.time()),
        'status': 'healthy'
    }).encode()
    
    header = struct.pack('>IBI', magic, 0x02, len(heartbeat))
    sock.sendall(header + heartbeat)
    
    # 接收确认
    ack = sock.recv(9)
```

## 管理审批

管理工具的 `--approve-session USER ASSET_ID` 发送操作 `approve_session`，使用现有管理通道以及 `username`、`agentId`、`ts` 和 `nonce` 字段。成功时在当前进程记录一次有效期五分钟的许可。实际连接仍执行完整授权和并发检查。

## SSH 协议支持

服务器实现了一个 SSH 服务器，支持标准 SSH 协议：

### 支持的算法

**密钥交换：**
- curve25519-sha256
- ecdh-sha2-nistp256/384/521
- diffie-hellman-group14-sha256

**主机密钥：**
- rsa-sha2-256/512
- ecdsa-sha2-nistp256/384/521
- ssh-ed25519

> 基于 SHA-1 的 `ssh-rsa` 已在服务端显式禁用（与 OpenSSH 8.8+ 默认行为一致）。

**加密算法：**
- aes256-gcm@openssh.com
- aes128-gcm@openssh.com
- aes256-ctr
- aes192-ctr
- aes128-ctr

**MAC 算法：**
- hmac-sha2-256/512
- hmac-sha2-256-etm@openssh.com

### 认证方式

1. **公钥认证**
   - 支持 RSA、ECDSA、Ed25519 密钥
   - 公钥存储在服务器配置中

2. **密码认证**
   - 支持 PAM 集成
   - 可配置密码复杂度要求

## 数据转发协议

当用户选择资产后，建立透明数据通道：

```
User <-----> SSH Jump Server <-----> Agent <-----> Target Service
```

数据转发采用双工通道：
- **上行**：用户 -> Agent -> 目标服务
- **下行**：目标服务 -> Agent -> 用户

数据格式为原始字节流，不做任何修改。

## 端口配置

### 服务器端口

| 端口 | 用途 | 协议 |
|------|------|------|
| 2222 | SSH 用户连接 | SSH |
| 8888 | Agent 注册/心跳 | 自定义 TCP |

### 防火墙建议

```bash
# 允许 SSH 用户连接
iptables -A INPUT -p tcp --dport 2222 -j ACCEPT

# 允许 Agent 连接（限制来源 IP）
iptables -A INPUT -p tcp --dport 8888 -s 10.0.0.0/8 -j ACCEPT

# 拒绝其他来源的 Agent 连接
iptables -A INPUT -p tcp --dport 8888 -j DROP
```

## 安全考虑

### 传输加密

- **Agent 控制通道默认监听明文 TCP**；自 2.0.0 起可通过 `--cluster-tls-cert`/`--cluster-tls-key`（服务端）与 `--cluster-tls`/`--tls-ca`（Agent/管理工具）启用 TLS 1.2+ 加密，详见上文「TLS 传输层」章节。无论是否启用 TLS，该通道都应运行在受信任的私有网络或 VPN 中，避免直接暴露到公网。
- 对于敏感消息（REGISTER、COMMAND、FORWARD_REQUEST 等），系统使用应用层 AES-GCM 加密，密钥派生自预共享 token，实现机密性与完整性保护。
- SSH 连接使用标准 SSH 加密。

### 认证机制

1. **Agent 认证**：基于预共享 Token
2. **用户认证**：SSH 公钥或密码
3. **会话管理**：每个连接独立的会话 ID

### 防重放攻击

- REGISTER 等安全封装消息携带 `ts` 时间戳（时效窗口校验）与 `nonce`（按 TTL 去重），防止重放
- 连接异常时立即断开
