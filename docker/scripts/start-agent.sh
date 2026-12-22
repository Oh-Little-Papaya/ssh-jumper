#!/bin/bash
set -e

# 从环境变量获取配置
AGENT_ID="${AGENT_ID:-$(hostname)}"
AGENT_TOKEN="${AGENT_TOKEN:-}"
SERVER_HOST="${SERVER_HOST:-jump-server}"
SERVER_PORT="${SERVER_PORT:-8888}"
AGENT_HOSTNAME="${AGENT_HOSTNAME:-$AGENT_ID}"
AGENT_IP="${AGENT_IP:-}"
AGENT_ROOT_PASSWORD="${AGENT_ROOT_PASSWORD:-}"

require_env() {
    local name="$1"
    local value="${!name:-}"
    if [ -z "$value" ]; then
        echo "[ERROR] $name is required" >&2
        exit 1
    fi
}

require_env AGENT_TOKEN
require_env AGENT_ROOT_PASSWORD

echo "========================================"
echo "  SSH Jump Agent - Docker"
echo "========================================"
echo "[INFO] Agent ID: $AGENT_ID"
echo "[INFO] Hostname: $AGENT_HOSTNAME"
echo "[INFO] Server: $SERVER_HOST:$SERVER_PORT"
echo "========================================"

# 启动本地的 SSH 服务（模拟目标服务器）
echo "root:${AGENT_ROOT_PASSWORD}" | chpasswd
echo "[INFO] 启动本地 SSH 服务..."
/usr/sbin/sshd

# 等待 SSH 服务就绪
sleep 1

# 检查 SSH 服务
if pgrep -x "sshd" > /dev/null; then
    echo "[INFO] SSH 服务已启动"
else
    echo "[ERROR] SSH 服务启动失败"
    exit 1
fi

echo "[INFO] 等待服务器就绪..."

# 等待服务器就绪（带重试）
for i in {1..30}; do
    if nc -z "$SERVER_HOST" "$SERVER_PORT" 2>/dev/null; then
        echo "[INFO] 服务器已就绪"
        break
    fi
    if [ $i -eq 30 ]; then
        echo "[WARN] 等待服务器超时，继续尝试..."
    fi
    sleep 1
done

echo "[INFO] 启动 SSH Jump Agent..."
echo "========================================"

# 启动 Agent
AGENT_CMD=(
    /opt/ssh_jump/ssh_jump_agent
    -s "$SERVER_HOST"
    -p "$SERVER_PORT"
    -i "$AGENT_ID"
    -n "$AGENT_HOSTNAME"
    -v
)

if [ -n "$AGENT_IP" ]; then
    AGENT_CMD+=(-I "$AGENT_IP")
fi

export SSH_JUMP_AGENT_TOKEN="$AGENT_TOKEN"
exec "${AGENT_CMD[@]}"
