#!/bin/bash

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <PROXY_PORT> <MIDDLE_IP> <NETWORK_SEGMENT>"
    exit 1
fi

# 从命令行参数获取配置值
PROXY_PORT=$1
MIDDLE_IP=$2
NETWORK_SEGMENT=$3

echo "Cleaning up iptables rules for proxy and database forwarding..."
echo "PROXY_PORT: $PROXY_PORT"
echo "MIDDLE_IP: $MIDDLE_IP"
echo "NETWORK_SEGMENT: $NETWORK_SEGMENT"

# 删除 DNAT 规则（TCP）
echo "Removing TCP DNAT rule..."
sudo iptables -t nat -D PREROUTING -s "$NETWORK_SEGMENT" -p tcp -j DNAT --to-destination "$MIDDLE_IP:$PROXY_PORT" 2>/dev/null || echo "TCP DNAT rule not found (already removed?)"

# 删除 DNAT 规则（UDP）
echo "Removing UDP DNAT rule..."
sudo iptables -t nat -D PREROUTING -s "$NETWORK_SEGMENT" -p udp -j DNAT --to-destination "$MIDDLE_IP:$PROXY_PORT" 2>/dev/null || echo "UDP DNAT rule not found (already removed?)"

# 删除 MASQUERADE 规则（TCP）
echo "Removing TCP MASQUERADE rule..."
sudo iptables -t nat -D POSTROUTING -d "$MIDDLE_IP" -p tcp --dport "$PROXY_PORT" -j MASQUERADE 2>/dev/null || echo "TCP MASQUERADE rule not found (already removed?)"

# 删除 MASQUERADE 规则（UDP）
echo "Removing UDP MASQUERADE rule..."
sudo iptables -t nat -D POSTROUTING -d "$MIDDLE_IP" -p udp --dport "$PROXY_PORT" -j MASQUERADE 2>/dev/null || echo "UDP MASQUERADE rule not found (already removed?)"

echo "iptables rules cleanup completed."