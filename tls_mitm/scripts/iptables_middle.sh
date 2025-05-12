#!/bin/bash

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <PROXY_PORT> <MIDDLE_IP> <NETWORK_SEGMENT>"
    exit 1
fi

PROXY_PORT=$1
MIDDLE_IP=$2  # 修复: 去掉多余的S
NETWORK_SEGMENT=$3

echo "设置iptables规则..."
echo "PROXY_PORT: $PROXY_PORT"
echo "MIDDLE_IP: $MIDDLE_IP"
echo "NETWORK_SEGMENT: $NETWORK_SEGMENT"


# 设置DNAT规则
echo "添加DNAT规则..."
sudo iptables -t nat -I PREROUTING -s "$NETWORK_SEGMENT" -p tcp -j DNAT --to-destination "$MIDDLE_IP:$PROXY_PORT"


# 设置MASQUERADE规则
echo "添加MASQUERADE规则..."
sudo iptables -t nat -I POSTROUTING -d "$MIDDLE_IP" -p tcp --dport "$PROXY_PORT" -j MASQUERADE


echo "iptables规则设置完成"