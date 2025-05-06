if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <PROXY_PORT> <MIDDLE_IP> <NETWORK_SEGMENT>"
    exit 1
fi

# 从命令行参数获取配置值
PROXY_PORT=$1
MIDDLE_IP=$2
NETWORK_SEGMENT=$3

echo "Setting up iptables rules for proxy and database forwarding..."
echo "PROXY_PORT: $PROXY_PORT"
echo "MIDDLE_IP: $MIDDLE_IPS"
echo "NETWORK_SEGMENT: $NETWORK_SEGMENT"

# 设置 DNAT 规则（将来自 $NETWORK_SEGMENT 的流量重定向到中间人）
echo "Adding DNAT rule..."
sudo iptables -t nat -A PREROUTING -s "$NETWORK_SEGMENT" -p tcp  -j DNAT --to-destination "$MIDDLE_IPS:$PROXY_PORT"
sudo iptables -t nat -A PREROUTING -s "$NETWORK_SEGMENT" -p udp  -j DNAT --to-destination "$MIDDLE_IPS:$PROXY_PORT"
# 设置 SNAT (MASQUERADE) 规则（确保返回的流量能正确路由）
echo "Adding MASQUERADE rule..."
sudo iptables -t nat -A POSTROUTING -d "$MIDDLE_IPS" -p tcp --dport "$PROXY_PORT" -j MASQUERADE
sudo iptables -t nat -A POSTROUTING -d "$MIDDLE_IPS" -p udp --dport "$PROXY_PORT" -j MASQUERADE
echo "iptables rules applied successfully."