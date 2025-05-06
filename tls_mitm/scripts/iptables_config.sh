#!/bin/bash

# 检查是否传递了必要的参数
if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <INSIDE_IP> <EXTERNAL_IP> <NET_BRIDGE> <EXTERNAL_NIC>"
    exit 1
fi

# 从命令行参数获取配置值
INSIDE_IP=$1
EXTERNAL_IP=$2
NET_BRIDGE=$3
EXTERNAL_NIC=$4

echo "Executing iptables commands with the following parameters:"
echo "INSIDE_IP: $INSIDE_IP"
echo "EXTERNAL_IP: $EXTERNAL_IP"
echo "NET_BRIDGE: $NET_BRIDGE"
echo "EXTERNAL_NIC: $EXTERNAL_NIC"

# 执行 iptables 配置
echo "Applying POSTROUTING rule..."
sudo iptables -t nat -A POSTROUTING -o $EXTERNAL_NIC -j MASQUERADE

echo "Applying FORWARD rules..."
sudo iptables -A FORWARD -i $NET_BRIDGE -o $EXTERNAL_NIC -j ACCEPT
sudo iptables -A FORWARD -i $EXTERNAL_NIC -o $NET_BRIDGE -j ACCEPT

echo "iptables rules applied successfully."


#sudo iptables -t nat -A PREROUTING -s 192.168.4.0/24 -p tcp -j DNAT --to-destination 192.168.0.100:7891
#sudo iptables -t nat -A POSTROUTING -d 192.168.0.100 -p tcp --dport 7891 -j MASQUERADE