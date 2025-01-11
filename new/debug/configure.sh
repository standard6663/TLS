#!/bin/bash

# 确保脚本以root权限运行
if [ "$EUID" -ne 0 ]; then
    echo "请使用root权限运行此脚本"
    exit 1
fi

# 执行iptables命令
sudo iptables -t nat -A POSTROUTING -o enp10s0 -j MASQUERADE
sudo iptables -A FORWARD -i br0 -o enp10s0 -j ACCEPT
sudo iptables -A FORWARD -i enp10s0 -o br0 -j ACCEPT

## sudo iptables -t nat -A PREROUTING -p tcp -j DNAT --to-destination 192.168.4.1

echo "iptables规则已成功设置"