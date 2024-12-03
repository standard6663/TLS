from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP
from functools import partial
import subprocess
import re

def find_nat_port(src_ip, src_port):
    """
    使用 conntrack 查找 NAT 转换后的端口
    """
    try:
        # 运行 conntrack 命令
        result = subprocess.run(["sudo", "conntrack", "-L"],
                                stdout=subprocess.PIPE,
                                text=True)
        if result.returncode != 0:
            raise Exception("Failed to run conntrack")

        # 匹配 NAT 转换信息
        pattern = re.compile(rf"src={src_ip} sport={src_port}.*dport=(\d+)")
        for line in result.stdout.splitlines():
            match = pattern.search(line)
            if match:
                nat_port = int(match.group(1))
                print(f"Found NAT mapping for {src_ip}:{src_port} -> {nat_port}")
                return nat_port

        raise Exception(f"No NAT mapping found for {src_ip}:{src_port}")

    except Exception as e:
        print(f"Error finding NAT port: {e}")
        return None

# 定义回调函数，处理队列中的数据包
def print_and_accept(pkt, adtbl):
    """
    adtbl是共享字典变量：addr:proxy_socket
    """
    data = pkt.get_payload()  # 获取数据包的原始数据
    pkt_ip = IP(data)  # 使用 Scapy 解析 IP 数据包

    # 如果是 TCP 数据包
    if pkt_ip.haslayer(TCP):
        tcp_pkt = pkt_ip[TCP]
        src_ip = pkt_ip[IP].src
        dst_ip = pkt_ip[IP].dst
        src_port = tcp_pkt.sport
        dst_port = tcp_pkt.dport
        seq = tcp_pkt.seq
        ack = tcp_pkt.ack
        
        # 创建 SocItem 实例并打印
        addr = (src_ip, src_port,dst_ip, dst_port)
        if addr not in adtbl:
            nat_port = find_nat_port(src_ip, src_port)
            adtbl[addr] = nat_port  # 更新字典
            print(f"Added NAT mapping: {addr} -> {nat_port}")

        # 打印 NAT 映射表
        print(f"NAT table: {adtbl}")

        adtbl.show()
    # 接受数据包，继续处理
    pkt.accept()

def run(adtbl):
    # 创建 NetfilterQueue 实例
    nfqueue = NetfilterQueue()

    # 绑定队列 0，并设置回调函数
    nfqueue.bind(0, partial(print_and_accept, adtbl = adtbl))

    # 获取文件描述符并创建 Unix 套接字
    s = socket.fromfd(nfqueue.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)

    # 启动事件循环，捕获并处理数据包

    nfqueue.run_socket(s)



