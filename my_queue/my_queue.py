from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP
from functools import partial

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
            adtbl[addr] = None          #？？？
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



