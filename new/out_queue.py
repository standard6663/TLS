from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP,ICMP
from functools import partial
import struct
from scapy.all import raw


"""
def change(pkt, adtbl):
    # 
    # adtbl是共享字典变量：(host.IP, host.port)->target.IP,target.port,mapped port
    # 
    ip_bytes = pkt.get_payload()  # 获取数据包的原始数据
    pkt_ip = IP(ip_bytes)  # 使用 Scapy 解析 IP 数据包
    if pkt_ip.haslayer(TCP):
        tcp_pkt = pkt_ip[TCP]
        h_port = tcp_pkt.dport
        h_IP = pkt_ip[IP].dst
        _addr = (h_IP, h_port)
        if _addr in adtbl:
            #print("[*]host-side out one acc-pkt")
            #print(adtbl)
            t_IP, t_port, _ = adtbl[_addr]
            pkt_ip[IP].src = t_IP


            del pkt_ip[IP].chksum
            del pkt_ip[TCP].chksum
            pk3_3 = pkt_ip.__class__(bytes(pkt_ip))
            # 更新数据包负载
            pkt.set_payload(raw(pk3_3))  # 设置新的数据包负载
    pkt.accept()
"""

"""
def run1(adtbl):
    # 创建 NetfilterQueue 实例
    nfqueue = NetfilterQueue()
    #nfqueue.set_config(nfqueue.NFQNL_CFG_GSO, 0)  # 禁用GSO
    # 绑定队列 1，并设置回调函数
    nfqueue.bind(1, partial(change, adtbl=adtbl))

    # 获取文件描述符并创建 Unix 套接字
    s = socket.fromfd(nfqueue.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)

    # 启动事件循环，捕获并处理数据包

    nfqueue.run_socket(s)
"""