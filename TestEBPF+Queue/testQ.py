from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP,ICMP
from functools import partial
import struct
from scapy.all import raw
import subprocess
import re
def change(pkt):
    """
    adtbl是共享字典变量：(host.IP, host.port)->target.IP,target.port,mapped port
    """
    print("[**]subproc ot-station packet")
    ip_bytes = pkt.get_payload()  # 获取数据包的原始数据
    #print(ip_bytes.hex()+" "+str(len(ip_bytes)))
    pkt_ip = IP(ip_bytes)  # 使用 Scapy 解析 IP 数据包
    #pkt_ip.show()
    # 如果是 TCP 数据包
    if pkt_ip.haslayer(TCP):
        
        pkt_ip[IP].src = "8.8.8.8"
        # pkt_ip[TCP].window=32120
        del pkt_ip[IP].chksum
        del pkt_ip[TCP].chksum
        pk3_3 = pkt_ip.__class__(bytes(pkt_ip))
        pk3_3.show()
        # 更新数据包负载
        pkt.set_payload(raw(pk3_3))  # 设置新的数据包负载

    pkt.accept()

def run1():
    # 创建 NetfilterQueue 实例
    nfqueue = NetfilterQueue()

    # 绑定队列 0，并设置回调函数
    nfqueue.bind(1, change)

    # 获取文件描述符并创建 Unix 套接字
    s = socket.fromfd(nfqueue.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)

    # 启动事件循环，捕获并处理数据包

    nfqueue.run_socket(s)


if __name__=="__main__":
    run1()