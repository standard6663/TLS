from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP
from functools import partial
import struct
from scapy.all import raw
import subprocess
import re

def find_nat_port(src_ip, src_port):
    try:
        # 执行conntrack命令
        result = subprocess.run(['sudo', 'conntrack', '-L'], 
                              capture_output=True, 
                              text=True)
        
        # 按行处理输出
        for line in result.stdout.split('\n'):
            if not line.startswith('tcp'):
                continue
                
            # 提取两组完整的地址信息
            pattern = r'src=(\d+\.\d+\.\d+\.\d+).*?dst=(\d+\.\d+\.\d+\.\d+).*?sport=(\d+).*?dport=(\d+).*?src=(\d+\.\d+\.\d+\.\d+).*?dst=(\d+\.\d+\.\d+\.\d+).*?sport=(\d+).*?dport=(\d+)'
            matches = re.search(pattern, line)
            
            if not matches:
                continue
                
            # 提取所有信息
            orig_src_ip = matches.group(1)
            orig_sport = matches.group(3)
            reply_dst_ip = matches.group(6)
            reply_dport = matches.group(8)
            
            # 匹配源IP和源端口
            if orig_src_ip == src_ip and orig_sport == src_port:
                # 检查是否发生NAT转换
                if orig_src_ip != reply_dst_ip:
                    return reply_dport
                else:
                    return orig_sport
                    
        return None
        
    except subprocess.CalledProcessError as e:
        raise f"执行命令失败: {e}"
    except Exception as e:
        raise f"发生错误: {e}"

# 定义回调函数，处理队列中的数据包
def print_and_accept(pkt, adtbl):
    """
    adtbl是共享字典变量：(host.IP, host.port)->target.IP,target.port,mapped port
    """
    #print("[**]subproc in-station packet")
    ip_bytes = pkt.get_payload()  # 获取数据包的原始数据
    print(ip_bytes.hex()+str(len(ip_bytes)))
    pkt_ip = IP(ip_bytes)  # 使用 Scapy 解析 IP 数据包
    #pkt_ip.show()
    # 如果是 TCP 数据包
    if pkt_ip.haslayer(TCP):
        tcp_pkt = pkt_ip[TCP]
        src_ip = pkt_ip[IP].src
        dst_ip = pkt_ip[IP].dst
        src_port = tcp_pkt.sport
        dst_port = tcp_pkt.dport
        seq = tcp_pkt.seq
        ack = tcp_pkt.ack
    # 提取扩展字段，提取真实IP

        prev_dst_ip = dst_ip
        ihl = pkt_ip.ihl  # IP头长度（以32位字为单位）
        ip_header = ip_bytes[:ihl * 4]  # 获取IP头部分字节串
        IP_payload = ip_bytes[ihl * 4:]
        
        len_all = len(ip_bytes)
        # 打印IP头长度
        print(f"IP header length: {ihl * 4}")

        # 打印前 20 字节
        #print("前 20 字节:")
        #print(ip_bytes[:20])

        # 打印 20 到 36 字节
        #print("\n20 到 36 字节:")
        #print(ip_bytes[20:36])


        # 提取扩展字段（修改后的源IP和目的IP）
        if ip_bytes[0] == 73:       #'H'
            prev_src_ip_bytes = ip_bytes[24:28]  # 修改后的源IP
            prev_dst_ip_bytes = ip_bytes[28:32]  # 修改后的目的IP
            
            print(f"Prev Src IP bytes: {prev_src_ip_bytes.hex()}")
            print(f"Prev Dst IP bytes: {prev_dst_ip_bytes.hex()}")
            
            # 解析IP地址
            if prev_src_ip_bytes and prev_dst_ip_bytes:
                prev_src_ip = '.'.join(map(str, struct.unpack("!BBBB", prev_src_ip_bytes)))
                prev_dst_ip = '.'.join(map(str, struct.unpack("!BBBB", prev_dst_ip_bytes)))
                print(f"Previous Source IP: {prev_src_ip}, Previous Destination IP: {prev_dst_ip}")
            else:
                pass
                print("No valid source or destination IP bytes extracted.")
            len_all -= 16
        len_str = struct.pack("!H", len_all)        #2 bytes
        all_ip = ip_bytes[0:20] + IP_payload
        all_ip = b'E'+all_ip[1:2]+len_str+all_ip[4:]        #修改报头长度
        
        pk2_2 = IP(all_ip)
        # 去除掉可选字节12字节
        # 删除 12 字节时间戳选项并重新构建数据包
        del pk2_2[TCP].chksum
        del pk2_2[IP].chksum
        #pk2_2.show()
        pk3_3 = pk2_2.__class__(bytes(pk2_2))
        print("this is print and accept")
        #pk3_3.show()
        # 更新数据包负载
        pkt.set_payload(raw(pk3_3))  # 设置新的数据包负载

        addr = (src_ip, src_port)
        if addr not in adtbl:
            nat_port = find_nat_port(src_ip, src_port)
            adtbl[addr] = (prev_dst_ip, dst_port, nat_port)
            print(f"sIP: {src_ip};sPort: {src_port} -> {prev_dst_ip}, {nat_port}")          
    # 接受数据包，继续处理
    pkt.accept()


def change(pkt,adtbl):
    """
    adtbl是共享字典变量：(host.IP, host.port)->target.IP,target.port,mapped port
    """
    print("[**]subproc ot-station packet")
    ip_bytes = pkt.get_payload()  # 获取数据包的原始数据
    print(ip_bytes.hex()+str(len(ip_bytes)))
    pkt_ip = IP(ip_bytes)  # 使用 Scapy 解析 IP 数据包
    #pkt_ip.show()
    # 如果是 TCP 数据包
    if pkt_ip.haslayer(TCP):
        tcp_pkt = pkt_ip[TCP]
        hIP = pkt_ip[IP].dst
        h_port = tcp_pkt[TCP].dport
        _addr = (hIP, h_port)
        rIP,rPort,_ = adtbl[_addr]
        pkt_ip[IP].src = rIP
        #tcp_pkt[TCP].sport = rPort
        pk3_3 = pkt_ip.__class__(bytes(pkt_ip))
        print("this is change")
        pk3_3.show()
        # 更新数据包负载
        pkt.set_payload(raw(pk3_3))  # 设置新的数据包负载

    pkt.accept()


def run(adtbl):
    # 创建 NetfilterQueue 实例
    nfqueue = NetfilterQueue()  
    # 绑定队列 0，并设置回调函数
    nfqueue.bind(0, partial(print_and_accept, adtbl = adtbl))   
    # 获取文件描述符并创建 Unix 套接字
    s = socket.fromfd(nfqueue.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)
    nfqueue.run_socket(s)
    

def run1(adtbl):
    nfqueue1 = NetfilterQueue()
    nfqueue1.bind(1, partial(change, adtbl = adtbl))
    s1 = socket.fromfd(nfqueue1.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)
    # 启动事件循环，捕获并处理数据包
    nfqueue1.run_socket(s1)


