from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP, sniff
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


def record(pkt, adtbl):
    """
    入站流量的回调，使用EBPF隐藏目的IP+iptable流量劫持+scapy获取内容
    """
    ip_bytes = raw(ip_pkt)
    if pkt.haslayer(TCP) and ip_bytes[0] == 73:
        ip_pkt = pkt[IP]
        tcp_pkt = pkt[TCP]
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        src_port = tcp_pkt.sport
        dst_port = tcp_pkt.dport

        prev_src_ip_bytes = ip_bytes[24:28]  # 修改后的源IP
        prev_dst_ip_bytes = ip_bytes[28:32]  # 修改后的目的IP

        prev_dst_ip = '.'.join(map(str, struct.unpack("!BBBB", prev_dst_ip_bytes)))
        print(f"Previous Destination IP: {prev_dst_ip}")

        
        _addr = (src_ip, src_port)
        if _addr not in adtbl:
            nat_port = find_nat_port(src_ip, src_port)
            adtbl[_addr] = (prev_dst_ip, dst_port, nat_port)      #加入adtbl，便于代理模块处理
            print(f"[##]sIP: {src_ip};sPort: {src_port} -> {prev_dst_ip}, {dst_port}")          


def run(adtbl):
    sniff(prn=partial(record, adtbl=adtbl), filter="tcp", store=0, iface="br0")