from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP, sniff
from functools import partial
import struct
import signal
from scapy.all import raw
import subprocess
import re
from bcc import BPF
import pyroute2
from ctypes import Structure, c_uint32, c_uint16,memmove, sizeof,create_string_buffer

fpath = "tc_egress.c"

class key_t(Structure):
    _fields_ = [
        ("src_ip", c_uint32),    # __be32 src_ip
        ("src_port", c_uint16)   # __be16 src_port
    ]

class value_t(Structure):
    _fields_ = [
        ("dst_ip", c_uint32),    # __be32 src_ip
        ("dst_port", c_uint16)   # __be16 src_port
    ]

def load_and_attach_bpf():
    with open(fpath, 'rb') as f:
        bpf_txt = f.read()
    # Compile and load eBPF program
    b = BPF(text=bpf_txt)
    fn = b.load_func("tc_modify_dst_ip", BPF.SCHED_CLS)
    # 获取 Map 文件描述符
    ip_map = b["ip_map"]

    ipr = pyroute2.IPRoute()
    device = "br0"  # Replace with your device name
    idx = ipr.link_lookup(ifname=device)[0]

    # Ensure the device is up
    ipr.link('set', index=idx, state='up')

    # Add clsact qdisc if not already added
    try:
        ipr.tc("add", "clsact", idx)
    except Exception as e:
        print(f"clsact qdisc already exists on {device}: {e}")

    # Attach BPF program to qdisc
    ipr.tc("add-filter", "bpf", idx, ":1", fd=fn.fd, name=fn.name,
           parent="ffff:fff3", classid=1, direct_action=True)

    # Print message to indicate successful attachment
    print(f"Attached BPF program to {device} on egress")
    return ip_map

map_fd = load_and_attach_bpf()

def get_key(target_ip, target_port):
    key_bytes = struct.pack('!4sH', socket.inet_aton(target_ip), target_port)
    buf = create_string_buffer(key_bytes+b'\x00')
    key = key_t.from_buffer_copy(buf)
    return key

def get_value(source_ip, source_port):
    value_bytes = struct.pack('!4sH', socket.inet_aton(source_ip), source_port)
    buf = create_string_buffer(value_bytes+b'\x00')
    value = value_t.from_buffer_copy(buf)

    return value

# # 定义一个全局变量来控制循环
# running = True

# 信号处理函数
"""
def signal_handler(sig, frame):
    global running
    print("[*]Stopping the sniffing...")
    running = False  # 设置标志以退出 sniff 循环
"""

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
    ip_bytes = raw(pkt[IP])
    
    if pkt.haslayer(TCP):
        #print("[*]host-side in one ext-pkt")
        #pkt.show()
        tcp_pkt = pkt[TCP]
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        src_port = tcp_pkt.sport
        dst_port = tcp_pkt.dport
        _addr = (src_ip, src_port)
        if _addr not in adtbl:
            nat_port = find_nat_port(src_ip, src_port)
            adtbl[_addr] = (dst_ip, dst_port, nat_port)
            key = get_key(src_ip, src_port)
            value = get_value(dst_ip, dst_port)
            # 更新 Map
            map_fd[key] = value        #有问题
            print("[*] key changed..",(src_ip, src_port))        


filter_rule = "tcp and src net 192.168.4.0/24"

def run(adtbl):
    sniff(prn=partial(record, adtbl=adtbl), filter=filter_rule, store=0, iface="br0")
    # bpf_prog.remove_xdp("br0")
    # print("[*] ebpf already unloaded!")

if __name__ == "__main__":
    print("this is a test")