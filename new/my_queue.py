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

used_ports = set()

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
def find_nat_port():
    """
    尝试找到本机可用的最小端口，同时维护已使用端口表。
    :return: 本机可用的最小端口。
    """
    global used_ports  # 使用全局变量来维护已分配端口

    for local_port in range(1024, 65536):  # 遍历用户端口范围
        # 检查端口是否已经在 used_ports 中
        if local_port in used_ports:
            # 如果端口在 used_ports 中，跳过
            #print(f"端口 {local_port} 已在 used_ports 中，跳过。")
            continue

        try:
            # 创建 socket
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                # 尝试绑定到本地指定端口
                s.bind(("", local_port))
                #print(f"本地端口 {local_port} 可用。")
                used_ports.add(local_port)  # 将找到的端口添加到 used_ports
                return local_port
        except OSError:
            # 如果绑定失败，尝试下一个端口
            continue

    print("未能找到可用的端口。")
    return None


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
            nat_port = find_nat_port()
            adtbl[_addr] = (dst_ip, dst_port, nat_port)
            key = get_key(src_ip, src_port)
            value = get_value(dst_ip, dst_port)
            # 更新 Map
            map_fd[key] = value        #有问题
            #print("[*] key changed..",(src_ip, src_port))
            #print(f"[*]透明代理流量劫持  原主机{src_ip}:{src_port}请求远端{dst_ip}:{dst_port}")
            if dst_port == 443:
                log_content = []
                log_content.append(f"源IP：{src_ip}")
                log_content.append(f"源端口：{src_port}")
                log_content.append(f"目的IP：{dst_ip}")
                log_content.append(f"目的端口：{dst_port}")
                log_content.append(f"时间窗口：{tcp_pkt.window}")
                log_content.append(f"协议类型：TCP")
                log_content.append(f"[*]透明代理流量劫持  [客户端]{src_ip}:{src_port}请求 [远端服务器]{dst_ip}:{dst_port}")
                log_content.append(f"劫持结果: [客户端]{src_ip}:{src_port}->[透明代理]192.168.4.1:443---[代理]192.168.0.112:{nat_port}->{dst_ip}:{dst_port}")
                log_content.append(f"服务端回复流量:[远端服务器]{dst_ip}:{dst_port}->[代理]192.168.0.112:{nat_port}")
                log_content.append(f"回复劫持结果:[透明代理]192.168.0.112:{nat_port}->[客户端]{src_ip}:{src_port}===>[远端服务器]{dst_ip}:{dst_port}->[客户端]{src_ip}:{src_port}")
                with open("../syslog/modifyip.log", "a") as log_file:
                    for line in log_content:
                        log_file.write(line + "\n")
                    log_file.write("TCP 包信息:\n")
                    log_file.write(tcp_pkt.show(dump=True))
                    log_file.write("----------------\n")

filter_rule = "tcp and src net 192.168.4.0/24"

def run(adtbl):
    sniff(prn=partial(record, adtbl=adtbl), filter=filter_rule, store=0, iface="br0")
    # bpf_prog.remove_xdp("br0")
    # print("[*] ebpf already unloaded!")

if __name__ == "__main__":
    print("this is a test")
