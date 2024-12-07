from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP
from functools import partial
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
                    return f"发生NAT转换: {orig_src_ip}:{orig_sport} -> {reply_dst_ip}:{reply_dport}"
                else:
                    return f"未发生NAT转换: {orig_src_ip}:{orig_sport}"
                    
        return "未找到匹配的连接"
        
    except subprocess.CalledProcessError as e:
        return f"执行命令失败: {e}"
    except Exception as e:
        return f"发生错误: {e}"

# 定义回调函数，处理队列中的数据包
def print_and_accept(pkt, adtbl):
    """
    adtbl是共享字典变量：addr:(target.IP, target.port, mapped_port)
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

        
        # 创建 SocItem 实例并打印
        addr = (src_ip, src_port)
        if addr not in adtbl:
            nat_port = find_nat_port(src_ip, src_port)
            adtbl[addr] = (dst_ip, dst_port, nat_port)  # 更新字典
            print(f"Added NAT mapping: {addr} -> {nat_port}")

        # 打印 NAT 映射表
        print(f"NAT table: {adtbl}")

        adtbl.show()
    # 接受数据包，继续处理
    pkt.accept()

def change(pkt, adtbl):
    """
    离开透明代理发往代理
    修改原IP为真实
    """
    src_ip = pkt_ip[IP].src
    dst_ip = pkt_ip[IP].dst
    src_port = tcp_pkt.sport
    dst_port = tcp_pkt.dport
    _addr = (dst_ip, dst_port)
    try:
        targetIP,targetPort,_ = addr_table[_addr]
        pkt_ip[IP].dst=targetIP
        tcp_pkt.dport=targetPort

        del pkt_ip[IP].chksum
        del tcp_pkt.chksum

        pkt_ip = IP(bytes(pkt_ip))  # 重新构建数据包，计算新的校验和
        tcp_pkt = pkt_ip[TCP]

        # 将修改后的数据包转换回字节并更新
        modified_payload = bytes(pkt_ip)







def run(adtbl):
    # 创建 NetfilterQueue 实例
    nfqueue = NetfilterQueue()
    nfqueue2 = NetfilterQueue()
    # 绑定队列 0，并设置回调函数
    nfqueue.bind(0, partial(print_and_accept, adtbl = adtbl))
    nfqueue2.bind(1, partial(change, adtbl = adtbl))
    # 获取文件描述符并创建 Unix 套接字
    s = socket.fromfd(nfqueue.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)

    # 启动事件循环，捕获并处理数据包

    nfqueue.run_socket(s)



