from multiprocessing import Process, Manager, Queue
from threading import Thread
from queue import Queue as qu  #线程间队列
from my_queue import run
from my_socket import *
from TLS_prep import *
from TLSv2 import SSL_v2_HandshakeStateMachine
import time
import ssl
"""
my_accept

my_send
my_recv
addr_table, soc_table, 
send2Host_queue, protocol_state_queue, 
send_AppData_Queue, recv_Appdata_queue,cmd_queue
"""

addr_table, soc_table, send2Host_queue, protocol_state_queue, send_AppData_Queue, recv_Appdata_queue,cmd_queue = init_data_structure()

def my_accept():
    """
    EXPORT
    <thread>
    包装sock.accept
    为了不处理TCP连接，需要透明代理打开自己的443端口
	然后所有的入站包地址 被视为  源 IP：port；my_ip: 443
	查AddrTable表， 找到对应的源 IP：port， 返回地址四元组成为连接的令牌
    addr_table: (host.IP, host.port) -> mapped port
    soc_table: (host.IP, host.port) -> host-side-socket, statemachine
    
    简单来说，就是所有主进程的ADDR都是两元组，
    代理模块子进程内部使用四元组，和主进程通信使用两元组
    """
    print("[##]accept starts")
    while(1):
        socc, addr = sock.accept()
        _addr = (addr[0], addr[1])
        print("[**]one socket",_addr)
        #if _addr not in addr_table:
        soc_table[_addr] = [socc, None]
        t = Thread(target=real_host_proxy, args=(_addr,))
        t.start()           #没有 join，有待商榷

def my_recv(ADDR):
    """
    EXPORT
    """
    try:
        payload = soc_table[ADDR][0].recv(4096)
    except ConnectionResetError:
        print(f"[**] the socket{ADDR} is over")
        del addr_table[ADDR]        #释放字典项
        return -1
    return payload

def my_send(q):
    """
    <thread>
    不断从队列中取出数据， 发送给对应的socket
    task_done: 配对用于.join()， 表明队列中的任务已经完成,当全部完成解除阻塞
    """
    print("[*]send thread start")
    
    while True:
        ADDR, payload = q.get()
        soc_table[ADDR][0].send(payload)


cmd_queue_dict = {}

"""
cmd_queue : (ADDR,_cmd) ADDR是两元组
cmd_queue_dict ADDR -> c_qu ADDR是两元组
c_qu用于各个端口对应的子进程收取主进程命令

"""
def after_TLS(ADDR):
    #查找NAT映射表
    c_qu = Queue()      #子进程和主进程共享队列
    cmd_queue_dict[ADDR] = c_qu
    #查addr_table拿真实远程地址
    print("[****] after tls starts", ADDR)
    r_IP,r_port,port = addr_table[ADDR]
    _addr = (ADDR[0],ADDR[1],r_IP,r_port)       #变成四元组
    #new_proxy_proc(_addr, port,c_qu, send_AppData_Queue, recv_Appdata_queue)
    subproc = Process(target=new_proxy_proc, args=(_addr, port, c_qu, recv_Appdata_queue))
    #启动子进程，并将子进程的cmd_queue和send_AppData_Queue, recv_Appdata_queue传给子进程
    subproc.start()
    cmd_queue.put((ADDR,"start",None))
    
def dispatch_commands():
    """
    <thread>
    监听命令队列，并执行相应的操作
    """
    while True:
        ADDR, cmd, _ = cmd_queue.get(block=True)
        cmd_queue_dict[ADDR].put((cmd, _))    


def real_host_proxy(ADDR):
    """
    <thread>
    每个ADDR绑定一个线程，该线程负责所有的处理
    ADDR是hostIP两元组
    """
    print("[***]real-host-proxy starts")
    while True:
        payload = my_recv(ADDR)     #监听tcp 载荷
        if payload == -1:
            soc_table[ADDR][0].close()
            del soc_table[ADDR][1]
            del soc_table[ADDR]
            #还有后续，处理客户端的连接断开后还要断开远程
            break
        #分析payload
        ver = is_TLS(payload)
        if ver != -1:
            print("[##]in tls session",ver)
            if soc_table[ADDR][1] is None:      # 不存在状态机
                if ver == 2:
                    smch = SSL_v2_HandshakeStateMachine(ADDR,send2Host_queue)    #绑定发送队列
            else:
                smch = soc_table[ADDR][1]
            RET = smch.handle_data(payload)     #修改parse_data, ret of handle，增加消息发送，增加证书管理
            if RET == 'IN_HANDSHAKE':
                pass
            elif RET == 'HANDSHAKE_SUCCESS':
                after_TLS(ADDR)     #打开代理模块
            elif RET == 'END':
                pass         #发生错误或者alert或者连接断开，未知
            else:
                for ret in RET:
                    if ret:
                        send_AppData_Queue.put((ADDR, ret))
            soc_table[ADDR][1] = smch
                     

"""
external-side-proxy
"""
def listen(ADDR, socc, recv_Appdata_queue):
    """
    <in-thread>
    ADDR是四元组
    接收消息，放入recv_Appdata_queue
    """
    while True:
        recv = socc.recv(4096)
        recv_Appdata_queue.put((ADDR,recv))

def start(ADDR,port):
    """
    ADDR是四元组
    """
    # 创建套接字
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.bind(('192.168.0.112',port))
    ssl_socket = ssl.wrap_socket(client_socket)  # 为套接字启用 HTTPS
    #local_port = ssl_socket.getsockname()[1]  # 获取自动分配的本地端口
    #不对！不是自动分配，而是根据NAT分配结果开进程
    try:
        # 与r_IP:Port建立连接
        ssl_socket.connect((ADDR[2], ADDR[3]))
    except:
        # 连接失败，返回错误信息
        return None
    return ssl_socket


def new_proxy_proc(addr, port, cmd_queue, recv_Appdata_queue):
    """
    每个远程连接一个cmd_queue，为共享变量
    主循环从cmd_queue中获取命令，并执行相应的操作
    addr: 真实连接的四元组
    port: 映射的端口
    """
    soc_proc = None
    while cmd_queue.empty() is False:
        cmd = cmd_queue.get()
        if cmd[0] == "start" and soc_proc is None:
            soc_proc = start(addr,port)
            if soc_proc is None:
                raise Exception("连接失败")
            #创建子线程
            t = Thread(target=listen, args=(addr,soc_proc,recv_Appdata_queue))
            t.start()
        elif cmd[0] == "send":
            soc_proc.send(cmd[1])
            # 处理发送AppData的命令
            pass
        else:
            # 处理其他命令
            pass


def dispatch_forward():
    """
    <thread>
    """
    while send_AppData_Queue.empty() is False:
        ADDR, appdata = send_AppData_Queue.get()
        cmd_queue.put(("send", ADDR,appdata))

#
def dispatch_inside(recv_Appdata_Queue):
    """
    <thread>
    """
    while True:
        ADDR, appdata = recv_Appdata_Queue.get()
        # 处理接收到的AppData
        _addr = (ADDR[0],ADDR[1])
        smch = soc_table[_addr][1]
        smch.send_data(appdata)
        soc_table[_addr][1] = smch


if __name__ == '__main__':
    sock.listen(10)
    queue_process = Process(target=run, args=(addr_table,))      #打开队列监听

    queue_process.start()

    accept_thread = Thread(target=my_accept)
    accept_thread.start()
    sendingthread = Thread(target=my_send, args=(send2Host_queue,))
    sendingthread.start()
    print("[##]host-proxy proc starts")
    dispatch_commands_thread = Thread(target=dispatch_commands)
    dispatch_commands_thread.start()
    dispatch_forward_thread = Thread(target=dispatch_forward)
    dispatch_forward_thread.start()
    dispatch_inside_thread = Thread(target=dispatch_inside, args=(recv_Appdata_queue,))
    dispatch_inside_thread.start()


    queue_process.join()
    accept_thread.join()
    sendingthread.join()
    sock.close()