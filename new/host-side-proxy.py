from multiprocessing import Process, Manager, Queue
from threading import Thread, Lock
from queue import Queue as qu  #线程间队列
from my_queue import run
from my_socket import *
from TLS_prep import *
from TLSv2 import SSL_v2_HandshakeStateMachine
import time
import ssl
import signal
"""
my_accept

my_send
my_recv
addr_table, soc_table, 
send2Host_queue, protocol_state_queue, 
send_AppData_Queue, recv_Appdata_queue,cmd_queue
"""

addr_table, soc_table, send2Host_queue, protocol_state_queue, send_AppData_Queue, recv_Appdata_queue,cmd_queue = init_data_structure()

start_time = time.time()

def exit_handler(signal, frame):
    global sock
    sock.close()

# 设置信号处理器
signal.signal(signal.SIGTERM, exit_handler)
signal.signal(signal.SIGINT, exit_handler)

def gettime():
    current = time.time()
    return current - start_time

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
    except KeyError:
        return None
    except ConnectionResetError:
        print(f"[**] the socket{ADDR} is over")
        del addr_table[ADDR]        #释放字典项
        soc_table[ADDR][0].close()
        del soc_table[ADDR][1]
        del soc_table[ADDR]
        return -1
    if payload != b'':
        return payload          #[DEBUG] 2024.1.5
    else:
        return -1

def my_send(q):
    """
    <thread>
    不断从队列中取出数据， 发送给对应的socket
    task_done: 配对用于.join()， 表明队列中的任务已经完成,当全部完成解除阻塞
    """
    print("[*]send thread start")
    
    while True:
        ADDR, payload = q.get()
        try:
            soc_table[ADDR][0].send(payload)
        except KeyError:
            pass
        except BrokenPipeError:
            soc_table[ADDR][0].close()
            del soc_table[ADDR][1]
            del soc_table[ADDR]
            #向cmd_queue发送消息，指示该subproc终止
            with lock:
                if ADDR in cmd_queue_dict:
                    cmd_queue_dict[ADDR].put(("END" ,0))


cmd_queue_dict = {}
lock = Lock()
"""
cmd_queue : (ADDR,_cmd) ADDR是两元组
cmd_queue_dict ADDR -> c_qu ADDR是两元组
c_qu用于各个端口对应的子进程收取主进程命令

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


def after_TLS(ADDR, sni):
    #查找NAT映射表
    global cmd_queue_dict
    c_qu = Queue()      #子进程和主进程共享队列
    with lock:
        cmd_queue_dict[ADDR] = c_qu
    #查addr_table拿真实远程地址
    print("[****] after tls starts", ADDR)
    r_IP,r_port,n_port = addr_table[ADDR]
    _addr = (ADDR[0],ADDR[1],r_IP,r_port)       #变成四元组
    if n_port is None:
        n_port = find_nat_port()
        addr_table[ADDR] = (r_IP,r_port,n_port)

    subproc = Process(target=new_proxy_proc, args=(_addr, sni, n_port, c_qu, recv_Appdata_queue))
    #启动子进程，并将子进程的cmd_queue和send_AppData_Queue, recv_Appdata_queue传给子进程
    subproc.start()
    with lock:
        cmd_queue_dict[ADDR].put(("start",None))
    
# def dispatch_commands():
#     """
#     <thread>
#     监听命令队列，并执行相应的操作
#     """
#     print("[+]command dispatcher starts")
#     while True:
#         ADDR, cmd, _ = cmd_queue.get(block=True)
#         with lock:
#             cmd_queue_dict[ADDR].put((cmd, _))    


def real_host_proxy(ADDR):
    """
    <thread>
    每个ADDR绑定一个线程，该线程负责所有的处理
    ADDR是hostIP两元组
    """
    print("[***]real-host-proxy starts")
    while True:
        payload = my_recv(ADDR)     #监听tcp 载荷
        # timestamp one
        time_1 = gettime()
        if payload is not None and payload != -1:
            ver = is_TLS(payload)       #分析payload，目前需要实现一些不满足要求的流量的放行
            if ver != -1:
                print("[##]in tls session",ver)
                if soc_table[ADDR][1] is None:      # 不存在状态机
                    if ver == 2:
                        smch = SSL_v2_HandshakeStateMachine(ADDR,send2Host_queue)    #绑定发送队列
                else:
                    smch = soc_table[ADDR][1]
                RET,_ = smch.handle_data(payload)     #修改parse_data, ret of handle，增加消息发送，增加证书管理
                # timestamp two
                #time_2 = gettime()
                if RET == 'IN_HANDSHAKE':
                    after_TLS(ADDR, _)     #打开代理模块,a more adventurous way
                elif RET == 'HANDSHAKE_SUCCESS':
                    pass
                elif RET == "FRAGMENTED":
                    print("[*] a fragment detected")
                elif RET == 'END':
                    pass         #发生错误或者alert或者连接断开，未知
                else:
                    for ret in RET:
                        if ret:
                            send_AppData_Queue.put((ADDR, ret, time_1))
                soc_table[ADDR][1] = smch
            else:
                if soc_table[ADDR][1] is not None:
                    print(f"[$$$] tls fragment: {ADDR}\n")
                    smch = soc_table[ADDR][1]
                    RET,_ = smch.handle_fragment(payload)
                    if RET == 'IN_REASSEMBLE':
                        if _ == -1:
                            print("[@!] failed reassemble", ADDR)
                    elif RET == 'ERROR':
                        print(f"[X] unexpected fragment")
                    else:
                        for ret in RET:
                            if ret:
                                send_AppData_Queue.put((ADDR, ret, None))
                soc_table[ADDR][1] = smch
        else:           #socket终结
            try:
                soc_table[ADDR][0].close()
                del soc_table[ADDR][1]
                del soc_table[ADDR]
                #向cmd_queue发送消息，指示该subproc终止
            except AttributeError:
                del soc_table[ADDR][1]
                del soc_table[ADDR]
            except KeyError:
                pass
            finally:
                with lock:
                    if ADDR in cmd_queue_dict:
                        cmd_queue_dict[ADDR].put(("END" ,0))
                break
        
                     

"""
external-side-proxy
"""
def listen(ADDR, socc, recv_Appdata_queue):
    """
    <in-thread>
    ADDR是四元组
    接收消息，放入recv_Appdata_queue
    """
    flag_subp = True
    while flag_subp:
        try:
            recv = socc.recv(4096)
            if recv != b'':
                recv_Appdata_queue.put((ADDR,recv))
            else:
                pass #该进程该结束了
        except OSError:
            print("[+]connection halted by process principal")
            # need to be added into a deletion and tell the client
            flag_subp = False

def p_start(ADDR,sni,port):
    """
    ADDR是四元组
    """
    # 创建套接字
    # 创建一个普通的 TCP socket
    _,__,rIP,rPort = ADDR
    print("[+] new proxy process:", rIP,rPort,sni)
    # 创建一个客户端 SSL 上下文，禁用所有证书验证
    s_context = ssl.create_default_context()
    s_context.check_hostname = False
    s_context.verify_mode = ssl.CERT_NONE
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # 将 SSL 上下文绑定到 socket 上
    ssl_sock = s_context.wrap_socket(client_socket)
    try:
        # 连接到远程服务器
        ssl_sock.connect((rIP, rPort))
        print("[++] connection success: ",(rIP, rPort))
    except Exception as e:
        # 连接失败，返回错误信息
        print("[X]unable to connect", e)
        return None
    return ssl_sock


def new_proxy_proc(addr, sni, port, cmd_queue, recv_Appdata_queue):
    """
    每个远程连接一个cmd_queue，为共享变量
    主循环从cmd_queue中获取命令，并执行相应的操作
    addr: 真实连接的四元组
    port: 映射的端口
    """
    soc_proc = None
    while True:
        cmd = cmd_queue.get()
        if cmd[0] == "start" and soc_proc is None:
            soc_proc = p_start(addr,sni,port)
            if soc_proc is None:
                break
            #创建子线程
            t = Thread(target=listen, args=(addr,soc_proc,recv_Appdata_queue))
            t.start()
        elif cmd[0] == "send":
            print("[+!] sending...")
            try:
                soc_proc.sendall(cmd[1])
            except Exception as e:
                exception_name = type(e).__name__
                print(f"[+X]{addr}ssl error", exception_name)
            # 处理发送AppData的命令
        elif cmd[0] == "END":
            print("[+!] end of a connection...")
            soc_proc.close()
            break
        else:
            # 处理其他命令
            pass


def dispatch_forward():
    """
    <thread>
    """
    while True:
        ADDR, appdata, timeleak = send_AppData_Queue.get()
        #timestamp three
        with lock:
            cmd_queue_dict[ADDR].put(("send",appdata))
        time3 = gettime()
        if timeleak is not None:
            with open("../syslog/delay.log", "a") as log_file:
                src_ip, src_port = ADDR
                line = f"[客户端]{src_ip}:{src_port}流量 转发时延：{time3-timeleak}"
                log_file.write(line + "\n")
        

#
def dispatch_inside(recv_Appdata_Queue):
    """
    <thread>
    """
    while True:
        ADDR, appdata = recv_Appdata_Queue.get()
        # 处理接收到的AppData
        _addr = (ADDR[0],ADDR[1])
        try:
            smch = soc_table[_addr][1]
            #print("[+++]send back the return data to ", _addr)
            smch.send_data(appdata)
            soc_table[_addr][1] = smch
        except KeyError:
            print("[X] unable to dispatch inside, maybe client closed the connection")
            pass


if __name__ == '__main__':
    sock.listen(10)
    queue_process = Process(target=run, args=(addr_table,))      #打开队列监听

    queue_process.start()

    accept_thread = Thread(target=my_accept)
    accept_thread.start()
    sendingthread = Thread(target=my_send, args=(send2Host_queue,))
    sendingthread.start()
    print("[##]host-proxy proc starts")
    # dispatch_commands_thread = Thread(target=dispatch_commands)
    # dispatch_commands_thread.start()
    dispatch_forward_thread = Thread(target=dispatch_forward)
    dispatch_forward_thread.start()
    dispatch_inside_thread = Thread(target=dispatch_inside, args=(recv_Appdata_queue,))
    dispatch_inside_thread.start()


    queue_process.join()
    accept_thread.join()
    sendingthread.join()
    dispatch_commands_thread.join()
    dispatch_forward_thread.join()
    dispatch_inside_thread.join()
    sock.close()
