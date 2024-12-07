import socket
from threading import Thread
import time
from queue import Queue as qu
from multiprocessing import context
from multiprocessing import Process, Manager
from multiprocessing.queues import Queue as Qu
from my_queue import run

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('192.168.4.1', 443))


manager = Manager()

class ProxyQueue1(qu):
    """
    准备请求远程主机

    addr是两元组
    """
    def show(self, elem):
        addr, plein = elem
        print(f"[proxy:]内网客户机 {addr[0]}: {addr[1]}")
        #print(f"    请求远端服务器 {addr[2]}: {addr[3]}")
        print(f"    明文为：{plein}")
    
    def put(self, elem):
        super().put(elem)
        self.show(elem)

class ProxyQueue2(Qu):
    """
    收到远程主机回复，被所有子进程共享
    addr是四元组
    """
    def __init__(self, maxsize=0):
        ctx = context._default_context.get_context()
        super().__init__(0,ctx=ctx)


    def show(self, elem):
        addr, plein = elem
        print(f"[proxy:]远端服务器 {addr[2]}: {addr[3]}]")
        print(f"    回复内网客户机 {addr[0]}: {addr[1]}]")
        print(f"    明文为：{plein}")
    
    def put(self, elem, block=True, timeout=None):
        super().put(elem,block,timeout)
        self.show(elem)


def init_data_structure():
    # 共享字典,用于存储需要映射和建立socket连接的流量信息
    shared_dict = manager.dict()
    soc_dict = {}           #将来枷锁
    # 出站队列,用于存储host_side的出站流量，
    # 握手消息 + 真实服务器的返回
    send2Host_queue = qu()

    # 协议状态机队列,用于存储映射后的套接字对象和协议状态机的映射,变相的做了加锁
    protocol_state_queue = qu()

    #代理模块的发送队列
    send_AppData_Queue = ProxyQueue1()
    recv_Appdata_queue = ProxyQueue2()
    cmd_queue = qu()


    return shared_dict, soc_dict, send2Host_queue, protocol_state_queue, send_AppData_Queue, recv_Appdata_queue, cmd_queue


addr_table, soc_table, send2Host_queue, protocol_state_queue, send_AppData_Queue, recv_Appdata_queue,cmd_queue = init_data_structure()



def my_send(ADDR, payload):
    """
    EXPORT
    由透明代理状态机调用，用来向客户端发送握手数据或真实服务器回复
    """
    send2Host_queue.put((ADDR, payload))

def _send():
    """
    <thread>
    不断从队列中取出数据， 发送给对应的socket
    task_done: 配对用于.join()， 表明队列中的任务已经完成,当全部完成解除阻塞
    """
    print("[*]send thread start")
    while not send2Host_queue.empty():
        ADDR, payload = send2Host_queue.get()
        soc_table[ADDR][0].send(payload)

def my_recv(ADDR):
    """
    EXPORT
    """
    return soc_table[ADDR][0].recv(1024)

def play():
    while(1):
        time.sleep(100)
        my_send(0, time.ctime().encode('utf-8'))

def show2():
    while(1):
        time.sleep(100)
        print(soc_table)
        
    """
    
    
    sendingthread = Thread(target=_send)
    sendingthread.start()

    play_thread = Thread(target=play)
    play_thread.start()

    show_thread = Thread(target=show2)    
    show_thread.start()
    """

if __name__ == '__main__':
    pass    


