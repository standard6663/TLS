import socket
from threading import Thread
import time
from queue import Queue as qu
from multiprocessing import context
from multiprocessing import Process, Manager
from multiprocessing.queues import Queue as Qu
from my_queue import run
import os
from datetime import datetime, timedelta
from multiprocessing import Manager, context

# 确保Log文件夹存在
if not os.path.exists('log'):
    os.makedirs('log')


sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('192.168.4.1', 443))


manager = Manager()

class ProxyQueue1(qu):
    """
    准备请求远程主机

    addr是两元组
    """
    def show(self, elem):
        addr, plein,_ = elem
        if len(plein) >= 2:
            log_message = f"[proxy:]内网客户机 {addr[0]}:{addr[1]}\n    明文为：{plein}\n"
            #print("log_message"+log_message)
            self.log_to_file('out', log_message)
    
    def put(self, elem):
        super().put(elem)
        self.show(elem)
    
    def log_to_file(self, prefix, message):
        # 创建带有当前月份、日期和时间的文件名
        filename = datetime.now().strftime('%m-%d-%H-%M-%S') + f'_{prefix}.log'
        with open(os.path.join('log', filename), 'a') as f:
            f.write(message)
        self.cleanup_logs()

    def cleanup_logs(self):
        # 获取日志目录中所有文件
        now = datetime.now()
        cutoff_time = now - timedelta(days=7)  # 超过 7 天的时间点

        for filename in os.listdir('log'):
            file_path = os.path.join('log', filename)
            if os.path.isfile(file_path):
                file_time = datetime.fromtimestamp(os.path.getmtime(file_path))
                if file_time < cutoff_time:
                    os.remove(file_path)
    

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
        if len(plein) >= 2:
            log_message = f"[[proxy:]]远端服务器 {addr[2]}:{addr[3]}\n    回复内网客户机 {addr[0]}:{addr[1]}\n    明文为：{plein}\n"
            #print(log_message)
            self.log_to_file('in', log_message)
    
    def put(self, elem, block=True, timeout=None):
        super().put(elem,block,timeout)
        self.show(elem)

    def log_to_file(self, prefix, message):
        # 创建带有当前月份、日期和时间的文件名
        filename = datetime.now().strftime('%m-%d-%H-%M-%S') + f'_{prefix}.log'
        with open(os.path.join('log', filename), 'a') as f:
            f.write(message)
        self.cleanup_logs()

    def cleanup_logs(self):
        # 获取日志目录中所有文件
        now = datetime.now()
        cutoff_time = now - timedelta(days=7)  # 超过 7 天的时间点

        for filename in os.listdir('log'):
            file_path = os.path.join('log', filename)
            if os.path.isfile(file_path):
                file_time = datetime.fromtimestamp(os.path.getmtime(file_path))
                if file_time < cutoff_time:
                    os.remove(file_path)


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
