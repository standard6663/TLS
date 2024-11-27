import socket
from soc_table import *
import queue
from threading import Thread
import time
from multiprocessing import Process, Manager
from my_queue import run

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('192.168.0.112', 443))
_addr_table = AddrTable()
"""
_addr_table共享变量
"""
_soc_table = SocTable()

send2Host_queue = queue.Queue()

def my_accept():
    """
    EXPORT
    <thread>
    包装sock.accept
    为了不处理TCP连接，需要透明代理打开自己的443端口
	然后所有的入站包地址 被视为  源 IP：port；my_ip: 443
	查AddrTable表， 找到对应的源 IP：port， 返回表项的序号！！成为一个连接的令牌
    """
    while(1):
        socc, addr = sock.accept()
        client_ip, client_port = addr
    # 找到源 IP：port， 返回表项的序号！！成为一个连接的令牌
        INDEX = _addr_table.findAddr(client_ip, client_port,'ANY','ANY')
        _soc_table.insert(INDEX, socc, None)
        return INDEX

def my_send(INDEX, payload):
    """
    EXPORT
    由透明代理状态机调用，用来向客户端发送握手数据或真实服务器回复
    """
    send2Host_queue.put((INDEX, payload))

def _send():
    """
    <thread>
    不断从队列中取出数据， 发送给对应的socket
    task_done: 配对用于.join()， 表明队列中的任务已经完成,当全部完成解除阻塞
    """
    print("[*]send thread start")
    while not send2Host_queue.empty():
        INDEX, payload = send2Host_queue.get()
        _soc_table.get_soc(INDEX).send(payload)

def my_recv(INDEX):
    """
    EXPORT
    """
    return _soc_table.get_soc(INDEX).recv(1024)

def play():
    while(1):
        time.sleep(100)
        my_send(0, time.ctime().encode('utf-8'))

def show2():
    while(1):
        time.sleep(100)
        addr_table.obj.show()
        
if __name__ == '__main__':
    addr_table = Manager().Namespace()
    addr_table.obj = AddrTable()
    sock.listen(10)
    queue_process = Process(target=run, args=(addr_table.obj,))
    queue_process.start()
    accept_thread = Thread(target=my_accept)
    accept_thread.start()
    """
    
    
    sendingthread = Thread(target=_send)
    sendingthread.start()

    play_thread = Thread(target=play)
    play_thread.start()

    show_thread = Thread(target=show2)    
    show_thread.start()
    """

    


