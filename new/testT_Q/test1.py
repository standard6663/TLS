from queue import Queue
from threading import Thread
from test2 import test
#找到为什么不能共享的问题


send2Host_queue = Queue()


def sendq1():
    i = 0
    smch = test(1, send2Host_queue)
    while True:
        smch.send(f"thread 1 reporting: {i}")
        if i < 100:
            i += 1

def sendq2():
    i = 0
    smch1 = test(2, send2Host_queue)
    while True:
        smch1.send(f"thread 2 reporting: {i}")
        if i > -100:
            i -= 1

def recvq(queue):
    while not queue.empty():
        msg = queue.get()
        print(msg)

def run():
    t1 = Thread(target = sendq1)
    t2 = Thread(target = sendq2)
    t3 = Thread(target = recvq, args = (send2Host_queue,))
    t2.start()
    t1.start()
    
    t3.start()
    t1.join()
    t2.join()
    t3.join()

run()