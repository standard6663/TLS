import queue
import threading
import time
from datetime import datetime
import os
from ..utils.config import Config
from ..ip.socket_connection_and_data_queueing import addr_table
from multiprocessing import Queue as MultiprocessingQueue


class DataWriterToFile:
    """
    该类的主要功能是将存储在队列中的 TCP 载荷数据写入日志文件。
    支持处理两种队列：
    1. 出站流量队列（线程间共享，继承自 queue.Queue），数据格式为三元组 (addr, plein, _)，addr 为二元组 (src_ip, src_port)。
    2. 远程服务器回复队列（进程间共享，继承自 multiprocessing.Queue），数据格式为二元组 (addr, plein)，addr 为四元组 (src_ip, src_port, dst_ip, dst_port)。
    使用全局变量 addr_table 将会话的二元组映射到四元组，确保同一个会话的数据写入同一个文件。
    """

    def __init__(self, addr_table):
        CFG = Config()
        self.LOG_DIR = CFG.get('LOG_DIR')
        if not os.path.exists(self.LOG_DIR):
            os.makedirs(self.LOG_DIR)

        self._stop_event = threading.Event()  # 用于控制线程的停止
        self._threads = {}  # 用于存储线程对象，key 为队列类型，value 为线程对象
        self._session_files = {}  # 用于存储会话文件的句柄
        self.addr_table = addr_table  # 全局变量 addr_table，用于映射二元组到四元组
        self._file_lock = threading.Lock()  # 用于确保文件写入的线程安全

    def get_session_id(self, addr):
        """
        根据 addr 获取会话的唯一标识符（包含四元组和时间戳）。
        - 如果 addr 是二元组 (src_ip, src_port)，则通过 addr_table 查询四元组。
        - 如果 addr 是四元组 (src_ip, src_port, dst_ip, dst_port)，则直接使用。
        :param addr: 地址信息，可能是二元组(src_ip, src_port)或四元组(src_ip, src_port, dst_ip, dst_port)
        :return: 会话的唯一标识符（字符串）
        """
        # 获取当前时间戳（精确到秒）
        timestamp = int(time.time())

        if len(addr) == 2:
            # 出站流量，addr 是二元组 (src_ip, src_port)
            src_ip, src_port = addr
            if (src_ip, src_port) in self.addr_table:
                # 查询 addr_table 获取四元组
                dst_ip, dst_port, nat_port = self.addr_table[(
                    src_ip, src_port)]
                return f"{src_ip}_{src_port}_{dst_ip}_{dst_port}_{timestamp}"
            else:
                # 如果 addr_table 中没有映射，使用二元组和时间戳
                return f"{src_ip}_{src_port}_{timestamp}"
        elif len(addr) == 4:
            # 远程服务器回复，addr 是四元组 (src_ip, src_port, dst_ip, dst_port)
            src_ip, src_port, dst_ip, dst_port = addr
            return f"{src_ip}_{src_port}_{dst_ip}_{dst_port}_{timestamp}"
        else:
            raise ValueError(f"Unsupported addr format: {addr}")

    def write_data(self, session_id, data):
        """
        将数据写入会话对应的文件。
        :param session_id: 会话的唯一标识符,str
        :param data: 要写入的数据,bytes
        :return: 无
        """
        # 构建文件名
        file_name = f"{session_id}.txt"
        file_path = os.path.join(self.LOG_DIR, file_name)

        # 使用线程锁确保线程安全
        with self._file_lock:
            # 如果会话文件尚未打开，则打开文件并存储文件句柄
            if session_id not in self._session_files:
                self._session_files[session_id] = open(
                    file_path, 'ab')  # 以追加模式打开文件

            # 将数据写入文件
            self._session_files[session_id].write(data)

    def write_outbound(self, outbound_queue):
        """
        处理出站流量队列，数据格式为三元组 (addr, plein, _)，addr 为二元组 (src_ip, src_port)。
        :param outbound_queue: 出站流量队列，线程间队列，继承自 queue.Queue
        :return: 无
        """
        while not self._stop_event.is_set():
            try:
                # 从队列中获取数据
                addr, plein, _ = outbound_queue.get()

                # 获取会话的唯一标识符
                session_id = self.get_session_id(addr)

                # 将数据写入文件
                self.write_data(session_id, plein)

                # 标记任务完成
                outbound_queue.task_done()
            except queue.Empty:
                # 如果队列为空,继续等待
                time.sleep(1)
                continue

    def write_reply(self, reply_queue):
        """
        处理远程服务器回复队列，数据格式为二元组 (addr, plein)，addr 为四元组 (src_ip, src_port, dst_ip, dst_port)。
        :param reply_queue: 远程服务器回复队列，进程间队列，继承自 multiprocessing.Queue
        :return: 无
        """
        while not self._stop_event.is_set():
            try:
                # 从队列中获取数据
                addr, plein = reply_queue.get()

                # 获取会话的唯一标识符
                session_id = self.get_session_id(addr)

                # 将数据写入文件
                self.write_data(session_id, plein)

                # 标记任务完成
                reply_queue.task_done()
            except queue.Empty:
                # 如果队列为空,继续等待
                time.sleep(1)
                continue

    def start_outbound_writing(self, outbound_queue):
        """
        启动出站流量队列的写线程。
        :param outbound_queue: 出站流量队列，继承自 queue.Queue
        :return: 写线程对象
        """
        outbound_thread = threading.Thread(
            target=self.write_outbound, args=(outbound_queue,))
        outbound_thread.start()
        self._threads["outbound"] = outbound_thread
        return outbound_thread  # 返回线程对象

    def start_reply_writing(self, reply_queue):
        """
        启动远程服务器回复队列的写线程。
        :param reply_queue: 远程服务器回复队列，继承自 multiprocessing.Queue
        :return: 写线程对象
        """
        reply_thread = threading.Thread(
            target=self.write_reply, args=(reply_queue,))
        reply_thread.start()
        self._threads["reply"] = reply_thread
        return reply_thread  # 返回线程对象

    def stop_writing(self):
        """
        停止所有写线程，并关闭所有打开的文件句柄。
        :return: 无
        """
        self._stop_event.set()  # 设置停止信号
        for thread in self._threads.values():
            thread.join()  # 等待所有线程结束

        # 关闭所有打开的文件句柄
        with self._file_lock:
            for file in self._session_files.values():
                file.close()
            self._session_files.clear()
