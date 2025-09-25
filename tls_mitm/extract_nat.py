import subprocess
from threading import Thread, Lock
import logging
from .utils.config import Config
from .utils.logger import create_logger
import pymysql
import ipaddress


logger = create_logger(__name__)
config = Config()

class ConntrackMonitor:
    def __init__(self):
        self.CONNTRACK_CMD = "conntrack -E --output timestamp"
        self.shutdown_flag = False
        self.list_lock = Lock()
        self.connections_list = []
        self.monitor_thread = None

    def is_in_network(self,ip, network):
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network)
    
    def get_second(self,lst, prefix):
        count = 0
        for item in lst:
            if item.startswith(prefix):
                count += 1
                if count == 2:
                    return item[len(prefix):]
        return None
    
    def parse_conntrack_event(self, line):
        """优化后的解析函数"""
        event = {}

        try:
            parts = line.split()
            if not parts:
                return None

            event = {
                "protocol": 'tcp' if 'tcp' in line else 'udp',
                "original_ip": next((p[4:] for p in parts if p.startswith("src=")), None),
                "original_port": next((p[6:] for p in parts if p.startswith("sport=")), None),
                "nat_ip": self.get_second(parts, "dst="),
                "nat_port": self.get_second(parts, "dport="),
            }
            NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK SEGMENT"])
            if event["original_ip"] and self.is_in_network(event["original_ip"], NETWORK_SEGMENT):
                return {k: v for k, v in event.items() if v is not None}
            else:
                return None
        except Exception as e:
            logger.error(f"解析失败: {line} | 错误: {str(e)}")
            return None

    def _monitor_connections(self):
        """实际监控线程函数"""
        process = None
        try:
            process = subprocess.Popen(
                self.CONNTRACK_CMD.split(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            while not self.shutdown_flag:
                if line := process.stdout.readline():
                    if "[NEW]" in line:
                        if event := self.parse_conntrack_event(line):
                            with self.list_lock:
                                self.connections_list.append(event)
                                # 实时写入数据库
                                self._save_to_db(event)
                else:
                    break

        finally:
            if process:
                process.terminate()
                process.wait()

    def _save_to_db(self, event):
        """保存到数据库"""
        self.DB_HOST = config.get_deeply(
            ["DATABASE", "DB_HOST"])
        self.DB_PORT = config.get_deeply(
            ["DATABASE", "DB_PORT"])
        self.DB_NAME = config.get_deeply(
            ["DATABASE", "DB_NAME"])
        self.DB_PASS = config.get_deeply(
            ["DATABASE", "DB_PASS"])
        self.DB_USER = config.get_deeply(
            ["DATABASE", "DB_USER"])
        
        try:
            # 建立数据库连接
            self.DB_CONFIG = {
            "host": self.DB_HOST,
            "port": int(self.DB_PORT),
            "user": self.DB_USER,
            "password": self.DB_PASS,
            "database": self.DB_NAME,
        }
            # print("Data to be saved to database:")
            # print(f"Original IP: {event.get('original_ip')}")
            # print(f"Original Port: {event.get('original_port')}")
            # print(f"NAT IP: {event.get('nat_ip')}")
            # print(f"NAT Port: {event.get('nat_port')}")
            # print("------------------------------")
            connection = pymysql.connect(**self.DB_CONFIG)
            cursor = connection.cursor()

            # 准备 SQL 语句（假设表结构如下）
            sql = """
            INSERT INTO nat (
                internal_ip, internal_port, external_ip, external_port
            ) VALUES (%s, %s, %s, %s)
            """
            
            # 执行 SQL
            cursor.execute(sql, (
                event.get("original_ip"),
                int(event.get("original_port")),
                event.get("nat_ip"),
                int(event.get("nat_port")),
            ))
            
            connection.commit()
            #print("数据写入成功:", event)  # 调试打印

        except Exception as e:
            print(f"数据库写入失败: {str(e)}")
            if 'connection' in locals():
                connection.rollback()
        finally:
            if 'cursor' in locals():
                cursor.close()
            if 'connection' in locals():
                connection.close()

    def start_monitoring(self):
        """启动监控线程"""
        if not self.monitor_thread or not self.monitor_thread.is_alive():
            self.shutdown_flag = False
            self.monitor_thread = Thread(
                target=self._monitor_connections, daemon=True)
            self.monitor_thread.start()

    def stop_monitoring(self):
        """停止监控"""
        self.shutdown_flag = True
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)

    def get_recent_events(self, limit=100):
        """获取最近事件"""
        with self.list_lock:
            return self.connections_list[-limit:]
