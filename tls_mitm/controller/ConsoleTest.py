import os
import socket
import struct
from ..cmdman.cmdman import CommandManager
from ..cmdman.cmdpkt import CommandPacket, Command, DateType, UpdateData, StartData, StopData
import time
from ..cert.cert import gen_intermediate_ca
from ..utils.config import Config
from ..utils.logger import create_logger
import json
from enum import IntEnum,unique

config = Config()
logger = create_logger(__name__)

@unique
class CertType(IntEnum):
    """证书文件类型枚举"""
    ROOT_CA_CERT = 0x01        # 根证书
    INTERMEDIATE_CA_KEY = 0x02 # 中间CA私钥
    INTERMEDIATE_CA_CERT = 0x03 # 中间CA证书

class GatewayClient:
    def __init__(self):
        config.save_default_config()
        console_port=config.get_deeply(["NETWORK", "CONSOLE_PROT"])
        console_secret=config.get_deeply(["NETWORK", "SECRET"])
        bytes_secret = console_secret.encode('utf-8')
        console_role =config.get_deeply(["ROLE", "GATEWAY"])
        console_host = console_secret=config.get_deeply(["NETWORK", "DEVICE"])
        self.manager = CommandManager(
            secret=bytes_secret, role='gateway', host=console_host, port=int(console_port))
        self.cert_files = {
            CertType.ROOT_CA_CERT: "certs/root_ca.crt",
            CertType.INTERMEDIATE_CA_KEY: "certs/intermediate_ca.key",
            CertType.INTERMEDIATE_CA_CERT: "certs/intermediate_ca.crt"
        }

        self.middle_ip = None
        self.proxy_port = None
        self.DB_USER = None
        self.DB_HOST = None
        self.DB_NAME = None
        self.DB_PORT = None
        self.DB_PASS = None

    def _load_cert_data(self) -> bytes:
        """加载证书数据并格式化为JSON"""
        gen_intermediate_ca()
        cert_data = {
            "ROOT_CA_CERT": self._load_file(self.cert_files[CertType.ROOT_CA_CERT]).decode('utf-8'),
            "INTERMEDIATE_CA_KEY": self._load_file(self.cert_files[CertType.INTERMEDIATE_CA_KEY]).decode('utf-8'),
            "INTERMEDIATE_CA_CERT": self._load_file(self.cert_files[CertType.INTERMEDIATE_CA_CERT]).decode('utf-8')
        }
        print("load成功")
        return json.dumps(cert_data).encode('utf-8')
    def _prepare_database_info(self) -> bytes:
        """准备数据库信息JSON数据（UTF-8编码）"""
        db_info = {
            "DB_HOST": self.DB_HOST,
            "DB_PORT": int(self.DB_PORT),  # 确保端口为整数
            "DB_NAME": self.DB_NAME,
            "DB_USER": self.DB_USER,
            "DB_PASS": self.DB_PASS
        }
        return json.dumps(db_info, ensure_ascii=False).encode('utf-8')
    def _load_file(self, path) -> bytes:
        """
        加载证书文件
        :param: path 存储证书路径
        :return:data  字节流证书数据
        """
        # absolute_path = os.path.abspath(path)
        # print(f"绝对路径: {absolute_path}")

        
        
        if not os.path.exists(path):
            raise FileNotFoundError(f"{path} not found")
        
        with open(path, 'rb') as f:
            data = f.read()
        if len(data) > 4096:  # 协议最大包长度限制
            raise ValueError("File size exceeds 4KB limit")
        return data

    def _handle_request(self, cmd_pkt):
        """处理请求数据命令"""
        try:
            req_type = cmd_pkt.data_obj.date_type
            logger.info(f"Received request for {req_type.name}")
            config.save_default_config()

            self.MIDDLE_IP = config.get_deeply(["NETWORK", "MIDDLE_IP"])
            self.PROXY_PORT = config.get_deeply(["NETWORK", "PROXY_PORT"])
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
            
            if req_type == DateType.CERTS:
                data = self._load_cert_data()
                print(data)
                self.manager.send(CommandPacket(
                    Command.UPDATE_DATA,
                    UpdateData(req_type, data)
                ))
            elif req_type == DateType.PORT:
                port = int(self.PROXY_PORT)
                port_data = struct.pack('>H',port )
                self.manager.send(CommandPacket(Command.UPDATE_DATA,
                                                UpdateData(req_type, port_data)))
            elif req_type == DateType.DATABSE:   
                db_data = self._prepare_database_info()
                self.manager.send(CommandPacket(
                    Command.UPDATE_DATA,
                    UpdateData(req_type, db_data)
                ))
            else:
                raise ValueError("无效的requestData格式")

        except Exception as e:
            logger.error(f"Request handling failed: {e}")
            self.manager.send_error(str(e).encode())

    def _send_cert_data(self, data_type, code):
        """发送证书类数据"""
        try:

            data = self._load_file(self.cert_files[data_type])
            cmd_pkt = CommandPacket(
                Command.UPDATE_DATA, UpdateData(code, data))
            self.manager.send(cmd_pkt)
            logger.info(f"Sent {data_type.name}")
        except Exception as e:
            logger.error(f"Send failed: {e}")

    def run(self):
        try:
            # 启动服务
            cmd_start = CommandPacket(Command.START, StartData())
            self.manager.send(cmd_start)
            logger.info("start")
            time.sleep(0.4)
            logger.info("发起随机数交换...")
            self.manager.g_exchange_rand()
            time.sleep(0.4)
            self.manager.g_start_enc()
            while True:
                try:

                    cmd_pkt = self.manager.receive()
                    if cmd_pkt.command_code == Command.STOP:
                        logger.info("Received STOP command")
                        break
                    elif cmd_pkt.command_code == Command.REQUEST_DATA:
                        logger.info("收到请求")
                        self._handle_request(cmd_pkt)
                    elif cmd_pkt.command_code == Command.ERROR:
                        logger.info(f"{cmd_pkt.data_obj.message}")
                        break
                except Exception as e:
                    logger.error(f"Command handlFing error: {e}")
                    break
            logger.info("收到STOP")

            
        except Exception as e:
            logger.error(f"Connection error: {e}")
        finally:
            logger.info("Connection closed")


if __name__ == "__main__":
    GatewayClient().run()
