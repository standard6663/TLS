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
from enum import IntEnum, unique
import subprocess
from ..run_iptables import setup_network_routing, setup_middle

config = Config()
logger = create_logger(__name__)


@unique
class CertType(IntEnum):
    """证书文件类型枚举"""
    ROOT_CA_CERT = 0x01        # 根证书
    INTERMEDIATE_CA_KEY = 0x02  # 中间CA私钥
    INTERMEDIATE_CA_CERT = 0x03  # 中间CA证书


def setup_and_verify_iptables():
    """
    设置iptables规则并验证是否成功

    :return: bool - 如果设置和验证成功返回True，否则返回False
    """
    print("正在设置网络路由规则...")
    setup_network_routing()

    print("正在设置中间人规则...")
    setup_middle()

    print("验证iptables规则...")
    if check_iptables_rules():
        print("所有iptables规则已成功设置!")
        return True
    else:
        print("警告: 部分iptables规则未正确设置!")
        return False


def check_iptables_rules():
    """
    检测iptables规则是否成功设置，验证setup_network_routing和setup_middle设置的规则

    :return: bool - 如果所有规则都存在返回True，否则返回False
    """
    # 获取配置参数
    INSIDE_IP = config.get_deeply(["NETWORK", "INSIDE_IP"])
    EXTERNAL_IP = config.get_deeply(["NETWORK", "EXTERNAL_IP"])
    NET_BRIDGE = config.get_deeply(["NETWORK", "NET_BRIDGE"])
    EXTERNAL_NIC = config.get_deeply(["NETWORK", "EXTERNAL_NIC"])
    MIDDLE_PORT = config.get_deeply(["MIDDLE", "MIDDLE_PORT"])
    MIDDLE_IP = config.get_deeply(["MIDDLE_PORT", "MIDDLE_IP"])
    NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK_SEGMENT"])

    all_rules_present = True

    try:
        # 检查网络路由规则
        # 检查FORWARD链中的规则
        forward_check = subprocess.run(
            ["sudo", "iptables", "-L", "FORWARD", "-n", "-v"],
            capture_output=True, text=True, check=True
        )
        if f"{INSIDE_IP}.*{NET_BRIDGE}" not in forward_check.stdout:
            all_rules_present = False

        # 检查NAT表中的规则
        nat_check = subprocess.run(
            ["sudo", "iptables", "-t", "nat", "-L", "-n", "-v"],
            capture_output=True, text=True, check=True
        )
        if f"{EXTERNAL_IP}.*{EXTERNAL_NIC}" not in nat_check.stdout:
            all_rules_present = False

        # 检查中间人规则
        # 检查PREROUTING链中的重定向规则
        prerouting_check = subprocess.run(
            ["sudo", "iptables", "-t", "nat", "-L", "PREROUTING", "-n", "-v"],
            capture_output=True, text=True, check=True
        )
        if f"{NETWORK_SEGMENT}.*{MIDDLE_PORT}.*{MIDDLE_IP}" not in prerouting_check.stdout:
            all_rules_present = False

        # 检查OUTPUT链中的重定向规则(如果有)
        output_check = subprocess.run(
            ["sudo", "iptables", "-t", "nat", "-L", "OUTPUT", "-n", "-v"],
            capture_output=True, text=True, check=True
        )
        if f"{NETWORK_SEGMENT}.*{MIDDLE_PORT}.*{MIDDLE_IP}" not in output_check.stdout:
            all_rules_present = False

        return all_rules_present

    except subprocess.CalledProcessError as e:
        print(f"检查iptables规则时出错: {e}")
        return False


class GatewayClient:
    def __init__(self):
        config.save_default_config()
        console_port = config.get_deeply(["CONSOLE", "CONSOLE_PROT"])
        console_secret = config.get_deeply(["CONSOLE", "CONSOLE_SECRET"])
        bytes_secret = console_secret.encode('utf-8')
        console_role = config.get_deeply(["ROLE", "GATEWAY"])
        console_host = console_secret = config.get_deeply(
            ["NETWORK", "DEVICE"])
        self.manager = CommandManager(
            secret=bytes_secret, role='gateway', host=console_host, port=int(console_port))
        self.cert_files = {
            CertType.ROOT_CA_CERT: "certs/root_ca.crt",
            CertType.INTERMEDIATE_CA_KEY: "certs/intermediate_ca.key",
            CertType.INTERMEDIATE_CA_CERT: "certs/intermediate_ca.crt"
        }
        config.save_default_config()

        self.MIDDLE_IP = config.get_deeply(["MIDDLE", "MIDDLE_IP"])
        self.MIDDLE_PORT = config.get_deeply(["MIDDLE", "MIDDLE_PORT"])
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
        print("初始化成")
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

    def _handle_error(self, cmd_pkt):
        """
        """
        try:
            data = cmd_pkt.data_obj.message
            error_json = data.decode('utf-8')
            # 解析 JSON 为字典
            error_dict = json.loads(error_json)
            error_code = error_dict.get('code')
            if error_code == DateType.CERTS:
                data = self._load_cert_data()
                self.manager.send(CommandPacket(
                    Command.UPDATE_DATA,
                    UpdateData(DateType.CERTS, data)
                ))
            elif error_code == DateType.PORT:
                port = int(self.MIDDLE_PORT)
                port_data = struct.pack('>H', port)
                self.manager.send(CommandPacket(Command.UPDATE_DATA,
                                                UpdateData(DateType.PORT, port_data)))
            elif error_code == DateType.DATABSE:
                db_data = self._prepare_database_info()
                self.manager.send(CommandPacket(
                    Command.UPDATE_DATA,
                    UpdateData(DateType.DATABSE, db_data)
                ))
            else:
                raise ValueError("无效的errorData格式")

        except Exception as e:
            logger.error(f"Error handling failed: {e}")

    def _handle_request(self, cmd_pkt):
        """处理请求数据命令"""
        try:
            req_type = cmd_pkt.data_obj.date_type
            logger.info(f"Received request for {req_type.name}")

            if req_type == DateType.CERTS:
                data = self._load_cert_data()
                print(data)
                self.manager.send(CommandPacket(
                    Command.UPDATE_DATA,
                    UpdateData(req_type, data)
                ))
            elif req_type == DateType.PORT:
                port = int(self.MIDDLE_PORT)
                port_data = struct.pack('>H', port)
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
            setup_and_verify_iptables()
            data = self._load_cert_data()
            self.manager.send(CommandPacket(
                Command.UPDATE_DATA,
                UpdateData(DateType.CERTS, data)
            ))
            port = int(self.MIDDLE_PORT)
            port_data = struct.pack('>H', port)
            self.manager.send(CommandPacket(Command.UPDATE_DATA,
                                            UpdateData(DateType.PORT, port_data)))

            db_data = self._prepare_database_info()
            self.manager.send(CommandPacket(
                Command.UPDATE_DATA,
                UpdateData(DateType.DATABSE, db_data)
            ))
            # 发送3个信息

            cmd_start = CommandPacket(Command.START, StartData())
            self.manager.send(cmd_start)
            logger.info("start")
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
                        logger.info("收到error")
                        logger.info(f"{cmd_pkt.data_obj.message}")
                        self._handle_error(cmd_pkt)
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
