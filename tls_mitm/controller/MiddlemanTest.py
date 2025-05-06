# midman_test.py
import os
import socket
import struct
import logging
from ..cmdman.cmdman import CommandManager
from ..cmdman.cmdpkt import Command, DateType, UpdateData, StopData,CommandPacket,RequestData
import time
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

logger = logging.getLogger(__name__)


class MidmanServer:
    def __init__(self):
        self.manager = CommandManager(
            secret=b'secret', role='midman', host='0.0.0.0', port=12345)

    def _handle_request_data(self, date_type):
        """构造REQUEST_DATA命令"""
        try:
            
            # 构造REQUEST_DATA命令发送给网关
            req_pkt = CommandPacket(Command.REQUEST_DATA, RequestData(date_type))
            logging.info(f"请求{date_type}")
            self.manager.send(req_pkt)
            logging.info(f"发送请求成功")
            # 等待响应
            response = self.manager.receive()
            logging.info(f"接受UPDATE成功")
            if response.command_code == Command.UPDATE_DATA:
                print("进入MID，收到UPDATE_DATA")
                self._handle_update_data(response.data_obj)
            elif response.command_code == Command.ERROR:
                logging.error(f"Request failed: {response.data_obj.message.decode()}")
                
        except Exception as e:
            logging.error(f"Request handling error: {e}")
    def _handle_update_data(self, data_obj):
        """处理UPDATE_DATA命令"""
        try:
            if data_obj.date_type == DateType.CERTS:
                print("收到CA")
                print(f"{data_obj.data}")
            elif data_obj.date_type == DateType.PORT:
                port = struct.unpack('>H', data_obj.data)[0]
                logging.info(f"Set proxy port: {port}")
            elif data_obj.date_type == DateType.DATABSE:
                print(f"{data_obj.data}")
        except struct.error as e:
            logging.error(f"Data unpack error: {e}")
            self.manager.send_error(b'Invalid data format')

    def run(self):
        logging.info("Midman service starting...")
        try:
            while True:
                # 先等待 START 命令
                start_cmd = self.manager.receive()
                if start_cmd.command_code == Command.START:
                    logging.info("Received START command")
                    break  # 跳出等待，进入主逻辑
            
            self.manager.m_exchange_rand()
            print("随机数交换完成")
            time.sleep(0.4)
            self.manager.m_start_enc()
            print("密钥交换完成")
            self._handle_request_data(DateType.DATABSE)
            # 主循环处理其他命令
            while True:
                cmd_pkt = self.manager.receive()
                if cmd_pkt.command_code == Command.STOP:
                    logging.info("Received STOP command")
                    break 

                elif cmd_pkt.command_code == Command.UPDATE_DATA:
                    self._handle_update_data(cmd_pkt.data_obj)
                    continue
                    
        except Exception as e:
            logging.error(f"Critical error: {e}")
        finally:
            logging.info("Service shutdown complete")


if __name__ == "__main__":
    MidmanServer().run()
