# run_iptables.py
from .utils.config import Config
import subprocess
import sys
import os

config = Config()


def setup_network_routing():
    """
    使用 subprocess 调用 bash 脚本，并将配置项作为参数传递

    :param: 无
    :return: 无
    """
    INSIDE_IP = config.get_deeply(["NETWORK", "INSIDE_IP"])
    EXTERNAL_IP = config.get_deeply(["NETWORK", "EXTERNAL_IP"])
    NET_BRIDGE = config.get_deeply(["NETWORK", "NET_BRIDGE"])
    EXTERNAL_NIC = config.get_deeply(["NETWORK", "EXTERNAL_NIC"])
    command = [
        "sudo", "bash", "tls_mitm/scripts/iptables_config.sh",
        INSIDE_IP, EXTERNAL_IP, NET_BRIDGE, EXTERNAL_NIC
    ]
    subprocess.run(command)


#sudo iptables -t nat -A PREROUTING -s 192.168.4.0/24 -p tcp -j DNAT --to-destination 192.168.0.100:7891
def setup_middle():
    """
    使用 subprocess 调用 bash 脚本，讲流量导给中间人

    :param: 无
    :return: 无
    """
    PROXY_PORT = config.get_deeply(["NETWORK", "PROXY_PORT"])
    MIDDLE_IP = config.get_deeply(["NETWORK", "MIDDLE_IP"])
    NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK_SEGMENT"])
    command = [
        "sudo", "bash", "tls_mitm/scripts/iptables_middle.sh",
        PROXY_PORT, MIDDLE_IP,NETWORK_SEGMENT
    ]
    subprocess.run(command)

def teardown_middle():
    """
    使用 subprocess 调用 bash 脚本清理 iptables 规则
    
    :param: 无
    :return: 无
    """
    PROXY_PORT = config.get_deeply(["NETWORK", "PROXY_PORT"])
    MIDDLE_IP = config.get_deeply(["NETWORK", "MIDDLE_IP"])
    NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK_SEGMENT"])
    
    command = [
        "sudo", "bash", "tls_mitm/scripts/iptables_cleanup.sh",
        PROXY_PORT, MIDDLE_IP, NETWORK_SEGMENT
    ]
    
    try:
        subprocess.run(command, check=True)
        print("成功清理 iptables 规则")
    except subprocess.CalledProcessError as e:
        print(f"清理规则失败: {e}")

if __name__ == "__main__":
    setup_network_routing()
