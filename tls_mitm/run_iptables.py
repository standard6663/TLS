# run_iptables.py
from .utils.config import Config
from .utils.logger import create_logger
import subprocess
import sys
import os

config = Config()
logger = create_logger(__name__)

def setup_network_routing():
    """
    使用 subprocess 调用 bash 脚本，并将配置项作为参数传递
    如果规则已存在则不添加

    :param: 无
    :return: 无
    """
    try:
        INSIDE_IP = config.get_deeply(["NETWORK", "INSIDE_IP"])
        EXTERNAL_IP = config.get_deeply(["NETWORK", "EXTERNAL_IP"])
        NET_BRIDGE = config.get_deeply(["NETWORK", "NET_BRIDGE"])
        EXTERNAL_NIC = config.get_deeply(["NETWORK", "EXTERNAL_NIC"])
        
        # 检查规则是否已存在
        check_cmd = [
            "iptables", "-C", "FORWARD",
            "-i", NET_BRIDGE, "-o", EXTERNAL_NIC, "-j", "ACCEPT"
        ]
        
        # 如果检查命令失败(规则不存在)，则执行添加命令
        result = subprocess.run(check_cmd, stderr=subprocess.PIPE,encoding='utf-8')
        if result.returncode != 0:
            command = [
                "bash", "tls_mitm/scripts/iptables_config.sh",
                INSIDE_IP, EXTERNAL_IP, NET_BRIDGE, EXTERNAL_NIC
            ]
            subprocess.run(command, check=True,encoding='utf-8')
            #logger.info("网络路由规则添加成功")
        else:
            pass
            #logger.info("网络路由规则已存在，无需重复添加")
    except subprocess.CalledProcessError as e:
        logger.error(f"执行失败! 错误:{e.stderr}")
        raise
    except Exception as e:
        logger.error(f"配置错误: {str(e)}")
        raise


def setup_middle():
    """
    使用 subprocess 调用 bash 脚本，将流量导给中间人
    如果规则已存在则不添加

    :param: 无
    :return: 无
    """
    try:
        MIDDLE_PORT = config.get_deeply(["MIDDLE", "MIDDLE_PORT"])
        MIDDLE_IP = config.get_deeply(["MIDDLE", "MIDDLE_IP"])
        NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK SEGMENT"])
       
        # 检查 PREROUTING 规则是否已存在
        check_prerouting_cmd = [
            "iptables", "-t", "nat", "-C", "PREROUTING",
            "-s", NETWORK_SEGMENT, "-p", "tcp", "-j", "DNAT",
            "--to-destination", f"{MIDDLE_IP}:{MIDDLE_PORT}",
        ]

        # 检查 POSTROUTING 规则是否已存在
        check_postrouting_cmd = [
            "iptables", "-t", "nat", "-C", "POSTROUTING",
            "-d", MIDDLE_IP, "-p", "tcp", "--dport", str(MIDDLE_PORT),
            "-j", "MASQUERADE",
        ]

        # 执行检查
        result_pre = subprocess.run(
            check_prerouting_cmd,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        )
        result_post = subprocess.run(
            check_postrouting_cmd,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        )

        # 两条规则都存在才跳过
        if result_pre.returncode == 0 and result_post.returncode == 0:
            logger.info("中间人 PREROUTING 与 POSTROUTING 规则已存在，无需重复添加")
            return

        # 任意一条不存在则执行脚本添加（脚本中应保证添加这两条规则）
        command = [
            "bash", "tls_mitm/scripts/iptables_middle.sh",
            str(MIDDLE_PORT), MIDDLE_IP, NETWORK_SEGMENT,
        ]
        logger.info("执行命令: %s", " ".join(command))
        result = subprocess.run(
            command,
            check=True,
            text=True,
            capture_output=True,
            encoding="utf-8",
        )
        logger.info("执行成功: %s", result.stdout)
    except subprocess.CalledProcessError as e:
        logger.error(f"执行失败! 错误:{e.stderr}")
        raise
    except Exception as e:
        logger.error(f"配置错误: {str(e)}")
        raise

def teardown_middle():
    """
    使用 subprocess 调用 bash 脚本清理 iptables 规则
    
    :param: 无
    :return: 无
    """
    MIDDLE_PORT = config.get_deeply(["MIDDLE", "MIDDLE_PORT"])
    MIDDLE_IP = config.get_deeply(["MIDDLE", "MIDDLE_IP"])
    NETWORK_SEGMENT = config.get_deeply(["NETWORK", "NETWORK SEGMENT"])
    
    command = [
        "bash", "tls_mitm/scripts/iptables_cleanup.sh",
        MIDDLE_PORT, MIDDLE_IP, NETWORK_SEGMENT
    ]
    
    try:
        subprocess.run(command, check=True, encoding='utf-8', capture_output=True)
        print("成功清理 iptables 规则")
    except subprocess.CalledProcessError as e:
        print(f"清理规则失败: {e}")

if __name__ == "__main__":
    setup_network_routing()
