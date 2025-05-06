import sys
import subprocess
from util.log import LogManager  

# 初始化日志管理器
log_manager = LogManager(True)

def get_certificate(SNI: str, output_path: str) -> bool:
    """
    使用 OpenSSL 与网站建立连接并获取证书
    :param SNI: 域名字符串，例如 "www.baidu.com"
    :param output_path: 证书保存路径
    :return: 返回证书获取是否成功的布尔值
    """
    try:
        # 使用 openssl s_client 命令连接网站并获取证书
        command = f"echo | openssl s_client -servername {SNI} -connect {SNI}:443 2>/dev/null | openssl x509 -outform PEM"
        result = subprocess.run(command, shell=True,
                                capture_output=True, text=True)

        # 检查命令是否执行成功
        if result.returncode != 0:
            log_manager.debug(
                f"[!] Failed to fetch certificate for {SNI}. Error: {result.stderr}")
            return False

        # 提取证书内容
        certificate = result.stdout
        if not certificate:
            log_manager.debug(f"[!] No certificate found for {SNI}.")
            return False

        # 保存证书到指定路径
        with open(output_path, 'w') as cert_file:
            cert_file.write(certificate)

        log_manager.debug(f"[+] Certificate successfully saved to {output_path}")
        return True

    except Exception as e:
        log_manager.debug(f"[!] Error occurred while fetching certificate: {e}")
        return False


if __name__ == "__main__":
    if len(sys.argv) != 3:
        log_manager.debug("[!] Usage: python script.py <SNI> <output_path>")
        sys.exit(1)

    sni = sys.argv[1]
    path = sys.argv[2]

    success = get_certificate(sni, path)
    if not success:
        log_manager.debug("[!] Failed to retrieve the certificate.")
