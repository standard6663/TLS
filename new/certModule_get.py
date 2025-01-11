import sys
import subprocess

'''获取真实证书模块'''
def get_certificate(SNI, output_path):
    """
    使用 OpenSSL 与网站建立连接并获取证书
    :param SNI: 域名字符串，例如 "www.baidu.com"
    :param output_path: 证书保存路径
    """
    try:
        # 使用 openssl s_client 命令连接网站并获取证书
        command = f"echo | openssl s_client -servername {SNI} -connect {SNI}:443 2>/dev/null | openssl x509 -outform PEM"
        result = subprocess.run(command, shell=True, capture_output=True, text=True)

        # 检查命令是否执行成功
        if result.returncode != 0:
            print(f"[!] Failed to fetch certificate for {SNI}. Error: {result.stderr}")
            return False

        # 提取证书内容
        certificate = result.stdout
        if not certificate:
            print(f"[!] No certificate found for {SNI}.")
            return False

        # 保存证书到指定路径
        with open(output_path, 'w') as cert_file:
            cert_file.write(certificate)
        
        print(f"[+] Certificate successfully saved to {output_path}")
        return True

    except Exception as e:
        print(f"[!] Error occurred while fetching certificate: {e}")
        return False
'''获取真实证书模块结束'''

if __name__ == "__main__":
    sni = sys.argv[1]
    path = sys.argv[2]
    res = get_certificate(sni, path)