from TLS_prep import *

def request_certificate(domain, output_path):
    """
    请求证书并保存到文件中
    :param domain: 域名
    :param output_path: 输出文件路径
    """
    # 准备证书请求
    req = generate_certificate_request(domain)

    # 保存证书请求到文件中
    with open(output_path, 'wb') as req_file:
        req_file.write(req.public_bytes(encoding=serialization.Encoding.PEM))

    #print(f"证书请求已成功保存到 {output_path}") 

def pem_to_der(pem_cert_path, der_output_path):
    """
    将 PEM 格式的证书转换为 DER 格式
    :param pem_cert_path: 输入的 PEM 证书文件路径
    :param der_output_path: 输出的 DER 证书文件路径
    """
    # 读取 PEM 文件
    with open(pem_cert_path, 'rb') as pem_file:
        pem_data = pem_file.read()

    # 加载 PEM 格式的证书
    cert = x509.load_pem_x509_certificate(pem_data, default_backend())

    # 将证书转换为 DER 格式
    der_data = cert.public_bytes(encoding=serialization.Encoding.DER)

    # 将 DER 数据保存到文件中
    with open(der_output_path, 'wb') as der_file:
        der_file.write(der_data)

    #print(f"PEM 证书已成功转换为 DER 格式并保存到 {der_output_path}")

def read_der_certificate(der_cert_path):
    """
    读取 DER 格式的证书并解析
    :param der_cert_path: DER 格式的证书文件路径
    """
    # 读取 DER 文件
    with open(der_cert_path, 'rb') as der_file:
        der_data = der_file.read()

    # 加载 DER 格式的证书
    cert = x509.load_der_x509_certificate(der_data, default_backend())
    print(f"证书主体: {cert.subject}")
    print(f"证书颁发者: {cert.issuer}")
    print(f"证书序列号: {cert.serial_number}")
    return cert,len(der_data)

def pem_to_x509_format(pem_file_path):
    # 读取 PEM 格式的证书
    with open(pem_file_path, 'rb') as pem_file:
        pem_data = pem_file.read()

    # 加载证书
    cert = x509.load_pem_x509_certificate(pem_data, default_backend())

    # 提取 Subject 和 Issuer 信息
    subject = cert.subject
    issuer = cert.issuer

    # 格式化 Subject 和 Issuer 信息
    subject_str = ', '.join([f"/{attr.oid._name}={attr.value}" for attr in subject])
    issuer_str = ', '.join([f"/{attr.oid._name}={attr.value}" for attr in issuer])

    # 返回格式化的字符串
    return f"X.509 Cert. Subject:{subject_str}, Issuer:{issuer_str}"


def CertModule(SNI):
    """
    如果证书存在，直接返回证书内容
    根据客户端的SNI请求真实服务器的证书
    调用system请求
    调用openssl命令行工具转换证书格式
    存储到对应路径中
    """
    #pem_to_der('certs/website_cert.crt','certs/website_cert.der')
    print("[X]we have not implement this function yet")