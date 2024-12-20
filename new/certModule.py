import subprocess
import os
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime

'''生成二级证书模块'''

# 加载根证书和私钥
def load_root_ca(root_key_path, root_cert_path):
    # 加载根私钥
    with open(root_key_path, "rb") as key_file:
        root_private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    
    # 加载根证书
    with open(root_cert_path, "rb") as cert_file:
        root_cert = x509.load_pem_x509_certificate(
            cert_file.read(),
            backend=default_backend()
        )
    
    return root_private_key, root_cert

# 生成二级 CA 私钥
def generate_private_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

# 创建证书签名请求 (CSR)
def create_intermediate_csr(private_key, common_name="Example Intermediate CA"):
    # 二级 CA 主题信息
    intermediate_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Shanghai"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Shanghai"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Example Organization"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # 创建证书签名请求
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        intermediate_subject
    ).sign(private_key, hashes.SHA256(), default_backend())

    return csr

# 使用根 CA 签发二级 CA 证书
def sign_intermediate_ca(csr, root_private_key, root_cert, validity_days=365 * 5):
    # 定义证书有效期
    validity_start = datetime.datetime.now(datetime.UTC)
    validity_end = validity_start + datetime.timedelta(days=validity_days)

    # 生成二级 CA 证书
    intermediate_cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(root_cert.subject)  # 由根证书签名
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(validity_start)
        .not_valid_after(validity_end)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),  # 标识为 CA 证书
            critical=True,
        )
        .sign(root_private_key, hashes.SHA256(), default_backend())
    )

    return intermediate_cert

# 将生成的证书和私钥保存到文件
def save_cert_and_key(cert, private_key, cert_path, key_path):
    # 保存证书
    with open(cert_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.PEM))

    # 保存私钥
    with open(key_path, "wb") as key_file:
        key_file.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

# 生成二级证书函数
def gen_intermediate_ca():
    # 根证书和私钥文件路径
    root_key_path = "/home/unumtu/Desktop/TLS/new/certs/root_ca.key"
    root_cert_path = "/home/unumtu/Desktop/TLS/new/certs/root_ca.crt"
    intermediate_key_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.key"
    intermediate_cert_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.crt"
    if os.path.exists(intermediate_cert_path) and os.path.exists(intermediate_key_path):
        print("二级 CA 证书和私钥已经存在，跳过生成过程。")
        return
    # 加载根证书和根私钥
    root_private_key, root_cert = load_root_ca(root_key_path, root_cert_path)
    
    # 生成二级 CA 私钥
    intermediate_private_key = generate_private_key()
    
    # 创建二级 CA 的证书签名请求 (CSR)
    intermediate_csr = create_intermediate_csr(intermediate_private_key)
    
    # 签发二级 CA 证书
    intermediate_cert = sign_intermediate_ca(intermediate_csr, root_private_key, root_cert)
    
    # 保存生成的二级 CA 证书和私钥
    save_cert_and_key(intermediate_cert, intermediate_private_key, intermediate_cert_path, intermediate_key_path)
    print("二级 CA 证书和私钥已生成并保存！")



'''生成二级证书模块结束'''

'''
伪造证书模块
'''
# 加载二级 CA 私钥和证书
def load_intermediate_ca(intermediate_key_path, intermediate_cert_path):
    with open(intermediate_key_path, "rb") as key_file:
        intermediate_private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    with open(intermediate_cert_path, "rb") as cert_file:
        intermediate_cert = x509.load_pem_x509_certificate(
            cert_file.read(),
            backend=default_backend()
        )
    return intermediate_private_key, intermediate_cert


# 生成网站私钥

def generate_website_private_key(output_key_path):
    if os.path.exists(output_key_path):
        '''每次私钥都一样'''
        print("网站私钥已经存在，加载现有私钥。")
        with open(output_key_path, 'rb') as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )
        return private_key
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return private_key


# 从第一段代码获取的证书中提取字段
def extract_cert_fields(source_cert_path,intermediate_cert_path):
    with open(source_cert_path, "rb") as cert_file:
        source_cert = x509.load_pem_x509_certificate(cert_file.read(), default_backend())
    
    with open(intermediate_cert_path, "rb") as inter_cert_file:
        intermediate_cert = x509.load_pem_x509_certificate(inter_cert_file.read(),backend=default_backend())
        
    
    # 提取字段
    subject = source_cert.subject
    issuer = intermediate_cert.subject
    validity_start = source_cert.not_valid_before
    validity_end = source_cert.not_valid_after
    extensions = source_cert.extensions

    return subject, issuer, validity_start, validity_end, extensions


# 使用二级 CA 签发网站证书，替换字段
def sign_website_cert_with_custom_fields(subject, issuer, validity_start, validity_end, extensions,
                                         public_key, intermediate_private_key):
    website_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(validity_start)
        .not_valid_after(validity_end)
    )

    # 添加原始证书的扩展
    for ext in extensions:
        website_cert = website_cert.add_extension(ext.value, critical=ext.critical)

    # 签名生成新证书
    signed_cert = website_cert.sign(intermediate_private_key, hashes.SHA256(), default_backend())

    return signed_cert


# 保存生成的网站证书和私钥，同时保存为 PEM 和 DER 格式
def save_cert_and_key_fake(cert, private_key, cert_pem_path, key_path, cert_der_path):
    # 保存 PEM 格式的证书
    with open(cert_pem_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.PEM))

    # 保存 DER 格式的证书
    with open(cert_der_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.DER))

    # 保存私钥
    with open(key_path, "wb") as key_file:
        key_file.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))


def delete_files(file_paths):
    """
    删除指定路径的文件。
    
    :param file_paths: 文件路径的列表
    """
    for file_path in file_paths:
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
                print(f"文件 {file_path} 已删除。")
            except Exception as e:
                print(f"删除文件 {file_path} 时发生错误: {e}")
        else:
            print(f"文件 {file_path} 不存在。")


# 主函数
def gen_fake_cert(sni,intermediate_private_key,intermediate_cert,website_private_key):
    # 文件路径
    source_cert_path = "/home/unumtu/Desktop/TLS/new/certs/"+sni+"_original_cert.crt"  # 从第一段代码获取的证书路径
    intermediate_key_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.key"
    intermediate_cert_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.crt"
    output_cert_pem_path = "/home/unumtu/Desktop/TLS/new/certs/"+sni+"_website_cert.crt"  # PEM 格式证书
    output_cert_der_path = "/home/unumtu/Desktop/TLS/new/certs/"+sni+"_cert.der"  # DER 格式证书        #SNI + _cert.der
    output_key_path = "/home/unumtu/Desktop/TLS/new/certs/website_private.key"

    # 加载二级 CA 私钥和证书

    # 从第一段代码获取的证书提取字段
    subject, issuer, validity_start, validity_end, extensions = extract_cert_fields(source_cert_path,intermediate_cert_path)

    

    # 使用二级 CA 签发网站证书，替换字段
    website_cert = sign_website_cert_with_custom_fields(
        subject, issuer, validity_start, validity_end, extensions,
        website_private_key.public_key(), intermediate_private_key
    )

    # 保存新证书和私钥，同时保存为 DER 格式
    save_cert_and_key_fake(website_cert, website_private_key, output_cert_pem_path, output_key_path, output_cert_der_path)
    # 示例使用：
    file_paths_to_delete = [
        "/home/unumtu/Desktop/TLS/new/certs/"+sni+"_original_cert.crt",  # 需要删除的文件1
        "/home/unumtu/Desktop/TLS/new/certs/"+sni+"_website_cert.crt"    # 需要删除的文件2
    ]
    delete_files(file_paths_to_delete)
    print("[##]新网站证书（PEM 和 DER 格式）以及私钥已生成并保存！")
    return output_cert_der_path


'''
伪造证书模块结束
'''



def CertModule(SNI):
    """
    如果证书存在，直接返回证书内容
    根据客户端的SNI请求真实服务器的证书
    调用system请求
    调用openssl命令行工具转换证书格式
    存储到对应路径中

    默认根证书和私钥文件路径，可在gen_subca()函数中修改
    root_key_path = "/home/unumtu/Desktop/TLS/new/certs/root_ca.key"
    root_cert_path = "/home/unumtu/Desktop/TLS/new/certs/root_ca.crt"
    """
    source_cert_path = "/home/unumtu/Desktop/TLS/new/certs/"+SNI+"_original_cert.crt"
    process = subprocess.Popen(['python3', 'certModule_get.py', SNI, source_cert_path]) #[12.12]采用非阻塞处理子进程证书，加速
    
    gen_intermediate_ca() #生成二级证书
    intermediate_key_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.key"
    intermediate_cert_path = "/home/unumtu/Desktop/TLS/new/certs/intermediate_ca.crt"
    intermediate_private_key, intermediate_cert = load_intermediate_ca(intermediate_key_path, intermediate_cert_path)
    output_key_path = "/home/unumtu/Desktop/TLS/new/certs/website_private.key"   
    # 生成网站私钥
    website_private_key = generate_website_private_key(output_key_path)
    process.wait()
    output_cert_der_path = gen_fake_cert(SNI, intermediate_private_key, intermediate_cert,website_private_key) #伪造证书
    return output_cert_der_path


if __name__ == '__main__':
    CertModule("www.bilibili.com")



