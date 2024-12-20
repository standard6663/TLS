from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime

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

# 主函数
def main():
    # 根证书和私钥文件路径
    root_key_path = "C:/Users/10544/Desktop/TLS/gpt/root_ca.key"
    root_cert_path = "C:/Users/10544/Desktop/TLS/gpt/root_ca.crt"
    
    # 加载根证书和根私钥
    root_private_key, root_cert = load_root_ca(root_key_path, root_cert_path)
    
    # 生成二级 CA 私钥
    intermediate_private_key = generate_private_key()
    
    # 创建二级 CA 的证书签名请求 (CSR)
    intermediate_csr = create_intermediate_csr(intermediate_private_key)
    
    # 签发二级 CA 证书
    intermediate_cert = sign_intermediate_ca(intermediate_csr, root_private_key, root_cert)
    
    # 保存生成的二级 CA 证书和私钥
    save_cert_and_key(intermediate_cert, intermediate_private_key, "C:/Users/10544/Desktop/TLS/gpt/intermediate_ca.crt", "C:/Users/10544/Desktop/TLS/gpt/intermediate_ca.key")
    print("二级 CA 证书和私钥已生成并保存！")

if __name__ == "__main__":
    main()
