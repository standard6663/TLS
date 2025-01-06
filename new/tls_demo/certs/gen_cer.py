from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime

# 1. 加载二级 CA 私钥和证书
def load_intermediate_ca(intermediate_key_path, intermediate_cert_path):
    # 加载二级 CA 私钥
    with open(intermediate_key_path, "rb") as key_file:
        intermediate_private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    
    # 加载二级 CA 证书
    with open(intermediate_cert_path, "rb") as cert_file:
        intermediate_cert = x509.load_pem_x509_certificate(
            cert_file.read(),
            backend=default_backend()
        )
    
    return intermediate_private_key, intermediate_cert

# 2. 生成网站私钥
def generate_website_private_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

# 3. 创建网站证书签名请求 (CSR)
def create_website_csr(private_key, common_name="www.example.com"):
    # 网站证书的主题信息
    website_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Beijing"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Beijing"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Example Website Organization"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),  # 网站域名
    ])
    
    # 创建证书签名请求 (CSR)
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        website_subject
    ).sign(private_key, hashes.SHA256(), default_backend())

    return csr

# 4. 使用二级 CA 签发网站证书
def sign_website_cert(csr, intermediate_private_key, intermediate_cert, validity_days=365):
    # 定义证书有效期
    validity_start = datetime.datetime.now(datetime.UTC)
    validity_end = validity_start + datetime.timedelta(days=validity_days)

    # 生成网站证书
    website_cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(intermediate_cert.subject)  # 由二级 CA 证书签名
        .public_key(csr.public_key())  # 从 CSR 中提取的公钥
        .serial_number(x509.random_serial_number())
        .not_valid_before(validity_start)
        .not_valid_after(validity_end)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),  # 标识为终端实体证书，而非 CA
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)]),
            critical=False,
        )
        .sign(intermediate_private_key, hashes.SHA256(), default_backend())
    )

    return website_cert

# 5. 保存生成的网站证书和私钥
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
    # 二级 CA 证书和私钥文件路径
    intermediate_key_path = "C:/Users/10544/Desktop/TLS/gpt/intermediate_ca.key"
    intermediate_cert_path = "C:/Users/10544/Desktop/TLS/gpt/intermediate_ca.crt"
    
    # 加载二级 CA 私钥和证书
    intermediate_private_key, intermediate_cert = load_intermediate_ca(intermediate_key_path, intermediate_cert_path)
    
    # 生成网站私钥
    website_private_key = generate_website_private_key()
    
    # 创建网站的证书签名请求 (CSR)
    website_csr = create_website_csr(website_private_key, common_name="www.example.com")
    
    # 使用二级 CA 签发网站证书
    website_cert = sign_website_cert(website_csr, intermediate_private_key, intermediate_cert)
    
    # 保存生成的网站证书和私钥
    save_cert_and_key(website_cert, website_private_key, "C:/Users/10544/Desktop/TLS/gpt/website_cert.crt", "C:/Users/10544/Desktop/TLS/gpt/website_private.key")
    print("网站证书和私钥已生成并保存！")

if __name__ == "__main__":
    main()
