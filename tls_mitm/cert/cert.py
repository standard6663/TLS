import subprocess
import os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime
from ..utils.logger import create_logger  

# 初始化日志管理器
log_manager = create_logger(__name__)

# 生成二级证书模块

def load_root_ca(root_key_path, root_cert_path):
    """
    加载根证书和私钥

    :param root_key_path: 根私钥文件路径
    :param root_cert_path: 根证书文件（格式为.crt）路径
    :return: 根私钥和根证书对象
    """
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


def generate_private_key():
    """
    生成二级 CA 私钥

    :return: 生成的 RSA 私钥对象
    """
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )


def create_intermediate_csr(private_key, common_name="Trust Intermediate CA"):
    """
    创建二级 CA 的证书签名请求（CSR）

    :param private_key: 二级 CA 的私钥，是一个 PrivateKey 对象
    :param common_name: 二级 CA 的常用名称（默认值为 "Trust Intermediate CA"）
    :return: 证书签名请求（CSR）
    """
    # 二级 CA 主题信息
    intermediate_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Shanghai"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Shanghai"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Sectigo Limited"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    # 创建证书签名请求（CSR）
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        intermediate_subject
    ).sign(private_key, hashes.SHA256(), default_backend())

    return csr


def sign_intermediate_ca(csr, root_private_key, root_cert, validity_days=365 * 5):
    validity_start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    validity_end = validity_start + datetime.timedelta(days=validity_days)

    intermediate_public_key = csr.public_key()

    intermediate_cert_builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(root_cert.subject)
        .public_key(intermediate_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(validity_start)
        .not_valid_after(validity_end)
        # 这是 CA 证书 + pathLen=0 表示它下面不能再签中间 CA，只能签叶子
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        # 中间 CA 必须具备签证书/签 CRL 的 key usage
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        # 标识符：SKI/AKI（很常见，很多链构建会依赖）
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(intermediate_public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_cert.public_key()),
            critical=False,
        )
    )

    intermediate_cert = intermediate_cert_builder.sign(
        root_private_key, hashes.SHA256(), default_backend()
    )
    return intermediate_cert


def save_cert_and_key(cert, private_key, cert_path, key_path):
    """
    将证书和私钥保存到文件

    :param cert: 证书对象
    :param private_key: 私钥对象
    :param cert_path: 证书文件路径
    :param key_path: 私钥文件路径
    """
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


def gen_intermediate_ca():
    """
    生成二级证书（格式为.crt）并保存

    该函数会加载根证书和根私钥，生成二级 CA 私钥和证书，并将其保存到指定路径。
    """
    # 根证书和私钥文件路径

    #root_key_path = "./certs/root_ca.key"
    current_dir = os.getcwd()
    root_key_path = os.path.join(current_dir, 'certs', 'root_ca.key')
    absolute_path = os.path.abspath(root_key_path)
    # print(f"绝对路径: {absolute_path}")
    root_cert_path = "./certs/root_ca.crt"
    intermediate_key_path = "./certs/intermediate_ca.key"
    intermediate_cert_path = "./certs/intermediate_ca.crt"

    # # 如果二级证书和私钥已存在，跳过生成过程
    # if os.path.exists(intermediate_cert_path) and os.path.exists(intermediate_key_path):
    #     log_manager.debug("二级 CA 证书和私钥已经存在，跳过生成过程。")
    #     return

    # 加载根证书和根私钥
    root_private_key, root_cert = load_root_ca(root_key_path, root_cert_path)

    # 生成二级 CA 私钥
    intermediate_private_key = generate_private_key()

    # 创建二级 CA 的证书签名请求（CSR）
    intermediate_csr = create_intermediate_csr(intermediate_private_key)

    # 签发二级 CA 证书
    intermediate_cert = sign_intermediate_ca(
        intermediate_csr, root_private_key, root_cert)

    # 保存生成的二级 CA 证书和私钥
    save_cert_and_key(intermediate_cert, intermediate_private_key,
                      intermediate_cert_path, intermediate_key_path)
    log_manager.debug("二级 CA 证书和私钥已生成并保存！")


# 伪造证书模块


def load_intermediate_ca(intermediate_key_path, intermediate_cert_path):
    """
    加载二级 CA 私钥和证书

    :param intermediate_key_path: 二级 CA 私钥路径
    :param intermediate_cert_path: 二级 CA 证书（格式为.crt）路径
    :return: 二级 CA 私钥和证书对象
    """
    with open(intermediate_key_path, "rb") as key_file:
        keyf = key_file.read()
    with open(intermediate_cert_path, "rb") as cert_file:
        certf = cert_file.read()

    intermediate_private_key = serialization.load_pem_private_key(
        keyf,
        password=None,
        backend=default_backend()
    )
    intermediate_cert = x509.load_pem_x509_certificate(
        certf,
        backend=default_backend()
    )

    return intermediate_private_key, intermediate_cert


def generate_website_private_key(output_key_path):
    """
    生成网站私钥，如果私钥已存在则加载现有私钥

    :param output_key_path: 网站私钥保存路径
    :return: 网站私钥对象
    """
    if os.path.exists(output_key_path):
        log_manager.debug("网站私钥已经存在，加载现有私钥。")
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


def extract_cert_fields(source_cert_path, intermediate_cert_path):
    """
    从源证书和二级证书中提取字段

    :param source_cert_path: 源证书（格式为.crt）路径
    :param intermediate_cert_path: 二级证书(格式为.crt)路径
    :return: 提取的证书字段（主题、颁发者、有效期等）
    """
    with open(source_cert_path, "rb") as cert_file:
        source_cert = x509.load_pem_x509_certificate(
            cert_file.read(), default_backend())

    with open(intermediate_cert_path, "rb") as inter_cert_file:
        intermediate_cert = x509.load_pem_x509_certificate(
            inter_cert_file.read(), backend=default_backend())

    subject = source_cert.subject
    issuer = intermediate_cert.subject
    validity_start = source_cert.not_valid_before
    validity_end = source_cert.not_valid_after
    extensions = source_cert.extensions

    return subject, issuer, validity_start, validity_end, extensions


def sign_website_cert_with_custom_fields(
    subject,
    issuer,
    validity_start,
    validity_end,
    extensions,
    public_key,
    intermediate_private_key,
    intermediate_cert,
    *,
    drop_aia_crldp: bool = True,
):
    """
    目标：尽量保持源站证书字段不变，只是用你的 Intermediate CA 重新签发。

    现实约束：
    - issuer / serial / signature 必然变化
    - AKI 必须重建为指向你的 Intermediate CA
    - AIA/CRLDP/Policies/SCT 等扩展若保留，语义可能仍指向原 CA；默认删除 AIA/CRLDP
    """

    website_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)  # 通常应是 intermediate_cert.subject
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(validity_start)
        .not_valid_after(validity_end)
    )

    # OID 常量
    OID_AKI = x509.oid.ExtensionOID.AUTHORITY_KEY_IDENTIFIER
    OID_SKI = x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER
    OID_AIA = x509.oid.ExtensionOID.AUTHORITY_INFORMATION_ACCESS
    OID_CRLDP = x509.oid.ExtensionOID.CRL_DISTRIBUTION_POINTS

    # 复制扩展：跳过必须重建或建议删除的扩展
    for ext in extensions:
        if ext.oid == OID_AKI:
            continue  # 必须重建
        if drop_aia_crldp and ext.oid in (OID_AIA, OID_CRLDP):
            continue  # 内网重签一般不需要保留外部 CA 的 AIA/CRLDP

        # 避免重复 OID（源证书如果异常包含重复扩展会抛错）
        try:
            website_cert = website_cert.add_extension(ext.value, critical=ext.critical)
        except ValueError:
            # 同 OID 重复等情况：直接跳过该扩展，避免整个签发失败
            continue

    # 如果源证书没有 SKI，可以补一个（可选；不想变就不补）
    try:
        website_cert.extensions.get_extension_for_oid(OID_SKI)
    except x509.ExtensionNotFound:
        website_cert = website_cert.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )

    # 重建 AKI：必须指向你的 intermediate
    website_cert = website_cert.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate_cert.public_key()),
        critical=False,
    )

    signed_cert = website_cert.sign(
        intermediate_private_key, hashes.SHA256(), default_backend()
    )
    return signed_cert


def save_cert_and_key_fake(cert, private_key, cert_pem_path, key_path, cert_der_path):
    """
    保存生成的网站证书和私钥，同时保存为 PEM 和 DER 格式

    :param cert: 证书对象
    :param private_key: 私钥对象
    :param cert_pem_path: PEM 格式证书保存路径
    :param key_path: 私钥文件保存路径
    :param cert_der_path: DER 格式证书保存路径
    """
    with open(cert_pem_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.PEM))

    with open(cert_der_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.DER))

    with open(key_path, "wb") as key_file:
        key_file.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))


def delete_files(file_paths):
    """
    删除指定路径的文件

    :param file_paths: 文件路径的列表
    """
    for file_path in file_paths:
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
                log_manager.debug(f"文件 {file_path} 已删除。")
            except Exception as e:
                log_manager.debug(f"删除文件 {file_path} 时发生错误: {e}")
        else:
            log_manager.debug(f"文件 {file_path} 不存在。")


def gen_fake_cert(sni, intermediate_private_key, intermediate_cert, website_private_key):
    """
    生成伪造的网站证书

    :param sni: SNI（服务器名称指示符）
    :param intermediate_private_key: 二级 CA 私钥对象
    :param intermediate_cert: 二级证书对象
    :param website_private_key: 网站私钥对象
    :return: 伪造证书（格式为.der）路径
    """
    # 文件路径
    source_cert_path = f"./certs/original_certs/{sni}_original_cert.crt"
    intermediate_key_path = "./certs/intermediate_ca.key"
    intermediate_cert_path = "./certs/intermediate_ca.crt"
    output_cert_pem_path = f"./certs/{sni}_website_cert.crt"
    output_cert_der_path = f"./certs/{sni}_cert.der"
    output_key_path = "./certs/website_private.key"

    # 从第一段代码获取的证书提取字段
    subject, issuer, validity_start, validity_end, extensions = extract_cert_fields(
        source_cert_path, intermediate_cert_path)

    # 使用二级 CA 签发网站证书
    website_cert = sign_website_cert_with_custom_fields(
        subject, issuer, validity_start, validity_end, extensions,
        website_private_key.public_key(), intermediate_private_key,intermediate_cert
    )

    # 保存新证书和私钥，同时保存为 DER 格式
    save_cert_and_key_fake(website_cert, website_private_key,
                           output_cert_pem_path, output_key_path, output_cert_der_path)

    # 生成 fullchain（leaf + intermediate）
    print(f"[##] 开始生成 fullchain，包含: {output_cert_pem_path} 和 {intermediate_cert_path}")
    fullchain_path = f"./certs/{sni}_fullchain.pem"
    build_fullchain(
        leaf_cert_path=output_cert_pem_path,
        intermediate_cert_path=intermediate_cert_path,  # "./certs/intermediate_ca.crt"
        root_cert_path="./certs/root_ca.crt",
        fullchain_path=fullchain_path,
        include_root=False,  # 常规不带 root；内网需要时可 True
    )
    log_manager.debug(f"[##] fullchain 已生成: {fullchain_path}")
    # 删除临时文件
    file_paths_to_delete = [f"./certs/{sni}_website_cert.crt"]
    delete_files(file_paths_to_delete)

    log_manager.debug("[##] 新网站证书（PEM 和 DER 格式）以及私钥已生成并保存！")
    return output_cert_der_path


def fake_cert(SNI):
    """
    伪造证书并返回证书路径

    :param SNI: 目标服务器的 SNI（服务器名称指示符）
    :return: 伪造的证书（格式为.der）路径
    """
    source_cert_path = f"./certs/original_certs/{SNI}_original_cert.crt"
    process = subprocess.Popen(
        ['python3', 'certmodule_get.py', SNI, source_cert_path])

    gen_intermediate_ca()  # 生成二级证书
    intermediate_key_path = "./certs/intermediate_ca.key"
    intermediate_cert_path = "./certs/intermediate_ca.crt"
    intermediate_private_key, intermediate_cert = load_intermediate_ca(
        intermediate_key_path, intermediate_cert_path)

    website_private_key = generate_website_private_key(
        "./certs/website_private.key")
    process.wait()

    try:
        output_cert_der_path = gen_fake_cert(
            SNI, intermediate_private_key, intermediate_cert, website_private_key)
    except:
        log_manager.debug(f"[X] 无法生成证书: {SNI}")
        return None

    return output_cert_der_path

def build_fullchain(leaf_cert_path, intermediate_cert_path, root_cert_path, fullchain_path, include_root=False):
    with open(leaf_cert_path, "rb") as f:
        leaf = f.read()
    with open(intermediate_cert_path, "rb") as f:
        inter = f.read()
    chain = leaf + b"\n" + inter + b"\n"
    if include_root:
        with open(root_cert_path, "rb") as f:
            root = f.read()
        chain += root + b"\n"

    with open(fullchain_path, "wb") as f:
        f.write(chain)
