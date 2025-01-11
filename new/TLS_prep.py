import struct
import ssl_tls_registry as registry
import suites
import sig_entries
from scapy.layers.tls.record import *
from scapy.layers.tls.handshake import *
from scapy.layers.tls.session import *
from scapy.layers.tls.cert import *
from scapy.layers.tls.crypto import *

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa, padding
from scapy.layers.x509 import X509_Cert
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_tls_type = {20: "change_cipher_spec",
             21: "alert",
             22: "handshake",
             23: "application_data"}

_tls_handshake_type = {0: "hello_request", 1: "client_hello",
                       2: "server_hello", 3: "hello_verify_request",
                       4: "session_ticket", 6: "hello_retry_request",
                       8: "encrypted_extensions", 11: "certificate",
                       12: "server_key_exchange", 13: "certificate_request",
                       14: "server_hello_done", 15: "certificate_verify",
                       16: "client_key_exchange", 20: "finished",
                       21: "certificate_url", 22: "certificate_status",
                       23: "supplemental_data", 24: "key_update"}

SSL_HANDSHAKE_v2_STATES = {
    'HELLO_REQUEST': 0,
    'CLIENT_HELLO': 1,
    'SERVER_HELLO': 2,
    'SERVER_CERTIFICATE': 3,
    'SERVER_KEY_EXCHANGE': 4,
    'SERVER_HELLO_DONE': 5,
    'CLIENT_KEY_EXCHANGE': 6,
    'CHANGE_CIPHER_SPEC': 7,
    'CLIENT_FINISHED': 8,
    'SERVER_CHANGE_CIPHER_SPEC': 9,
    'SERVER_FINISHED': 10,
    'HANDSHAKE_COMPLETED': 11
}

def is_TLS(payload):
    """
    判断一个TCP载荷是否为TLS协议报文，并判断版本，不要import scapy
    [DEBUG] 2024.12.10
    TLS判断版本是根据内部来的
    """
    #print(payload[5:])
    if len(payload) < 9:
        return -1
    
    content_type = payload[0]
    version_major = payload[1]
    version_minor_peu = payload[2]
    
    # 判断内容类型和版本是否合法
    if content_type not in (20, 21, 22, 23) or version_major != 3:
        return -1
    elif content_type == 23:        #密文
        return version_minor_peu-1
    else:
        sub_head_1 = payload[5+4]
        version_minor = payload[5+5]
        if version_minor_peu > version_minor:
            return -1
        else:
            if version_minor == 3:
                return 2
            elif version_minor == 4:
                return 3
            else:
                return -1

def parse_data(payload):
    """
    payload 是raw tcp payload，包含TLS header
    将一个完整的TLS报文拆分为多个记录，并返回一个列表
        #20-23,payload without TLS header,handshake type
        ( , , )
    """
    len_left = len(payload)
    pointer = 0
    records = []
    while pointer < len_left:
        # 读取记录类型
        #print("pointer:", pointer)
        record_type = payload[pointer]
        record_type_str = _tls_type[record_type]
        # 读取记录长度
        #print("record_type:", record_type_str)
        record_len = struct.unpack("!H", payload[pointer+3:pointer+5])[0]
        #print("record_len:", record_len)
        # 读取记录类型
        record_type = payload[pointer]
        pointer += 5
        # 读取记录内容
        record_content = payload[pointer:pointer+record_len]
        if record_type == 22:
            try:
                s = record_content[0]
                len_raw = struct.unpack('!H',record_content[2:4])[0]
                if len_raw != record_len - 4:
                    a = 0/0
                handshake_type_str = _tls_handshake_type[s]
            except ZeroDivisionError:
                handshake_type_str = "application_data"
            except KeyError:
                raise ValueError("[X] unknown message type!")
            #print("  handshake_type:", handshake_type_str)
        if record_type == 23:
            #print("  application_data")
            handshake_type_str = "application_data"
        if record_type == 20:
            #print("  change_cipher_spec")
            handshake_type_str = "change_cipher_spec"
        if record_type == 21:
            #print("  alert")
            handshake_type_str = "alert"
        
        pointer += record_len
        if pointer > len_left and record_type_str == "application_data":
            print("[$$] a packet has been reassembled, this is the precursor")
            handshake_type_str = ("fragmented", len_left-5)         #this is a fragment
        records.append((record_type_str, record_content, handshake_type_str))
    return records
            
if __name__ == '__main__':
    with open("02_srv.raw", "rb") as f:
        raw = f.read()
    print(raw)
    print(parse_data(raw))