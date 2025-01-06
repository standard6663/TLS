from suites import TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
from scapy.layers.tls.crypto import *
"""
clss = TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256()
cipher_alg = clss.cipher_alg

print(clss.key_block_len)
print("hamc:",clss.hmac_alg.key_len)

print("key:",clss.cipher_alg.key_len)
print("block_size:",clss.cipher_alg.block_size)

def div(s):
    print(s[0:32])
    print(s[32:])
"""

from soc import *

def str2bytes(st):
    bytes_data = bytes.fromhex(st)
    return bytes_data

mach = SSL_v2_HandshakeStateMachine()
mach.ciphersuite = TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
mach.hash = 'sha384'
mach._prf = PRF(hash_name='SHA384', tls_version=0x0303)
mach.cipher_header_len = 8
with open("ciphertext.txt",'r') as f:
    s = f.read()
miwen = str2bytes(s)
mach.tls_session.master_secret = str2bytes("1da5a6d672085b43b7f61d6d33f3f6ee8c7d85419da674913dab9b37468de0242c17c2452b82d70368d2e3d7745e2801")
mach.tls_session.client_random = str2bytes("673bfb8395a4b97351f31070b906916f2e699cf95939514802e3ef6d986f4d5f")
mach.tls_session.server_random = str2bytes("3f93d711b31dbb4d329249e5f7b5d2bdefb946e87f835e5f444f574e47524401")
mach._oppo_nonce_explicit_init = miwen[0:8]
mach.dec_seq = 0

mach._derive_keys()
ss = mach._mk_decryption(miwen, layertype=23)
print(ss)
