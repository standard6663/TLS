import socket
from scapy.layers.inet import IP, TCP  # 导入IP和TCP模块
from scapy.layers.tls.record import *
from scapy.layers.tls.handshake import *
from scapy.layers.tls.session import *
from scapy.layers.tls.cert import *
from scapy.layers.tls.crypto import *
import ssl
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa, padding
from scapy.layers.x509 import X509_Cert
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import ssl_tls_registry as registry
import suites
import sig_entries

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
_tls_handshake_type = {0: "hello_request", 1: "client_hello",
                       2: "server_hello", 3: "hello_verify_request",
                       4: "session_ticket", 6: "hello_retry_request",
                       8: "encrypted_extensions", 11: "certificate",
                       12: "server_key_exchange", 13: "certificate_request",
                       14: "server_hello_done", 15: "certificate_verify",
                       16: "client_key_exchange", 20: "finished",
                       21: "certificate_url", 22: "certificate_status",
                       23: "supplemental_data", 24: "key_update"}

_tls_type = {20: "change_cipher_spec",
             21: "alert",
             22: "handshake",
             23: "application_data"}


class SSL_v2_HandshakeStateMachine:         #状态机,设置timeout？
    def __init__(self):
        self.state = SSL_HANDSHAKE_v2_STATES['HELLO_REQUEST']
        self.tls_session = tlsSession()
        #self.tls_session.   
        self.SNI = ""
        self.certs = []     #should be implemented
        self.ciphers = 0    
        self.ciphersuite = None     #will be a class
        self.inqueuebuf = [()]*3 #是一个存储客户端消息的哈希表。0，ckx；1，ccspec；2，finished；3，appdata；
                                #服务端需要在012全满的情况下才开始处理，否则判定为失序。
        self.ext=[]
        self._prf = None         #PRF 函数类
        self.kx_alg = 'DH'        #kx算法，目前只支持ECDHE
        self.hash = 'sha256'     #hash算法
        self.hmac = None         #hmac算法
        self.mac_len = 0         #mac长度

        self.sig = 'RSA'         #签名算法

        self.tls_version = 0x0303
        self._enc_cipher = None  #加密算法类
        self._dec_cipher = None  #解密算法类
        self._oppo_nonce_explicit_init = None  #对手nonce的初始化，用于AEAD。不像服务端的nonce，客户端的是一个随机值
        self._oppo_iv_explicit_init = None  #对手iv的初始化，用于CBC。
        self.cipher_header_len = 0  #加密数据可能包含和明文无关的首部，需要剔除

        self.messagelist = []   #储存整个会话的所有消息，用于计算vdata
        self.enc_seq = 0       #记录加密序列号
        self.dec_seq = 0       #记录解密序列号


    def _mk_TLS_record(self, msg,type=22):
        """
        TLS 的构造函数输入必须是bytes，输出一个raw数据包
        """
        #TLS 的构造函数输入必须是字节串，输出一个raw
        #仅握手层需要额外构造一个122头+13头的双首部
        #appmsg是一个首部为23的，ccspec是一个首部为20的。
        #整个数据包按照直接堆叠，不需要制造新头
        #输入一个TLS握手数据包，为其增加首部（其他的有没有头需要商榷）

        ori = msg  ##fatal :: _mk_TLS_record() needs a bytes object as input

        pack_type = bytes([type])+bytes([0x03, 0x03])
        if type == 20:
            return pack_type+bytes([0x00, 0x01, 0x01])
        if type == 22:
            self.messagelist.append(ori)            #握手期间除了ccspec的所有消息
        msglen= len(ori)
        tot_len = struct.pack("!H", msglen)
        nn_raw = pack_type + tot_len + ori

        return nn_raw
    
    def _parse_data(self, layer):     #parse TLS application data one by one
        current_layer = layer
        if not isinstance(current_layer, TLS):
            print("[X] it is not a TLS?", raw(layer), type(layer))
            return None
        ret = []
        while current_layer:
            #extract type from TLS header(1+3)
            if not isinstance(current_layer, TLS):
                break
            msgtype = int(raw(current_layer)[0])    #is TLS header 但是加密内容会被raw自动修改成appdat
            try:
                tlstype_str = _tls_type[msgtype]
                type_b = raw(current_layer.msg[0])[0]
                msgtype_str = 0
                if tlstype_str == "application_data":
                    msgtype_str = "application_data"
                elif tlstype_str == "change_cipher_spec":
                    msgtype_str = "change_cipher_spec"
                else:
                    msgtype_str = _tls_handshake_type[int(type_b)]
                ret.append((tlstype_str, current_layer.msg[0], msgtype_str))  #20-23,without TLS header,handshake type
            except KeyError:
                print("the following is padding")
                return ret
            if hasattr(current_layer, "payload"):
                current_layer = current_layer.payload
            else:
                break
        return ret

    def _decider_cipher_fromname(self, s):
        """选择套件的逻辑
        """
        if 'ECDHE' in s and 'RSA' in s and 'GCM' in s and 'SHA384' in s:
            if hasattr(suites, s):
                cls = getattr(suites, s)        #get the class of the cipher
                self.ciphersuite = cls()
                print("[*]selected cipher:", self.ciphersuite)
            return 1
        return None

    def _decider_quel_cipher(self, cipherlist):
        #根据客户端的cipherlist，选择一个合适的cipher
        #目前只支持ECDHE-RSA
        for cipher in cipherlist:
            c = cipher
            s = 'TLS_'+registry.TLS_CIPHER_SUITE_REGISTRY[c]
            if self._decider_cipher_fromname(s) is not None:
                break
        #pem_to_der('certs/website_cert.crt','certs/website_cert.der')
        # cert1,cert1_len=read_der_certificate('certs/123.der')
        with open("certs/website_cert2.der", "rb") as cert_file:
            cert_data = cert_file.read()
        cert1_len=len(cert_data)
        cert1=Cert(cert_data)

        self.tls_session.server_certs = [(cert1_len, cert1)]
        #s = registry.TLS_CIPHER_SUITE_REGISTRY[self.ciphers]
        #一口气决定完所有密码相关的操作，如prf，块大小，。。
        
        #根据套件判断选择什么kx算法
        if 'ECDHE' in s:
            self.kx_alg = 'ECDHE'
        elif 'DHE' in s:
            self.kx_alg = 'DHE'
        else:
            print("[X]none kx alg specified")

        if 'RSA' in s:
            self.tls_session.server_key = PrivKey('certs/website_private.key')
            self.tls_session.server_rsa_key = self.tls_session.server_key
            self.sig = 'rsa'
        elif 'ECDSA' in s:      #not provided
            self.tls_session.server_key = PrivKey('certs/website_private.key')
            self.sig = 'ecdsa'
        else:
            print("[X]none sig alg specified")

        #decide which hash function to use
        if 'SHA256' in s:
            self.hash = 'sha256'
            self._prf = PRF(hash_name='SHA256', tls_version=0x0303)
        elif 'SHA384' in s:
            self.hash = 'sha384'
            self._prf = PRF(hash_name='SHA384', tls_version=0x0303)
        else:
            self.hash = 'sha256'
            self._prf = PRF(hash_name='SHA256', tls_version=0x0303)

        if "GCM" in s:
            self.cipher_header_len = 8      #显式向量
        elif "CBC" in s:
            if "_128_" in s:
                self.cipher_header_len = 16      #equal to blocksize
            elif "_256_" in s:
                self.cipher_header_len = 32
            else:
                self.cipher_header_len = 16
        else:
            self.cipher_header_len = 0



        """
        if AES-32
        ---self.cipher_block_size
        ---self.cipher_header_len
        """
        #根据套件判断选择什么签名来签署TLS E-kx消息
        tmp_str = self.hash + '+' + self.sig
        self.tls_session.selected_sig_alg = sig_entries._tls_hash_sig[tmp_str]  #sha256+rsa
        
        return c
    

        
    def _mk_a_compile_msg(self, msglist, tls_session=tlsSession()):
        # 构造一个TLS包，包含多个消息
        # 输入一个列表(type(num20-23), TLS消息)，返回一个大TLS包
        rawstr = b''
        for _msg in msglist:
            try:
                rawstr += self._mk_TLS_record(raw(_msg[1]), type=_msg[0])
            except:
                raise("[X]why msglist not in format")
        return TLS(rawstr, tls_session=tls_session)

    def _make_ext(self, pkthello):
        ext=b"\x00\x0b\xff\x01\x00\x01\x00\x00\x0b\x00\x02\x01\x00"     #支持重新协商，支持椭圆曲线的点
        pkthello += ext
        msglen = struct.unpack('!I', b'\x00'+pkthello[1:4])[0] + len(ext)
        new_msglen_bytes = struct.pack('!I', msglen)[1:4]  # 打包并保留最后 3 字节
    
        # 将新的 msglen 替换到 pkthello 的原始位置
        pkthello = pkthello[:1] + new_msglen_bytes + pkthello[4:]
        
        return pkthello

    def _sign_the_kx(self, data):
        """
        仅在Ephermeral key exchange时使用，用于签名服务器的临时公钥。
        """
        if self.sig == 'ecdsa':
            print("[X]we haven't support ecdsa yet")
            pass
        elif self.sig == 'rsa':
            signature = self.tls_session.server_rsa_key.sign(
                data,         #critical:: this is because the server_rsa_key is the scapy object
                'pkcs',                        #so the sign method should be called on it, not using the standard
                self.hash
            )
            return signature
        




    def _mk_TLS_kx(self):
        # 构造一个TLSServerKeyExchange消息
        # 并将公私钥加入session
        # 输出：serverkeyexchange消息的raw
        # 目前只支持ECDHE-RSA和
        
        if self.kx_alg == 'ECDHE':
            private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
            public_key = private_key.public_key()
            pubkeystr = public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint
            )
            self.tls_session.server_kx_privkey = private_key
            self.tls_session.server_kx_pubkey = public_key
            
            #print(pubkeystr)

            params = b"\x03\x00\x17" + b'\x41'+ pubkeystr
            #curve_name = "secp256r1"

            _message_bytes = self.tls_session.client_random + self.tls_session.server_random + params       #finally！！
            signature = self._sign_the_kx(_message_bytes)
            #print(signature)
            sig_header = struct.pack("!H", self.tls_session.selected_sig_alg) + struct.pack("!H", len(signature))       #签名算法的标签需要放到这里
            _skx = raw(TLSServerKeyExchange())
            msglen = struct.unpack('!I', b'\x00'+_skx[1:4])[0] + len(params)+len(signature) + len(sig_header)
            new_msglen_bytes = struct.pack('!I', msglen)[1:4]
            _skx = _skx[0:4] + params + sig_header+signature
            _skx1=_skx[0:1] + new_msglen_bytes + _skx[4:]       
            return self._mk_TLS_record(_skx1)           #pak4: serverkeyexchange

    def _show_session_info(self):
        #msgs = self.tls_session.handshake_messages
        
        for pkt in self.messagelist:
            print(pkt)
            print('____')

    def _distinguish_three_pkts(self, pktlist):
        #本内建方法需要分辨客户端发送的三连包，并且以对象的形式返回一个3元组
        #如果没有三个，则需要通知主程序存储并等待。？？？
        #目前先假设是一个三连包
        for pkt_elem in pktlist:
            if pkt_elem[0] == "change_cipher_spec":       #ccspec
                if isinstance(pkt_elem[1], TLSChangeCipherSpec):
                    self.inqueuebuf[1] = (20, pkt_elem[1])
                else:
                    pass
            elif pkt_elem[0] == "application_data":   #enc-ed finished
                self.inqueuebuf[2] = (22, pkt_elem[1])
            elif pkt_elem[0] == "handshake":   #ckx
                if isinstance(pkt_elem[1], TLSClientKeyExchange):
                    self.inqueuebuf[0] = (22, pkt_elem[1])
                else:
                    pass
            else:
                #其他类型数据，暂时不处理
                pass
    
    def _derive_keys(self):
        """
        is called after the master secret is obtained
        Derive the keys from the master secret and the cipher suite
        """
        cs = self.ciphersuite
        master_secret = self.tls_session.master_secret
        server_random = self.tls_session.server_random
        client_random = self.tls_session.client_random
        # Derive the keys according to the cipher type and protocol version
        key_block = self._prf.derive_key_block(master_secret,
                                              server_random,
                                              client_random,
                                              cs.key_block_len)

        # When slicing the key_block, keep the right half of the material
        skip_first = True       #server to send
        pos = 0
        cipher_alg = cs.cipher_alg      #is a cryptoclass

        # MAC secret (for block and stream ciphers)
        if (cipher_alg.type == "stream") or (cipher_alg.type == "block"):
            start = pos
            if skip_first:
                start += cs.hmac_alg.key_len
                start_skip = pos
            else:
                start_skip = pos + cs.hmac_alg.key_len

            end_skip = start_skip + cs.hmac_alg.key_len
            end = start + cs.hmac_alg.key_len
            mac_secret = key_block[start:end]
            oppo_mac_secret = key_block[start_skip:end_skip]        #the other side, n'importe maintenant 
            #self.debug_repr("mac_secret", mac_secret)
            pos += 2 * cs.hmac_alg.key_len
        else:
            mac_secret = None

        # Cipher secret
        start = pos
        if skip_first:
            start += cipher_alg.key_len
            start_skip = pos
        else:
            start_skip = pos + cipher_alg.key_len

        end = start + cipher_alg.key_len
        end_skip = start_skip + cipher_alg.key_len
        cipher_secret = key_block[start:end]
        cipher_oppo_secret = key_block[start_skip:end_skip]
        print("会话密钥cipher_secret", cipher_secret.hex())
        print("会话密钥cipher_oppo_secret", cipher_oppo_secret.hex())
        if cs.kx_alg.export:
            ###not used yet
            reqLen = cipher_alg.expanded_key_len
            cipher_secret = self.prf.postprocess_key_for_export(cipher_secret,
                                                                client_random,
                                                                server_random,
                                                                self.connection_end,  # noqa: E501
                                                                self.row,
                                                                reqLen)
        #self.debug_repr("cipher_secret", cipher_secret)
        pos += 2 * cipher_alg.key_len

        # Implicit IV (for block and AEAD ciphers)
        start = pos
        if cipher_alg.type == "block":
            if skip_first:
                start += cipher_alg.block_size
                start_skip = pos
            end = start + cipher_alg.block_size
            end_skip = start_skip + cipher_alg.block_size
        elif cipher_alg.type == "aead":
            if skip_first:
                start += cipher_alg.fixed_iv_len
                start_skip = pos
            else:
                start_skip = pos + cipher_alg.fixed_iv_len
            end = start + cipher_alg.fixed_iv_len
            end_skip = start_skip + cipher_alg.fixed_iv_len
        # Now we have the secrets, we can instantiate the algorithms
        if cs.hmac_alg is None:         # AEAD
            self.hmac = None
            #self.mac_len = cipher_alg.tag_len
            pass
        else:
            self.hmac = cs.hmac_alg(mac_secret)     #我们只需要生成自己的hmac，别人的不验证
            self.mac_len = self.hmac.hmac_len

        if cipher_alg.type == "stream":
            cipher = cipher_alg(cipher_secret)
            cipher2 = cipher_alg(cipher_oppo_secret)
        elif cipher_alg.type == "block":
            print("[#]Block cipher key deviation, mind there is no IV")
            iv = os.urandom(cipher_alg.block_size)
            if self._oppo_iv_explicit_init is not None:      #critical!the init value depends on the client's nonce, so on receiving it, the self._oppo_iv_explicit_init should be set
                _iv = self._oppo_iv_explicit_init
            else:
                _iv = os.urandom(cipher_alg.block_size)
            if cs.kx_alg.export:
                reqLen = cipher_alg.block_size
                iv = self._prf.generate_iv_for_export(client_random,
                                                     server_random,
                                                     self.connection_end,
                                                     self.row,
                                                     reqLen)
            cipher = cipher_alg(cipher_secret, iv)
            cipher2 = cipher_alg(cipher_oppo_secret, _iv)
            #print("[##]Block cipher", iv, _iv)
            
        elif cipher_alg.type == "aead":
            print("[#]AEAD cipher key deviation")
            fixed_iv = key_block[start:end]     
            
            oppo_fixed_iv = key_block[start_skip:end_skip]
            nonce_explicit_init = 0
            if self._oppo_nonce_explicit_init is not None:      #critical!the init value depends on the client's nonce, so on receiving it, the self._oppo_nonce_explicit_init should be set
                _nonce_explicit_init = pkcs_os2ip(self._oppo_nonce_explicit_init)
            else:
                _nonce_explicit_init = 0
            #print("[#]this is iv",fixed_iv+nonce_explicit_init.hex(), oppo_fixed_iv+self._oppo_nonce_explicit_init.hex())
            cipher = cipher_alg(cipher_secret, fixed_iv, nonce_explicit_init)
            cipher2 = cipher_alg(cipher_oppo_secret, oppo_fixed_iv, _nonce_explicit_init)      #critical:: this should be the nonce_explict_oppo sent from the client
        #init the cipher
        self._enc_cipher = cipher        #this is the cipher object
        self._dec_cipher = cipher2       #this is the cipher object used by the adversary
    
    def _MAC(self, data):
        """
        CBC: 计算MAC值
        """
        return self.hmac.digest(data)

    def _rm_pad(self, data):
        """
        根据末尾字节的数量，去掉这个数目+1的字节
        """
        blksz = self._enc_cipher.block_size
        pad_len = data[-1]      #?
        if pad_len > blksz:
            print("[X] padding length is too long")
            return None
        return data[:-pad_len-1]


    def _mk_pad(self,data):
        """
        判断总长度，补齐至blocksize的倍数
        """
        blksz = self._enc_cipher.block_size
        pad_len = blksz - ((len(data)+1) % blksz)
        return data + bytes([pad_len]) * (pad_len+1)

    def _mk_encryption(self, plaintext, layertype=22):
        """
        此函数输入完整明文（注意，含有包头），输出完整密文
        """
        if layertype == 22:
            seq = 0
        elif layertype == 23:
            self.enc_seq += 1
            seq = self.enc_seq
        else:
            print("[X]unknown layer type")
            seq = 0
        #每次解密，都需要更新序列号

        """
        aead:additional_data = seq_num + TLSCompressed.type +
                            TLSCompressed.version + TLSCompressed.length;
        cbc: mac =       MAC(seq_num(4) +
                            TLSCompressed.type(1) +
                            TLSCompressed.version(2) +
                            TLSCompressed.length(2) +
                            TLSCompressed.fragment)
            
        """
        write_seq_num = struct.pack("!Q", seq)
        if self._enc_cipher.type == "aead":
            add_data = (write_seq_num +
                pkcs_i2osp(layertype, 1) +
                pkcs_i2osp(0x0303, 2) +
                pkcs_i2osp(len(plaintext), 2))
            #print('[#] this is the additional data', add_data.hex())
            enc = self._enc_cipher.auth_encrypt(plaintext, add_data, 0)
            #print(len(enc))
            return enc  # 返回密文(exiv(8)+ciphertext)
        elif self._enc_cipher.type == "block":
            chdr = b"\x16\x03\x03" + struct.pack("!H", len(plaintext))
            add_data = write_seq_num +chdr+ plaintext
            _mac = self._MAC(add_data)
            _plaintext = self._mk_pad(plaintext + _mac)
            enc = self._enc_cipher.my_encrypt(_plaintext)
            return enc  # 返回密文(iv(blocksize) + ciphertext)
        else:
            print("[X] sorry we haven't implemented yet, maybe is added then?")

    def _mk_decryption(self, ciphertext, layertype=22):
        """
        输入**完整**密文报文，解密。
        aead需要eiv，cbc不需要
        需要分密码类讨论。。目前实现不够。
        """
        if layertype == 22:
            seq = 0
        elif layertype == 23:
            self.dec_seq += 1
            seq = self.dec_seq
        else:
            print("[X]unknown layer type")
            seq = 0
       #每次解密，都需要更新序列号

       #注意，这里需要完善！现在对其他密码套件支持不够，注意输入密文里面没有iv，两个加解密器自动生成。
        if self._dec_cipher.type == "aead":
            """
            aead 
            """
            ciphertext = ciphertext[self.cipher_header_len:]     #remove the eiv
            _add_data = (struct.pack("!Q", seq) +
                pkcs_i2osp(layertype, 1) +
                pkcs_i2osp(0x0303, 2))
            dec = self._dec_cipher.auth_my_decrypt(_add_data, ciphertext)
        elif self._dec_cipher.type == "stream":
            pass
        elif self._dec_cipher.type == "block":
            dec = self._dec_cipher.my_decrypt(ciphertext)
            dec = self._rm_pad(dec)
            dec = dec[0:-self.mac_len]

        else:
            print("[X] sorry we haven't implemented yet, maybe is added then?")
        return dec     


    def handle_client_hello(self, pkt:TLS):
        # it is for the msglist
        self.messagelist.append(raw(pkt)[5:])   #remove the TLS header
        # pak1:client hello

        self.tls_session = pkt.tls_session.mirror()
        #self.ciphers = pkt.msg[0].ciphers[0]       #critical::ciphers should not use the first one
        #self.ciphers = 0xc02c   #'ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'
        self.ciphers = self._decider_quel_cipher(pkt.msg[0].ciphers)

        return self.send_server_hello()

    def send_server_hello(self):
        #构造server hello包
        
        server_version = 0x0303  # 协商TLS 1.2版本
        server_random = struct.pack("!I", int(time.time())) + os.urandom(28)
        #print(os.urandom(28))
        server_hello = TLSServerHello(version=server_version, gmt_unix_time=int.from_bytes(server_random[:4], 'big'), 
                                      random_bytes=server_random[4:], cipher=self.ciphers, sid=os.urandom(32),
                                      )
        # 需要把TLSServerHello打包成TLS结构，然后修改其session
        ss = raw(server_hello)
        sss = self._make_ext(ss)
        
        ssh2 = self._mk_TLS_record(sss)     #pak2:server hello
        server_hello2 = TLS(ssh2, tls_session=self.tls_session)
        #server_hello2.show()
        send_packet(server_hello2)
        self.tls_session = server_hello2.tls_session
        
        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_HELLO']
        return self.send_server_certificate()
        

    def send_server_certificate(self):

        # print(self.certsx[0])
        # print(str(self.certs[0], encoding='utf-8'))
        server_cert = TLSCertificate(certs=self.tls_session.server_certs) # certslen=cert1_len+3,msglen=cert1_len+6
        #server_cert.show()
        cert2=self._mk_TLS_record(raw(server_cert))             #pak3:certificate
        
        client_socket.send(cert2)

        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_CERTIFICATE']
        return self.send_server_key_exchange()

    def send_server_key_exchange(self):    
        #tst.selected_sig_alg
        #为了进行密钥交换，需要生成EDH参数（没办法，只能自己先做，然后传到session里面）
            #该内建方法传参：
            #输出：serverkeyexchange消息的raw
        pak1 = self._mk_TLS_kx()
        pak2 = self._mk_TLS_record(raw(TLSServerHelloDone()))       #pak5:server hello done
        send_buf = self._mk_a_compile_msg([(22, TLS(pak1, tls_session=self.tls_session)), (22, TLS(pak2, tls_session=self.tls_session))], self.tls_session)
        self.tls_session = send_buf.tls_session     #critical
        self.messagelist.pop()      #_mk_a_compile_msg会额外增加两个内容
        self.messagelist.pop()

        client_socket.send(pak1+pak2)
        #client_socket.send(raw(send_buf))
        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_HELLO_DONE']
        return None


    def handle_client_key_exchange(self, pktlist):
        #check if there is full msg to make the handshake
        #一般是3个一起，ckx，ccspec，finished
        #否则pass
        self._distinguish_three_pkts(pktlist)
        # the following step seems to be silly
        tempbuf = self._mk_a_compile_msg(self.inqueuebuf, self.tls_session.mirror())    
        #pak6: client key exchange
    
        self.tls_session = tempbuf.tls_session.mirror()
        print("主密钥:")
        print(self.tls_session.master_secret.hex())
        
        # 密文结构 imexplicit iv(8)+密文+tag(16)
        try:
            if self.cipher_header_len >=2:
                self._oppo_nonce_explicit_init = raw(self.inqueuebuf[2][1])[0:self.cipher_header_len]
        except:
            self._oppo_nonce_explicit_init = None   #不是aead算法
        self._derive_keys()         #根据主密钥导出其他密钥材料

        
        _vdata = raw(self.inqueuebuf[2][1])     
        vdata = self._mk_decryption(_vdata)
        self.messagelist[-1] = vdata      #pak7: client finished要自己算了。。

        pak1 = self._mk_TLS_record("0", type=20)
        #self._show_session_info()
        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_CHANGE_CIPHER_SPEC']
        return self.handle_server_finished(pak1)
    

    def handle_server_finished(self, pak1):
        #self.messagelist.append(self.tls_session.handshake_messages[-1])
        #解密的client finished

        self._show_session_info()

        handshake_msg = b"".join(self.messagelist)
        verify_data = self._prf.compute_verify_data("server", "write", handshake_msg, self.tls_session.master_secret)
        #this is the verify_data!!      #critical: 算错了
        print("[##] verify_data:", verify_data.hex())
        fin_raw = b"\x14\x00\x00\x0c" + verify_data     #完整明文
        enc_server_finished = self._mk_encryption(fin_raw)
        pak2 = self._mk_TLS_record(enc_server_finished, type=22)
        client_socket.send(pak1+pak2)
        self.state = SSL_HANDSHAKE_v2_STATES['HANDSHAKE_COMPLETED']
        return None

    def session_established(self, pkt):
        """
        连接建立完毕，准备解密应用层数据。
        """
        print("[#]received one application data")
        headerlen = 5

        _msg = raw(pkt)[headerlen:]     #header should be removed,保留所有密文字段
        #print(_msg)
        plain_msg = self._mk_decryption(_msg, layertype=23)         #解密应用层数据，注意和握手层数据使用的layertype区分开
        return [plain_msg]


    # 处理意外的消息    
    def handle_unexpected_message(self):
        # 处理意外的消息
        pass

    def handle_data(self, pkt):        #pkt是TLS层,type:class TLS
        # 根据当前状态调用相应的处理函数
        # 需要获得这个包里面是什么类型的数据？
            #可以通过枚举一个大包中所有的msg记录的type字段判断。
            #一个包可能有不止一个数据段。
            #返回一个列表，按照包的时序排列。
        # 例如，如果是Client Hello消息，则调用handle_client_hello()函数进行处理
        lays = self._parse_data(pkt)
        states = [t[2] for t in lays]
        if 'client_hello' in states and self.state == SSL_HANDSHAKE_v2_STATES['HELLO_REQUEST']:
            return self.handle_client_hello(pkt)
        elif "client_key_exchange" in states and self.state >= SSL_HANDSHAKE_v2_STATES['SERVER_HELLO_DONE'] and self.state < SSL_HANDSHAKE_v2_STATES['CLIENT_FINISHED']:
            return self.handle_client_key_exchange(lays)
        elif "application_data" in states and self.state == SSL_HANDSHAKE_v2_STATES['HANDSHAKE_COMPLETED']:
            # appdata
            return self.session_established(pkt)
        else:
            return self.handle_unexpected_message(pkt)


def send_packet(packet):
    msg=raw(packet)
    client_socket.send(msg)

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

if __name__ == '__main__':
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(("192.168.0.112", 8888))
    server_socket.listen(1)
    client_socket, addr = server_socket.accept()
    dic = {}
    context = None
    while True:
        payload = client_socket.recv(1024)
        #print(payload.decode())
        #将payload转换为TLS类型，然后处理
        tmp_record = TLS(payload)
        if tmp_record.haslayer(TLSClientHello):     #首次连接
            context = SSL_v2_HandshakeStateMachine()
            rets = context.handle_data(tmp_record)
            # 所有的握手是没有返回的
            if rets is not None:
                for ret in rets:
                    print(ret.decode())
        else:
            try:
                rets = context.handle_data(tmp_record)
                if rets is not None:
                    for ret in rets:
                        print(ret.decode())
            except:
                raise("error")
