import socket
from TLS_prep import *
from certModule import CertModule

class SSL_v2_HandshakeStateMachine:         #状态机,设置timeout？
    def __init__(self, ADDR, sendqueue):
        self.addr = ADDR
        self.sendqueue = sendqueue      #透明代理所有线程共享的发送队列
        self.state = SSL_HANDSHAKE_v2_STATES['HELLO_REQUEST']
        self.tls_session = tlsSession()
        #self.tls_session.   
        self.SNI = ""
        self.certs = []     #should be implemented
        self.ciphers = 0    
        self.ciphersuite = None     #will be a class
        self.inqueuebuf = [()]*3 #是一个存储客户端消息的结构。0，ckx；1，ccspec；2，finished；3，appdata；
                                #服务端需要在012全满的情况下才开始处理，否则判定为失序。
                                #当完成握手后，这个结构将用于处理fragment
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
        self.fragment_len = None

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
        elif type == 22:
            self.messagelist.append(ori)            #握手期间除了ccspec的所有消息
        msglen= len(ori)
        tot_len = struct.pack("!H", msglen)
        nn_raw = pack_type + tot_len + ori

        return nn_raw
    
    def _parse_tls_sni(self,pkt):
            # 获取扩展部分
        sni = pkt['TLS Extension - Server Name']
        return raw(sni.servernames[0])[3:].decode()
    

    def _decider_cipher_fromname(self, s):
        """选择套件的逻辑
        """
        if 'ECDHE' in s and 'RSA' in s and 'GCM' in s:
            if hasattr(suites, s):
                cls = getattr(suites, s)        #get the class of the cipher
                self.ciphersuite = cls()
                #print("[*]selected cipher:", self.ciphersuite)
            return 1
        return None

    def _decider_quel_cipher(self, cipherlist):
        #根据客户端的cipherlist，选择一个合适的cipher
        #目前只支持ECDHE-RSA
        for cipher in cipherlist:
            c = cipher
            try:
                s = 'TLS_'+registry.TLS_CIPHER_SUITE_REGISTRY[c]
            except:
                continue
            if self._decider_cipher_fromname(s) is not None:
                break

        #s = registry.TLS_CIPHER_SUITE_REGISTRY[self.ciphers]
        #一口气决定完所有密码相关的操作，如prf，块大小，。。
        
        #根据套件判断选择什么kx算法
        if 'ECDHE' in s:            #[DEBUG] 2024.12.24 存在问题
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
                if isinstance(_msg[1], bytes):
                    rawstr += self._mk_TLS_record(_msg[1], type=_msg[0])
                else:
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
            #print("[X]we haven't support ecdsa yet")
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
            #print(pkt)
            print('____')

    def _distinguish_three_pkts(self, pktlist):
        #本内建方法需要分辨客户端发送的三连包，并且以对象的形式返回一个3元组
        #如果没有三个，则需要通知主程序存储并等待。？？？
        #目前先假设是一个三连包
        for pkt_elem in pktlist:
            if pkt_elem[0] == "change_cipher_spec":       #ccspec
                self.inqueuebuf[1] = (20, pkt_elem[1])
            elif pkt_elem[2] == "application_data":   #enc-ed finished
                self.inqueuebuf[2] = (22, pkt_elem[1])
            elif pkt_elem[0] == "handshake":   #ckx
                self.inqueuebuf[0] = (22, pkt_elem[1])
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
        #print("会话密钥cipher_secret", cipher_secret.hex())
        #print("会话密钥cipher_oppo_secret", cipher_oppo_secret.hex())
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
            #print("[#]Block cipher key deviation, mind there is no IV")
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
            #print("[#]AEAD cipher key deviation")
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
            #print("[X] padding length is too long")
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
        此函数输入完整明文（注意，含有消息头），输出完整密文
        """
        if layertype == 22:
            seq = 0
        elif layertype == 23:
            self.enc_seq += 1
            seq = self.enc_seq
        else:
            #print("[X]unknown layer type")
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
            print("[***] appdata sequence: ", self.SNI, self.dec_seq)
            eiv = ciphertext[0:self.cipher_header_len]
            ciphertext = ciphertext[self.cipher_header_len:]     #remove the eiv
            Flag = True
            while Flag:         #this used to be a module to guess the right sequence
                _add_data = (struct.pack("!Q", seq) +
                    pkcs_i2osp(layertype, 1) +
                    pkcs_i2osp(0x0303, 2))
                try:
                    dec = self._dec_cipher.auth_my_decrypt(_add_data, ciphertext)
                    #self._dec_cipher.decrease_eiv()     #[DEBUG 2025.1.6]唔，这次不算
                    Flag = False
                except:
                    init_seq = pkcs_os2ip(self._oppo_nonce_explicit_init)
                    eiv_seq = pkcs_os2ip(eiv)
                    _seq = eiv_seq - init_seq
                    if _seq == seq:
                        return None
                    print("[X]from tls AeadERROR: i have no idea why:>", init_seq, eiv_seq, _seq, seq)
                    eiv = self._dec_cipher.lookinto()
                    print("[DEBUG]", eiv, eiv_seq)
                    #Flag = False
                    self.dec_seq = _seq
                    seq = _seq              #启发式尝试解密
                
        elif self._dec_cipher.type == "stream":
            pass
        elif self._dec_cipher.type == "block":
            dec = self._dec_cipher.my_decrypt(ciphertext)
            dec = self._rm_pad(dec)
            dec = dec[0:-self.mac_len]

        else:
            print("[X] sorry we haven't implemented yet, maybe is added then?")
        return dec     


    def handle_client_hello(self, payload):
        """
        处理raw payload为Client Hello的包
            决定密码套件
            提取SNI
        """
        # it is for the msglist
        pkt = TLS(payload)
        self.messagelist.append(payload[5:])   #remove the TLS header
        # pak1:client hello
        #[DEBUG] 2024.12.12 某些包无法拿到session
        try:
            self.tls_session = pkt.tls_session.mirror()
        except:
            #pkt.show()
            raise BaseException("[X] unsupported type of c-h")
            
        #提取SNI
        try:
            self.SNI = self._parse_tls_sni(pkt)
        except:
            print("[X] no SNI")
            return ('ERROR', 0)

        #提取密码套件
        try:
            self.ciphers = self._decider_quel_cipher(pkt.msg[0].ciphers)
        except ValueError:
            print("[X] not a ch")
            return ("ERROR", 0)

        return self.send_server_hello()

    def send_server_hello(self):
        """
        构造server hello包
        构造必要扩展
        发送
        记录状态
        """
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
        self._send_hanshake_msg(ssh2)

        self.tls_session = server_hello2.tls_session
        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_HELLO']
        return self.send_server_certificate()
        

    def send_server_certificate(self):
        """
        构造证书
        发送证书
        """
        path_crt = f"./certs/{self.SNI}_cert.der"
        #[DEBUG] 2024.12.16
        #path_crt = "/home/unumtu/Desktop/TLS/new/certs/original_cert.crt"
        if not os.path.exists(path_crt):
            path_crt = CertModule(self.SNI)
        if path_crt is None:
            return ("END",0)
        with open(path_crt, "rb") as cert_file:
            cert_data = cert_file.read()
        cert1_len=len(cert_data)
        cert1=Cert(cert_data)

        self.tls_session.server_certs = [(cert1_len, cert1)]
        server_cert = TLSCertificate(certs=self.tls_session.server_certs) # certslen=cert1_len+3,msglen=cert1_len+6
        cert2=self._mk_TLS_record(raw(server_cert))             #pak3:certificate
        self._send_hanshake_msg(cert2)

        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_CERTIFICATE']
        return self.send_server_key_exchange()

    def send_server_key_exchange(self):
        """
        
        为了进行密钥交换，需要生成EDH参数（没办法，只能自己先构造，然后传到session里面）
        
        输出：serverkeyexchange消息的raw

        tst.selected_sig_alg
        """    

        pak1 = self._mk_TLS_kx()
        pak2 = self._mk_TLS_record(raw(TLSServerHelloDone()))       #pak5:server hello done
        send_buf = self._mk_a_compile_msg([(22, TLS(pak1, tls_session=self.tls_session)), (22, TLS(pak2, tls_session=self.tls_session))], self.tls_session)
        self.tls_session = send_buf.tls_session     #critical
        self.messagelist.pop()      #_mk_a_compile_msg会额外增加两个内容
        self.messagelist.pop()

        self._send_hanshake_msg(pak1+pak2)
        self.state = SSL_HANDSHAKE_v2_STATES['SERVER_HELLO_DONE']
        return ("IN_HANDSHAKE", 0)


    def handle_client_key_exchange(self, pktlist):
        """
        pktlist：由parse_data得到的列表，包含ckx，ccspec，finished
        check if there is full msg to make the handshake
        一般是3个一起，ckx，ccspec，finished
        否则pass
        """
        self._distinguish_three_pkts(pktlist)
        # the following step seems to be silly
        tempbuf = self._mk_a_compile_msg(self.inqueuebuf, self.tls_session.mirror())    
        #pak6: client key exchange
    
        self.tls_session = tempbuf.tls_session.mirror()
        #print("[#]主密钥:")
        #print(self.tls_session.master_secret.hex())
        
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
        """
        self.messagelist.append(self.tls_session.handshake_messages[-1])
        解密的client finished

        self._show_session_info()
        """

        handshake_msg = b"".join(self.messagelist)
        verify_data = self._prf.compute_verify_data("server", "write", handshake_msg, self.tls_session.master_secret)

        #print("[##] verify_data:", verify_data.hex())
        fin_raw = b"\x14\x00\x00\x0c" + verify_data     #完整明文
        enc_server_finished = self._mk_encryption(fin_raw)
        pak2 = self._mk_TLS_record(enc_server_finished, type=22)

        self._send_hanshake_msg(pak1+pak2)
        self.state = SSL_HANDSHAKE_v2_STATES['HANDSHAKE_COMPLETED']
        return ("HANDSHAKE_SUCCESS",self.SNI)

    def session_established(self, lays):
        """
        连接建立完毕，准备解密应用层数据。
        如果遭遇分片，应该存入inqueuebuf，等到内容恰好满了则开始解密
        """
        #print("[#]received one application data")
        if self.tls_session is not None:
            self.tls_session = None
            self.certs = []
        recs = []
        #print(_msg)
        for p in lays:
            _, payload, __ = p
            if _ == "application_data":
                if __[0] == "fragmented":
                    self.fragment_len = __[1]
                    self.inqueuebuf = b""               #初始化一个空的暂存区
                    print("[@] DEBUG: fraged precursor:",self.SNI)
                    self.inqueuebuf += payload          #没有被截断头部
                    return ("FRAGMENTED", 0)
                plain_msg = self._mk_decryption(payload, layertype=23)         #解密应用层数据，注意和握手层数据使用的layertype区分开
                if plain_msg == None:
                    print("[X]unsolved decryption! so why?", self.SNI, payload)
                else:
                    recs.append(plain_msg)
        return (recs, 0)

    def handle_alert(self, pkt):
        # 处理alert
        print('[!]ALERT')
        return ("END",0)

    # 处理意外的消息    
    def handle_unexpected_message(self,pkt):
        # 处理意外的消息
        print('[X]unexpected message',pkt, self.state)
        return ("END",0)

    def _send_hanshake_msg(self, msg):
        """
        发送握手消息
        """
        self.sendqueue.put((self.addr,msg))
    
    def send_data(self, data):
        """
        发送应用层数据
        """
        e_data = self._mk_encryption(data, layertype=23)
        msg = self._mk_TLS_record(e_data, 23)
        self.sendqueue.put((self.addr,msg))

    def handle_fragment(self, pkt):
        """
        如果收到一个fragment的后续残片（首片由handle_data处理）
        需要跟buffer中的其他残片重组，注意，由于tcp是有序的，因此，残片也是有序的。
        """
        if self.state == SSL_HANDSHAKE_v2_STATES['HANDSHAKE_COMPLETED']:
            if self.fragment_len is not None:
                self.inqueuebuf += pkt
                if len(self.inqueuebuf) == self.fragment_len:
                    print("[$$$]in fragment rebuild", self.fragment_len)
                    plain_msg = self._mk_decryption(self.inqueuebuf, layertype=23)
                    if plain_msg is not None:
                        return ([plain_msg], 0)
                    else:
                        raise Exception("[X]still no good AEAD??", self.inqueuebuf)
                else:
                    l1 = len(self.inqueuebuf)
                    print(f"[$$$]{self.SNI}still fragment rebuild",l1,self.fragment_len)
                    if l1 > self.fragment_len:
                        self.inqueuebuf = b''           #重组失败，数据肯定不能解密
                        return ("IN_REASSEMBLE", -1)
                    return ("IN_REASSEMBLE",0)
            else:
                print("[X] unsupported fragment")
                return("ERROR", 0)
        else:
            print("[X] unsupported fragment")
            return("ERROR", 0)


    def handle_data(self, pkt):        
        """
        根据当前状态调用相应的处理函数
        需要获得这个包里面是什么类型的数据？
            可以通过枚举一个大包中所有的msg记录的type字段判断。
            一个包可能有不止一个数据段。
            返回一个列表，按照包的时序排列。
        例如，如果是Client Hello消息，则调用handle_client_hello()函数进行处理
        """
        lays = parse_data(pkt)
        states = [t[2] for t in lays]
        types = [t[0] for t in lays]
        if 'client_hello' in states and self.state == SSL_HANDSHAKE_v2_STATES['HELLO_REQUEST']:
            return self.handle_client_hello(pkt)
        elif "client_key_exchange" in states and self.state >= SSL_HANDSHAKE_v2_STATES['SERVER_HELLO_DONE'] and self.state < SSL_HANDSHAKE_v2_STATES['CLIENT_FINISHED']:
            return self.handle_client_key_exchange(lays)
        elif "application_data" in types and self.state == SSL_HANDSHAKE_v2_STATES['HANDSHAKE_COMPLETED']:
            # appdata
            return self.session_established(lays)
        elif "alert" in states:
            # 处理alert
            return self.handle_alert(pkt)
        else:
            print("[DEBUG***]:",states)
            return self.handle_unexpected_message(pkt)



if __name__ == '__main__':
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(("192.168.107.1", 8888))
    server_socket.listen(1)
    client_socket, addr = server_socket.accept()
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
                raise Exception("error")
