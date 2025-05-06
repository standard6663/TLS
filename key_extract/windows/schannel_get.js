// 用于记录密钥到日志文件
var keylog = function (s) {
    console.log(s);
    var f = new File("C:\\Windows\\schannel_key.log", "a+"); //由于frida无法获取项目相对路径，只能写成绝对路径
    //var f = new File("schannel_key.log", "a+"); 相对lsass.exe的路径
    f.write(s + "\n");
    f.close();
};


// 将字节数组转换为十六进制字符串
var buf2hex = function (buffer) {
    return Array.prototype.map.call(new Uint8Array(buffer), function (x) {
        return ('00' + x.toString(16)).slice(-2);
    }).join('');
};

// TLS 1.2和TLS 1.3中的client_random缓存
var client_randoms = {};

// 用于去重TLS 1.2的日志记录（存储 <client_random, master_key> 的组合）
var logged_tls12 = {};

// TLS 1.3的密钥缓存，按client_random分类
var key_cache = {};

// TLS 1.3：写入日志
var write_tls13_to_keylog = function (client_random) {
    if (key_cache[client_random]) {
        var secrets = key_cache[client_random];
        if (secrets.handshake_client && secrets.handshake_server &&
            secrets.traffic_client && secrets.traffic_server &&
            secrets.exporter_secret) {
            
            // 按顺序写入日志文件
            keylog("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + client_random + " " + secrets.handshake_client);
            keylog("SERVER_HANDSHAKE_TRAFFIC_SECRET " + client_random + " " + secrets.handshake_server);
            keylog("CLIENT_TRAFFIC_SECRET_0 " + client_random + " " + secrets.traffic_client);
            keylog("SERVER_TRAFFIC_SECRET_0 " + client_random + " " + secrets.traffic_server);
            keylog("EXPORTER_SECRET " + client_random + " " + secrets.exporter_secret);

            // 清除缓存
            delete key_cache[client_random];
        }
    }
};

// TLS 1.2：解析参数列表以获取client_random
var parse_parameter_list = function (pParameterList, calling_func) {
    var buffer_count = pParameterList.add(4).readU32();
    var buffers = pParameterList.add(8).readPointer();
    for (var i = 0; i < buffer_count; i++) {
        var buf = buffers.add(16 * i);
        var buf_size = buf.readU32();
        var buf_type = buf.add(4).readU32();
        var buf_buf = buf.add(8).readPointer().readByteArray(buf_size);
        if (buf_type == 20) { // NCRYPTBUFFER_SSL_CLIENT_RANDOM
            console.log("Got client random from " + calling_func + "'s pParameterList: " + buf2hex(buf_buf));
            return buf2hex(buf_buf);
        }
    }
    return null;
};

// TLS 1.2：解析主密钥
var parse_h_master_key = function (pMasterKey) {
    var NcryptSslKey_ptr = pMasterKey;
    var ssl5_ptr = NcryptSslKey_ptr.add(0x10).readPointer();
    var master_key = ssl5_ptr.add(28).readByteArray(48);
    return buf2hex(master_key);
};

// TLS 1.2：写入日志时检查去重
var write_tls12_to_keylog = function (client_random, master_key) {
    var key_combo = client_random + ":" + master_key;
    if (!logged_tls12[key_combo]) {
        keylog("CLIENT_RANDOM " + client_random + " " + master_key);
        logged_tls12[key_combo] = true; // 标记已记录
    }
};

// TLS 1.3：提取密钥
var get_secret_from_BDDD = function (struct_BDDD) {
    var struct_3lss = struct_BDDD.add(0x10).readPointer();
    var struct_RUUU = struct_3lss.add(0x20).readPointer();
    var struct_YKSM = struct_RUUU.add(0x10).readPointer();
    var secret_ptr = struct_YKSM.add(0x18).readPointer();
    var size = struct_YKSM.add(0x10).readU32();
    return secret_ptr.readByteArray(size);
};

// TLS 1.2：拦截 SslGenerateMasterKey
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslGenerateMasterKey'), {
    onEnter: function (args) {
        this.phMasterKey = ptr(args[3]);
        this.hSslProvider = ptr(args[0]);
        this.pParameterList = ptr(args[6]);
        this.client_random = parse_parameter_list(this.pParameterList, 'SslGenerateMasterKey') || client_randoms[this.threadId] || "???";
    },
    onLeave: function (retval) {
        var master_key = parse_h_master_key(this.phMasterKey.readPointer());
        console.log("got key from SslGenerateMasterKey");
        write_tls12_to_keylog(this.client_random, master_key);
    }
});

// TLS 1.2：拦截 SslImportMasterKey
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslImportMasterKey'), {
    onEnter: function (args) {
        this.phMasterKey = ptr(args[2]);
        this.pParameterList = ptr(args[5]);
        this.client_random = parse_parameter_list(this.pParameterList, 'SslImportMasterKey') || client_randoms[this.threadId] || "???";
    },
    onLeave: function (retval) {
        var master_key = parse_h_master_key(this.phMasterKey.readPointer());
        console.log("got key from SslImportMasterKey");
        write_tls12_to_keylog(this.client_random, master_key);
    }
});

// TLS 1.2：拦截 SslGenerateSessionKeys
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslGenerateSessionKeys'), {
    onEnter: function (args) {
        this.hMasterKey = ptr(args[1]);
        this.hSslProvider = ptr(args[0]);
        this.pParameterList = ptr(args[4]);
        this.client_random = parse_parameter_list(this.pParameterList, 'SslGenerateSessionKeys') || client_randoms[this.threadId] || "???";
        var master_key = parse_h_master_key(this.hMasterKey);
        console.log("got key from SslGenerateSessionKeys");
        write_tls12_to_keylog(this.client_random, master_key);
    },
    onLeave: function (retval) {}
});

// TLS 1.3：拦截 SslExpandTrafficKeys
var stages = {};
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslExpandTrafficKeys'), {
    onEnter: function (args) {
        this.retkey1 = ptr(args[3]);
        this.retkey2 = ptr(args[4]);
        this.client_random = client_randoms[this.threadId] || "???";
        if (stages[this.threadId]) {
            stages[this.threadId] = null;
            this.suffix = "TRAFFIC_SECRET_0";
        } else {
            stages[this.threadId] = "handshake";
            this.suffix = "HANDSHAKE_TRAFFIC_SECRET";
        }
    },
    onLeave: function (retval) {
        var key1 = get_secret_from_BDDD(this.retkey1.readPointer());
        var key2 = get_secret_from_BDDD(this.retkey2.readPointer());

        if (!key_cache[this.client_random]) {
            key_cache[this.client_random] = {};
        }
        if (this.suffix === "HANDSHAKE_TRAFFIC_SECRET") {
            key_cache[this.client_random].handshake_client = buf2hex(key1);
            key_cache[this.client_random].handshake_server = buf2hex(key2);
        } else if (this.suffix === "TRAFFIC_SECRET_0") {
            key_cache[this.client_random].traffic_client = buf2hex(key1);
            key_cache[this.client_random].traffic_server = buf2hex(key2);
        }

        write_tls13_to_keylog(this.client_random);
    }
});

// TLS 1.3：拦截 SslExpandExporterMasterKey
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslExpandExporterMasterKey'), {
    onEnter: function (args) {
        this.retkey = ptr(args[3]);
        this.client_random = client_randoms[this.threadId] || "???";
    },
    onLeave: function (retval) {
        var key = this.retkey.readPointer().add(0x10).readPointer().add(0x20).readPointer().add(0x10).readPointer().add(0x18).readPointer().readByteArray(48);

        if (!key_cache[this.client_random]) {
            key_cache[this.client_random] = {};
        }
        key_cache[this.client_random].exporter_secret = buf2hex(key);

        write_tls13_to_keylog(this.client_random);
    }
});

// TLS 1.3和TLS 1.2：拦截 SslHashHandshake
Interceptor.attach(Module.getExportByName('ncrypt.dll', 'SslHashHandshake'), {
    onEnter: function (args) {
        var buf = ptr(args[2]);
        var len = args[3].toInt32();
        var msg_type = buf.readU8();
        var version = buf.add(4).readU16();
        if (msg_type == 1 && version == 0x0303) {
            var crandom = buf2hex(buf.add(6).readByteArray(32));
            client_randoms[this.threadId] = crandom;
        }
    },
    onLeave: function (retval) {}
});
