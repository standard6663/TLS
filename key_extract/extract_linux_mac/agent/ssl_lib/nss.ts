import { readAddresses, getBaseAddress } from "../shared/shared_functions.js";
import { pointerSize, AF_INET, AF_INET6 } from "../shared/shared_structures.js";
import { log, devlog } from "../util/log.js";
import { offsets,enable_default_fd } from "../ssl_log.js";

// 参考https://github.com/nss-dev/nss/blob/master/lib/ssl/sslimpl.h#L771
export interface sslSocketStr {
    "crSpec": NativePointer;
    "prSpec": NativePointer,
    "cwSpec": NativePointer,
    "pwSpec": NativePointer,
    "peerRequestedKeyUpdate": number,
    "keyUpdateDeferred": number,
    "deferredKeyUpdateRequest": number,
    "clientCertRequested": number,
    "clientCertificate": NativePointer,
    "clientPrivateKey": NativePointer,
    "clientCertChain": NativePointer,
    "sendEmptyCert": number,
    "policy": number,
    "peerCertArena": NativePointer,
    "peerCertChain": NativePointer,
    "ca_list": NativePointer,
    "hs": { // 参考https://github.com/nss-dev/nss/blob/c277877bd8c01e107b097bbd57df094b34e37aab/lib/ssl/sslimpl.h#L615
        "server_random": NativePointer,
        "client_random": NativePointer,
        "client_inner_random": NativePointer,
        "ws": number,
        "hashType": number,
        "messages": { // sslBuffer
            "data": NativePointer,
            "len": number,
            "space": number,
            "fixed": number,

        },
        "echInnerMessages": { // sslBuffer
            "data": NativePointer,
            "len": number,
            "space": number,
            "fixed": number,

        },
        "md5": NativePointer,
        "sha": NativePointer,
        "shaEchInner": NativePointer,
        "shaPostHandshake": NativePointer,
        "signatureScheme": number,
        "kea_def": NativePointer,
        "cipher_suite": number,
        "suite_def": NativePointer,
        "msg_body": { // sslBuffer
            "data": NativePointer,
            "len": number,
            "space": number,
            "fixed": number,

        },
        "header_bytes": number,
        "msg_type": number,
        "msg_len": number,
        "isResuming": number,
        "sendingSCSV": number,
        "receivedNewSessionTicket": number,
        "newSessionTicket": NativePointer,
        "finishedBytes": number,
        "finishedMsgs": NativePointer,
        "authCertificatePending": number,
        "restartTarget": number,
        "canFalseStart": number,
        "preliminaryInfo": number,
        "remoteExtensions": {
            "next": NativePointer,
            "prev": NativePointer,
        },
        "echOuterExtensions": {
            "next": NativePointer,
            "prev": NativePointer,
        },
        "sendMessageSeq": number,
        "lastMessageFlight": {
            "next": NativePointer,
            "prev": NativePointer,
        },
        "maxMessageSent": number,
        "recvMessageSeq": number,
        "recvdFragments": { // sslBuffer
            "data": NativePointer,
            "len": number,
            "space": number,
            "fixed": number,

        },
        "recvdHighWater": number,
        "cookie": {
            "type": Int64,
            "data": NativePointer,
            "len": number,
        },
        "times_array": number,
        "rtTimer": NativePointer,
        "ackTimer": NativePointer,
        "hdTimer": NativePointer,
        "rtRetries": number,
        "srvVirtName": {
            "type": Int64,
            "data": NativePointer,
            "len": number,
        },
        "currentSecret": NativePointer,
        "resumptionMasterSecret": NativePointer,
        "dheSecret": NativePointer,
        "clientEarlyTrafficSecret": NativePointer,
        "clientHsTrafficSecret": NativePointer,
        "serverHsTrafficSecret": NativePointer,
        "clientTrafficSecret": NativePointer,
        "serverTrafficSecret": NativePointer,
        "earlyExporterSecret": NativePointer,
        "exporterSecret": NativePointer

    }
}

const {
    readU32,
    readU64,
    readPointer,
    writeU32,
    writeU64,
    writePointer
} = NativePointer.prototype;


// 参考https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/SSL_functions/ssltyp#1026722
export enum SECStatus { 
    "SECWouldBlock" = -2,
    "SECFailure" = -1,
    "SECSuccess" = 0
};

export enum PRDescType {
    PR_DESC_FILE = 1,
    PR_DESC_SOCKET_TCP = 2,
    PR_DESC_SOCKET_UDP = 3,
    PR_DESC_LAYERED = 4,
    PR_DESC_PIPE = 5
} PRDescType;

export class NSS {

    //全局变量
    static doTLS13_RTT0 = -1;
    static SSL3_RANDOM_LENGTH = 32;


    library_method_mapping: { [key: string]: Array<string> } = {};
    addresses: { [libraryName: string]: { [functionName: string]: NativePointer } };
    module_name: string;

    static SSL_SESSION_get_id: any;
    static getsockname: any;
    static getpeername: any;
    static getDescType: any;
    static PR_GetNameForIdentity: any;
    static get_SSL_Callback: any;
    static PK11_ExtractKeyValue: any;
    static PK11_GetKeyData: any;


    constructor(public moduleName: string, public socket_library: String, public passed_library_method_mapping?: { [key: string]: Array<string> }) {
        if (typeof passed_library_method_mapping !== 'undefined') {
            this.library_method_mapping = passed_library_method_mapping;
        } else {
            this.library_method_mapping[`*${moduleName}*`] = ["PR_Write", "PR_Read", "PR_FileDesc2NativeHandle", "PR_GetPeerName", "PR_GetSockName", "PR_GetNameForIdentity", "PR_GetDescType"]
            this.library_method_mapping[`*libnss*`] = ["PK11_ExtractKeyValue", "PK11_GetKeyData"]
            this.library_method_mapping["*libssl*.so"] = ["SSL_ImportFD", "SSL_GetSessionID", "SSL_HandshakeCallback"]
            this.library_method_mapping[`*${socket_library}*`] = ["getpeername", "getsockname", "ntohs", "ntohl"]
        }

        this.addresses = readAddresses(moduleName,this.library_method_mapping);
        this.module_name = moduleName;
        // @ts-ignore
         if(offsets != "{OFFSETS}" && offsets.nss != null){

            if(offsets.sockets != null){
                const socketBaseAddress = getBaseAddress(socket_library)
                for(const method of Object.keys(offsets.sockets)){
                 //@ts-ignore
                    this.addresses[this.moduleName][`${method}`] = offsets.sockets[`${method}`].absolute || socketBaseAddress == null ? ptr(offsets.sockets[`${method}`].address) : socketBaseAddress.add(ptr(offsets.sockets[`${method}`].address));
                }
            }

            const libraryBaseAddress = getBaseAddress(moduleName)
            
            if(libraryBaseAddress == null){
                log("Unable to find library base address! Given address values will be interpreted as absolute ones!")
            }

            
            for (const method of Object.keys(offsets.nss)){
                //@ts-ignore
                this.addresses[this.moduleName][`${method}`] = offsets.nss[`${method}`].absolute || libraryBaseAddress == null ? ptr(offsets.nss[`${method}`].address) : libraryBaseAddress.add(ptr(offsets.nss[`${method}`].address));
            }


        }

        NSS.SSL_SESSION_get_id = new NativeFunction(this.addresses[this.moduleName]["SSL_GetSessionID"], "pointer", ["pointer"])
        NSS.getsockname = new NativeFunction(this.addresses[this.moduleName]["PR_GetSockName"], "int", ["pointer", "pointer"]);
        NSS.getpeername = new NativeFunction(this.addresses[this.moduleName]["PR_GetPeerName"], "int", ["pointer", "pointer"]);

       


    }

    /* 解析函数 */

    static parse_struct_SECItem(secitem: NativePointer) {
        return {
            "type": secitem.readU64(),
            "data": secitem.add(pointerSize).readPointer(),
            "len": secitem.add(pointerSize * 2).readU32()
        }
    }


    // 参考https://github.com/nss-dev/nss/blob/master/lib/ssl/sslimpl.h#L971
    static parse_struct_sslSocketStr(sslSocketFD: NativePointer) {
        return {
            "fd": sslSocketFD.readPointer(),
            "version": sslSocketFD.add(160),
            "handshakeCallback": sslSocketFD.add(464),
            "secretCallback": sslSocketFD.add(568),
            "ssl3": sslSocketFD.add(1432)
        }
    }

    // 参考https://github.com/nss-dev/nss/blob/master/lib/ssl/sslimpl.h#L771
    static parse_struct_ssl3Str(ssl3_struct: NativePointer): sslSocketStr {
        //解析ssl3StateStr结构体
        return {
            "crSpec": ssl3_struct.readPointer(),
            "prSpec": ssl3_struct.add(pointerSize).readPointer(),
            "cwSpec": ssl3_struct.add(pointerSize * 2).readPointer(),
            "pwSpec": ssl3_struct.add(pointerSize * 3).readPointer(),
            "peerRequestedKeyUpdate": ssl3_struct.add(pointerSize * 4).readU32(),
            "keyUpdateDeferred": ssl3_struct.add(pointerSize * 4 + 4).readU32(),
            "deferredKeyUpdateRequest": ssl3_struct.add(pointerSize * 4 + 8).readU32(),
            "clientCertRequested": ssl3_struct.add(pointerSize * 4 + 12).readU32(),
            "clientCertificate": ssl3_struct.add(pointerSize * 4 + 16).readPointer(),
            "clientPrivateKey": ssl3_struct.add(pointerSize * 5 + 16).readPointer(),
            "clientCertChain": ssl3_struct.add(pointerSize * 6 + 16).readPointer(),
            "sendEmptyCert": ssl3_struct.add(pointerSize * 7 + 16).readU32(),
            "policy": ssl3_struct.add(pointerSize * 7 + 20).readU32(),
            "peerCertArena": ssl3_struct.add(pointerSize * 7 + 24).readPointer(),
            "peerCertChain": ssl3_struct.add(pointerSize * 8 + 24).readPointer(),
            "ca_list": ssl3_struct.add(pointerSize * 9 + 24).readPointer(),
            "hs": { // https://github.com/nss-dev/nss/blob/c277877bd8c01e107b097bbd57df094b34e37aab/lib/ssl/sslimpl.h#L615
                "server_random": ssl3_struct.add(pointerSize * 10 + 24),  
                "client_random": ssl3_struct.add(pointerSize * 10 + 56),
                "client_inner_random": ssl3_struct.add(pointerSize * 10 + 88),
                "ws": ssl3_struct.add(pointerSize * 10 + 120).readU32(),
                "hashType": ssl3_struct.add(pointerSize * 10 + 124).readU32(),
                "messages": { // sslBuffer
                    "data": ssl3_struct.add(pointerSize * 10 + 128).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 11 + 128).readU32(),
                    "space": ssl3_struct.add(pointerSize * 11 + 132).readU32(),
                    "fixed": ssl3_struct.add(pointerSize * 11 + 136).readU32(),

                },
                "echInnerMessages": { // sslBuffer
                    "data": ssl3_struct.add(pointerSize * 11 + 140).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 12 + 140).readU32(),
                    "space": ssl3_struct.add(pointerSize * 12 + 144).readU32(),
                    "fixed": ssl3_struct.add(pointerSize * 12 + 148).readU32(),

                },
                "md5": ssl3_struct.add(pointerSize * 12 + 152).readPointer(),
                "sha": ssl3_struct.add(pointerSize * 13 + 152).readPointer(),
                "shaEchInner": ssl3_struct.add(pointerSize * 14 + 152).readPointer(),
                "shaPostHandshake": ssl3_struct.add(pointerSize * 15 + 152).readPointer(),
                "signatureScheme": ssl3_struct.add(pointerSize * 16 + 152).readU32(),
                "kea_def": ssl3_struct.add(pointerSize * 16 + 156).readPointer(),
                "cipher_suite": ssl3_struct.add(pointerSize * 17 + 156).readU32(),
                "suite_def": ssl3_struct.add(pointerSize * 17 + 160).readPointer(),
                "msg_body": { // sslBuffer
                    "data": ssl3_struct.add(pointerSize * 18 + 160).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 19 + 160).readU32(),
                    "space": ssl3_struct.add(pointerSize * 19 + 164).readU32(),
                    "fixed": ssl3_struct.add(pointerSize * 19 + 168).readU32(),

                },
                "header_bytes": ssl3_struct.add(pointerSize * 19 + 172).readU32(),
                "msg_type": ssl3_struct.add(pointerSize * 19 + 176).readU32(),
                "msg_len": ssl3_struct.add(pointerSize * 19 + 180).readU32(),
                "isResuming": ssl3_struct.add(pointerSize * 19 + 184).readU32(),
                "sendingSCSV": ssl3_struct.add(pointerSize * 19 + 188).readU32(),
                "receivedNewSessionTicket": ssl3_struct.add(pointerSize * 19 + 192).readU32(),
                "newSessionTicket": ssl3_struct.add(pointerSize * 19 + 196),  
                "finishedBytes": ssl3_struct.add(pointerSize * 19 + 240).readU32(),        
                "finishedMsgs": ssl3_struct.add(pointerSize * 19 + 244),
                "authCertificatePending": ssl3_struct.add(pointerSize * 18 + 316).readU32(),
                "restartTarget": ssl3_struct.add(pointerSize * 19 + 320).readU32(),
                "canFalseStart": ssl3_struct.add(pointerSize * 19 + 324).readU32(),
                "preliminaryInfo": ssl3_struct.add(pointerSize * 19 + 328).readU32(),
                "remoteExtensions": {
                    "next": ssl3_struct.add(pointerSize * 19 + 332).readPointer(),
                    "prev": ssl3_struct.add(pointerSize * 20 + 332).readPointer(),
                },
                "echOuterExtensions": {
                    "next": ssl3_struct.add(pointerSize * 21 + 332).readPointer(),
                    "prev": ssl3_struct.add(pointerSize * 22 + 332).readPointer(),
                },
                "sendMessageSeq": ssl3_struct.add(pointerSize * 23 + 332).readU32(),  
                "lastMessageFlight": {
                    "next": ssl3_struct.add(pointerSize * 23 + 336).readPointer(),
                    "prev": ssl3_struct.add(pointerSize * 24 + 336).readPointer(),
                },
                "maxMessageSent": ssl3_struct.add(pointerSize * 25 + 336).readU16(),  
                "recvMessageSeq": ssl3_struct.add(pointerSize * 25 + 338).readU16(),
                "recvdFragments": { // sslBuffer
                    "data": ssl3_struct.add(pointerSize * 25 + 340).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 26 + 340).readU32(),
                    "space": ssl3_struct.add(pointerSize * 26 + 344).readU32(),
                    "fixed": ssl3_struct.add(pointerSize * 26 + 348).readU32(),

                },
                "recvdHighWater": ssl3_struct.add(pointerSize * 26 + 352).readU32(),
                "cookie": {
                    "type": ssl3_struct.add(pointerSize * 26 + 356).readU64(),
                    "data": ssl3_struct.add(pointerSize * 27 + 356).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 28 + 356).readU32(),
                },
                "times_array": ssl3_struct.add(pointerSize * 28 + 360).readU32(),
                "rtTimer": ssl3_struct.add(pointerSize * 28 + 432).readPointer(),
                "ackTimer": ssl3_struct.add(pointerSize * 29 + 432).readPointer(),
                "hdTimer": ssl3_struct.add(pointerSize * 30 + 432).readPointer(),
                "rtRetries": ssl3_struct.add(pointerSize * 31 + 432).readU32(),
                "srvVirtName": {
                    "type": ssl3_struct.add(pointerSize * 31 + 436).readU64(),
                    "data": ssl3_struct.add(pointerSize * 32 + 436).readPointer(),
                    "len": ssl3_struct.add(pointerSize * 33 + 436).readU32(),
                },
                "currentSecret": ssl3_struct.add(pointerSize * 33 + 440).readPointer(),
                "resumptionMasterSecret": ssl3_struct.add(pointerSize * 34 + 440).readPointer(),
                "dheSecret": ssl3_struct.add(pointerSize * 35 + 440).readPointer(),
                "clientEarlyTrafficSecret": ssl3_struct.add(pointerSize * 36 + 440).readPointer(),
                "clientHsTrafficSecret": ssl3_struct.add(pointerSize * 37 + 440).readPointer(),
                "serverHsTrafficSecret": ssl3_struct.add(pointerSize * 38 + 440).readPointer(),
                "clientTrafficSecret": ssl3_struct.add(pointerSize * 39 + 440).readPointer(),
                "serverTrafficSecret": ssl3_struct.add(pointerSize * 40 + 440).readPointer(),
                "earlyExporterSecret": ssl3_struct.add(pointerSize * 41 + 440).readPointer(),
                "exporterSecret": ssl3_struct.add(pointerSize * 42 + 440).readPointer()

            } 
        }

    }


    // 参考https://github.com/nss-dev/nss/blob/master/lib/ssl/sslspec.h#L140 
    static parse_struct_sl3CipherSpecStr(cwSpec: NativePointer) {
        return {
            "link": cwSpec.add,
            "refCt": cwSpec.add(pointerSize * 2),
            "direction": cwSpec.add(pointerSize * 2 + 4),
            "version": cwSpec.add(pointerSize * 2 + 8),
            "recordVersion": cwSpec.add(pointerSize * 2 + 12),
            "cipherDef": cwSpec.add(pointerSize * 2 + 16).readPointer(),
            "macDef": cwSpec.add(pointerSize * 3 + 16).readPointer(),
            "cipher": cwSpec.add(pointerSize * 4 + 16),
            "cipherContext": cwSpec.add(pointerSize * 4 + 24).readPointer(),
            "master_secret": cwSpec.add(pointerSize * 5 + 24).readPointer()
        }

    }

    /********* NSS 回调函数 ************/

    /*
    当SSL握手完成时触发SSLHandshakeCallback回调函数，函数原型如下
    typedef void (*SSLHandshakeCallback)(
            PRFileDesc *fd,
            void *client_data);
    */
    static keylog_callback = new NativeCallback(function (sslSocketFD, client_data) {
        if (typeof this !== "undefined") {
            NSS.ssl_RecordKeyLog(sslSocketFD);
        } else {
            console.log("[-] Error while installing ssl_RecordKeyLog() callback");
        }
        return 0;
    }, "void", ["pointer", "pointer"]);



    /*  
    该回调函数在TLS产生新密钥时被调用，仅用于TLS1.3
    函数原型如下
    typedef void(PR_CALLBACK *SSLSecretCallback)(
       PRFileDesc *fd, PRUint16 epoch, SSLSecretDirection dir, PK11SymKey *secret,
       void *arg);
    参考https://github.com/nss-dev/nss/blob/master/lib/ssl/sslexp.h#L614                          
    */
    static secret_callback = new NativeCallback(function (sslSocketFD: NativePointer, epoch: number, dir: number, secret: NativePointer, arg_ptr: NativePointer) {
        if (typeof this !== "undefined") {
            NSS.parse_epoch_value_from_SSL_SetSecretCallback(sslSocketFD, epoch);
        } else {
            console.log("[-] Error while installing parse_epoch_value_from_SSL_SetSecretCallback()");
        }

        return;
    }, "void", ["pointer", "uint16", "uint16", "pointer", "pointer"]);


    /********* NSS 辅助函数  ********/

    /** 
    * 求文件描述符代表的 "src_addr"、"src_port"、"dst_addr" 和 "dst_port"。
    * @param {pointer} sockfd 要检查的套接字的文件描述符，类型为 PRFileDesc。
    * @param {boolean} isRead 如果为 true，则上下文为 SSL_read 调用。如果为 false，则上下文为 SSL_write 调用。
    * @param {{ [key: string]: NativePointer}} methodAddresses 包含getpeername、getsockname、ntohs 和 ntohl 的地址的字典。
    * @return {{ [key: string]: string | number }} 返回一个字典，包含 sockfd 的 "src_addr"、"src_port"、"dst_addr" 和 "dst_port"。
    */
    static getPortsAndAddressesFromNSS(sockfd: NativePointer | null, isRead: boolean, methodAddresses: { [key: string]: NativePointer }, enable_default_fd: boolean): { [key: string]: string | number } {

        var message: { [key: string]: string | number } = {}
        if (enable_default_fd && sockfd === null){
        
            message["src" + "_port"] = 1234
            message["src" + "_addr"] = "127.0.0.1"
            message["dst" + "_port"] = 2345
            message["dst" + "_addr"] = "127.0.0.1"
            message["ss_family"] = "AF_INET"
    
            return message
        }    
        var getpeername = new NativeFunction(methodAddresses["PR_GetPeerName"], "int", ["pointer", "pointer"])
        var getsockname = new NativeFunction(methodAddresses["PR_GetSockName"], "int", ["pointer", "pointer"])
        var ntohs = new NativeFunction(methodAddresses["ntohs"], "uint16", ["uint16"])
        var ntohl = new NativeFunction(methodAddresses["ntohl"], "uint32", ["uint32"])

        var addrType = Memory.alloc(2) // 2字节

        var addrlen = Memory.alloc(4)
        var addr = Memory.alloc(128)
        var src_dst = ["src", "dst"]
        for (var i = 0; i < src_dst.length; i++) {
            addrlen.writeU32(128)
            if ((src_dst[i] == "src") !== isRead) {
                getsockname(sockfd as NativePointer, addr)
            }
            else {
                getpeername(sockfd as NativePointer, addr)
            }

            if (addr.readU16() == AF_INET) {
                message[src_dst[i] + "_port"] = ntohs(addr.add(2).readU16()) as number
                message[src_dst[i] + "_addr"] = ntohl(addr.add(4).readU32()) as number
                message["ss_family"] = "AF_INET"
            } else if (addr.readU16() == AF_INET6) {
                message[src_dst[i] + "_port"] = ntohs(addr.add(2).readU16()) as number
                message[src_dst[i] + "_addr"] = ""
                var ipv6_addr = addr.add(8)
                for (var offset = 0; offset < 16; offset += 1) {
                    message[src_dst[i] + "_addr"] += ("0" + ipv6_addr.add(offset).readU8().toString(16).toUpperCase()).substr(-2)
                }
                if (message[src_dst[i] + "_addr"].toString().indexOf("00000000000000000000FFFF") === 0) {
                    message[src_dst[i] + "_addr"] = ntohl(ipv6_addr.add(12).readU32()) as number
                    message["ss_family"] = "AF_INET"
                }
                else {
                    message["ss_family"] = "AF_INET6"
                }
            } else {
                devlog("[-] PIPE descriptor error")
                throw "Only supporting IPv4/6"
            }

        }
        return message
    }






    /**
    * 检查给定的地址是否可读
    * @param {*} ptr_addr 内存地址
    * @returns 1代表可读 
    */
    static is_ptr_at_mem_location(ptr_addr: NativePointer) {
        try {
            ptr_addr.readPointer();
            return 1;
        } catch (error) {
            return -1;
        }
    }

    static NSS_FindIdentityForName(pRFileDesc: NativePointer, layer_name: string): NativePointer {
        var lower_ptr = pRFileDesc.add(pointerSize * 2).readPointer();
        var higher_ptr = pRFileDesc.add(pointerSize * 3).readPointer();
        var identity = pRFileDesc.add(pointerSize * 5).readPointer();

        if (!identity.isNull()) {
            var nameptr = (<NativePointer>NSS.PR_GetNameForIdentity(identity)).readCString();
            if (nameptr == layer_name) {
                return pRFileDesc;
            }
        }

        if (!lower_ptr.isNull()) {
            return this.NSS_FindIdentityForName(lower_ptr, layer_name);
        }

        if (!higher_ptr.isNull()) {
            devlog('Have upper')
        }

        devlog("[-] error while getting SSL layer");
        return NULL;

    }



    static getSessionIdString(session_id_ptr: NativePointer, len: number): string {
        var session_id = "";


        for (var i = 0; i < len; i++) {
            session_id +=
                ("0" + session_id_ptr.add(i).readU8().toString(16).toUpperCase()).substr(-2)
        }

        return session_id
    }

    static getSSL_Layer(pRFileDesc: NativePointer) {

        var ssl_layer_id = 3 
        var getIdentitiesLayer = new NativeFunction(Module.getExportByName('libnspr4.so', 'PR_GetIdentitiesLayer'), "pointer", ["pointer", "int"])

        var ssl_layer = getIdentitiesLayer(pRFileDesc, ssl_layer_id);
        if (ptr(ssl_layer.toString()).isNull()) {
            devlog("PR_BAD_DESCRIPTOR_ERROR: " + ssl_layer);

            return -1;
        }
        return ssl_layer;


    }

    static getHexString(readAddr: NativePointer, len: number) {
        var secret_str = "";

        for (var i = 0; i < len; i++) {
            // Read a byte, convert it to a hex string (0xab ==> "ab"), and append
            // it to secret_str.

            secret_str +=
                ("0" + readAddr.add(i).readU8().toString(16).toLowerCase()).substr(-2)
        }

        return secret_str;
    }


    /**
    * 获取 SSL 对象的 session_id 并将其以十六进制字符串形式返回。
    * @param {!NativePointer} ssl 一个指向 SSL 对象的指针。
    * @return {dict} 表示 SSL 对象的 SSL_SESSION 的 session_id 的字符串。
    */

    static getSslSessionIdFromFD(pRFileDesc: NativePointer): string {
        var dummySSL_SessionID = "3E8ABF58649A1A1C58824D704173BA9AAFA2DA33B45FFEA341D218B29BBACF8F";
        var fdType = NSS.getDescType(pRFileDesc)
        var layer = NSS.NSS_FindIdentityForName(pRFileDesc, 'SSL');
        if (!layer) {
            return dummySSL_SessionID;
        }

        var sslSessionIdSECItem = ptr(NSS.SSL_SESSION_get_id(layer).toString())


        if (sslSessionIdSECItem == null || sslSessionIdSECItem.isNull()) {
            try {
                devlog("---- getSslSessionIdFromFD -----")
                devlog("ERROR")
                devlog("pRFileDescType: " + NSS.getDescType(pRFileDesc))
                if (fdType == 2) {
                    var c = Memory.dup(pRFileDesc, 32)
                    var getLayersIdentity = new NativeFunction(Module.getExportByName('libnspr4.so', 'PR_GetLayersIdentity'), "uint32", ["pointer"])
                    var getNameOfIdentityLayer = new NativeFunction(Module.getExportByName('libnspr4.so', 'PR_GetNameForIdentity'), "pointer", ["uint32"])
                    var layerID = getLayersIdentity(pRFileDesc);
                    devlog("LayerID: " + layerID);
                    var nameIDentity = getNameOfIdentityLayer(layerID)
                    devlog("name address: " + nameIDentity)
                    devlog("name: " + ptr(nameIDentity.toString()).readCString())


                    var sslSessionIdSECItem2 = ptr(NSS.getSSL_Layer(pRFileDesc).toString())
                    devlog("sslSessionIdSECItem2 =" + sslSessionIdSECItem2)

                    if (sslSessionIdSECItem2.toString().startsWith("0x7f")) {
                        var aa = Memory.dup(sslSessionIdSECItem2, 32)

                        var sslSessionIdSECItem3 = ptr(NSS.SSL_SESSION_get_id(sslSessionIdSECItem2).toString())
                        devlog("sslSessionIdSECItem3 =" + sslSessionIdSECItem3)
                    }


                    var sslSessionIdSECItem4 = ptr(NSS.SSL_SESSION_get_id(pRFileDesc).toString())
                    devlog("sslSessionIdSECItem4 =" + sslSessionIdSECItem4)

                    devlog("Using Dummy Session ID")
                    devlog("")
                } else if (fdType == 4) {
                    pRFileDesc = ptr(NSS.getSSL_Layer(pRFileDesc).toString())
                    var sslSessionIdSECItem = ptr(NSS.SSL_SESSION_get_id(pRFileDesc).toString());

                    devlog("new sessionid_ITEM: " + sslSessionIdSECItem)
                } else {
                    devlog("---- SSL Session Analysis ------------");
                    var c = Memory.dup(sslSessionIdSECItem, 32);
                    devlog(hexdump(c));

                }

                devlog("---- getSslSessionIdFromFD finished -----");
                devlog("");
            } catch (error) {
                devlog("Error:" + error)

            }
            return dummySSL_SessionID;

        }

        var len = sslSessionIdSECItem.add(pointerSize * 2).readU32();

        var session_id_ptr = sslSessionIdSECItem.add(pointerSize).readPointer()

        var session_id = NSS.getSessionIdString(session_id_ptr, len)

        return session_id
    }



    static get_SSL_FD(pRFileDesc: NativePointer): NativePointer {
        var ssl_layer = NSS.NSS_FindIdentityForName(pRFileDesc, 'SSL');
        if (!ssl_layer) {
            devlog("error: couldn't get SSL Layer from pRFileDesc");
            return NULL;
        }

        var sslSocketFD = NSS.get_SSL_Socket(ssl_layer);
        if (!sslSocketFD) {
            devlog("error: couldn't get sslSocketFD");
            return NULL;
        }

        return sslSocketFD;
    }


    static get_SSL_Socket(ssl_layer: NativePointer): NativePointer {
        var sslSocket = ssl_layer.add(pointerSize * 1).readPointer();
        return sslSocket;
    }

    /******** NSS 密钥 *******/



    /**
     * 分析ss->ssl3.cwSpec->masterSecret结构
     * @param {*} ssl3  ssl3结构体
     * @returns 小写十六进制mastersecret
     */
    static getMasterSecret(ssl3: sslSocketStr) {
        var cwSpec = ssl3.cwSpec;
        var masterSecret_Ptr = NSS.parse_struct_sl3CipherSpecStr(cwSpec).master_secret;

        var master_secret = NSS.get_Secret_As_HexString(masterSecret_Ptr);

        return master_secret;

    }

    static getClientRandom(ssl3: sslSocketStr): string {
        var client_random = NSS.getHexString(ssl3.hs.client_random, NSS.SSL3_RANDOM_LENGTH);

        return client_random;

    }


    static get_SSL_Version(pRFileDesc: NativePointer): number {
        var ssl_version_internal_Code = -1;

        var sslSocket = NSS.get_SSL_FD(pRFileDesc);
        if (sslSocket.isNull()) {
            return -1;
        }

        var sslVersion_pointerSize = 160;
        ssl_version_internal_Code = sslSocket.add((sslVersion_pointerSize)).readU16();

        return ssl_version_internal_Code;

    }




    static get_Secret_As_HexString(secret_key_Ptr: NativePointer): string {


        var rv = NSS.PK11_ExtractKeyValue(secret_key_Ptr);
        if (rv != SECStatus.SECSuccess) {
            log("[**] ERROR access the secret key");
            return "";
        }
        var keyData = NSS.PK11_GetKeyData(secret_key_Ptr); 

        var keyData_SECITem = NSS.parse_struct_SECItem(keyData as NativePointer);

        var secret_as_hexString = NSS.getHexString(keyData_SECITem.data, keyData_SECITem.len);

        return secret_as_hexString;
    }



    static is_TLS_1_3(ssl_version_internal_Code: number) {
        if (ssl_version_internal_Code > 771) {
            return true;
        } else {
            return false;
        }
    }


    static get_Keylog_Dump(type: string, client_random: string, key: string) {
        return type + " " + client_random + " " + key;
    }

    

    static getTLS_Keys(pRFileDesc: NativePointer, dumping_handshake_secrets: number) {
        var message: { [key: string]: string | number } = {}
        message["contentType"] = "keylog";
        devlog("[*] trying to log some keying materials ...");


        var sslSocketFD = NSS.get_SSL_FD(pRFileDesc);
        if (sslSocketFD.isNull()) {
            return;
        }



        var sslSocketStr = NSS.parse_struct_sslSocketStr(sslSocketFD);
        var ssl3_struct = sslSocketStr.ssl3;
        var ssl3 = NSS.parse_struct_ssl3Str(ssl3_struct);

        var client_random = NSS.getClientRandom(ssl3);

        if (NSS.doTLS13_RTT0 == 1) {
            var early_exporter_secret = NSS.get_Secret_As_HexString(ssl3.hs.earlyExporterSecret); //EARLY_EXPORTER_SECRET
            devlog(NSS.get_Keylog_Dump("EARLY_EXPORTER_SECRET", client_random, early_exporter_secret));
            message["keylog"] = NSS.get_Keylog_Dump("EARLY_EXPORTER_SECRET", client_random, early_exporter_secret);
            send(message);
            NSS.doTLS13_RTT0 = -1;
        }

        if (dumping_handshake_secrets == 1) {
            devlog("[*] exporting TLS 1.3 handshake keying material");
            //var client_handshake_traffic_secret = get_Secret_As_HexString(ssl3_struct.add(736).readPointer()); //CLIENT_HANDSHAKE_TRAFFIC_SECRET
            var client_handshake_traffic_secret = NSS.get_Secret_As_HexString(ssl3.hs.clientHsTrafficSecret); //CLIENT_HANDSHAKE_TRAFFIC_SECRET

            devlog(NSS.get_Keylog_Dump("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, client_handshake_traffic_secret));
            message["keylog"] = NSS.get_Keylog_Dump("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, client_handshake_traffic_secret);
            send(message);

            //var server_handshake_traffic_secret = get_Secret_As_HexString(ssl3_struct.add(744).readPointer()); //SERVER_HANDSHAKE_TRAFFIC_SECRET
            var server_handshake_traffic_secret = NSS.get_Secret_As_HexString(ssl3.hs.serverHsTrafficSecret); //SERVER_HANDSHAKE_TRAFFIC_SECRET
            devlog(NSS.get_Keylog_Dump("SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, server_handshake_traffic_secret));


            message["keylog"] = NSS.get_Keylog_Dump("SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, server_handshake_traffic_secret);
            send(message);

            return;
        } else if (dumping_handshake_secrets == 2) {
            devlog("[*] exporting TLS 1.3 RTT0 handshake keying material");

            var client_early_traffic_secret = NSS.get_Secret_As_HexString(ssl3.hs.clientEarlyTrafficSecret); //CLIENT_EARLY_TRAFFIC_SECRET
            devlog(NSS.get_Keylog_Dump("CLIENT_EARLY_TRAFFIC_SECRET", client_random, client_early_traffic_secret));
            message["keylog"] = NSS.get_Keylog_Dump("CLIENT_EARLY_TRAFFIC_SECRET", client_random, client_early_traffic_secret);
            send(message);
            NSS.doTLS13_RTT0 = 1; 
            return;
        }


        var ssl_version_internal_Code = NSS.get_SSL_Version(pRFileDesc);


        if (NSS.is_TLS_1_3(ssl_version_internal_Code)) {
            devlog("[*] exporting TLS 1.3 keying material");

            var client_traffic_secret = NSS.get_Secret_As_HexString(ssl3.hs.clientTrafficSecret); //CLIENT_TRAFFIC_SECRET_0
            devlog(NSS.get_Keylog_Dump("CLIENT_TRAFFIC_SECRET_0", client_random, client_traffic_secret));
            message["keylog"] = NSS.get_Keylog_Dump("CLIENT_TRAFFIC_SECRET_0", client_random, client_traffic_secret);
            send(message);


            var server_traffic_secret = NSS.get_Secret_As_HexString(ssl3.hs.serverTrafficSecret); //SERVER_TRAFFIC_SECRET_0
            devlog(NSS.get_Keylog_Dump("SERVER_TRAFFIC_SECRET_0", client_random, server_traffic_secret));
            message["keylog"] = NSS.get_Keylog_Dump("SERVER_TRAFFIC_SECRET_0", client_random, server_traffic_secret);
            send(message);

            var exporter_secret = NSS.get_Secret_As_HexString(ssl3.hs.exporterSecret); //EXPORTER_SECRET 
            devlog(NSS.get_Keylog_Dump("EXPORTER_SECRET", client_random, exporter_secret));
            message["keylog"] = NSS.get_Keylog_Dump("EXPORTER_SECRET", client_random, exporter_secret);
            send(message);


        } else {
            devlog("[*] exporting TLS 1.2 keying material");

            var master_secret = NSS.getMasterSecret(ssl3);
            devlog(NSS.get_Keylog_Dump("CLIENT_RANDOM", client_random, master_secret));
            message["keylog"] = NSS.get_Keylog_Dump("CLIENT_RANDOM", client_random, master_secret);
            send(message);

        }


        NSS.doTLS13_RTT0 = -1;
        return;
    }




    static ssl_RecordKeyLog(sslSocketFD: NativePointer) {
        NSS.getTLS_Keys(sslSocketFD, 0);

    }



    /***** 创建钩子 *****/

    install_plaintext_read_hook() {
        var current_module_name = this.module_name;
        var lib_addesses = this.addresses;


        Interceptor.attach(this.addresses[this.moduleName]["PR_Read"],
            {
                onEnter: function (args: any) {
                    this.fd = ptr(args[0])
                    this.buf = ptr(args[1])
                },
                onLeave: function (retval: any) {
                    
                    if (retval.toInt32() <= 0 || NSS.getDescType(this.fd) == PRDescType.PR_DESC_FILE) {
                        return
                    }
                    log("The results of NSS and its PR_Read is likely not the information transmitted over the wire. Better do a full capture and just log the TLS keys")

                    var addr = Memory.alloc(8);
                    var res = NSS.getpeername(this.fd, addr);

                    if (addr.readU16() == 2 || addr.readU16() == 10 || addr.readU16() == 100) {
                        var message = NSS.getPortsAndAddressesFromNSS(this.fd as NativePointer, true, lib_addesses[current_module_name], enable_default_fd)
                        devlog("Session ID: " + NSS.getSslSessionIdFromFD(this.fd))
                        message["ssl_session_id"] = NSS.getSslSessionIdFromFD(this.fd)
                        message["function"] = "NSS_read"
                        this.message = message

                        this.message["contentType"] = "datalog"
                        var data = this.buf.readByteArray((new Uint32Array([retval]))[0])
                        send(message, data)
                    } else {
                        var message = NSS.getPortsAndAddressesFromNSS( null, true, lib_addesses[current_module_name], enable_default_fd)
                        message["ssl_session_id"] = NSS.getSslSessionIdFromFD(this.fd)
                        message["function"] = "NSS_read"
                        this.message = message

                        this.message["contentType"] = "datalog"
                        var temp = this.buf.readByteArray((new Uint32Array([retval]))[0])
                        devlog(JSON.stringify(temp))
                        send(message, temp)
                    }
                }
            })

        

    }


    install_plaintext_write_hook() {
        var current_module_name = this.module_name;
        var lib_addesses = this.addresses;

        Interceptor.attach(this.addresses[this.moduleName]["PR_Write"],
            {
                onEnter: function (args: any) {
                    this.fd = ptr(args[0]);
                    this.buf = args[1]
                    this.len = args[2]
                },
                onLeave: function (retval: any) {
                    if (retval.toInt32() <= 0 ){
                        return
                    }

                    var addr = Memory.alloc(8);

                    NSS.getsockname(this.fd, addr);

                    if (addr.readU16() == 2 || addr.readU16() == 10 || addr.readU16() == 100) {
                        var message = NSS.getPortsAndAddressesFromNSS(this.fd as NativePointer, false, lib_addesses[current_module_name], enable_default_fd)
                        message["ssl_session_id"] = NSS.getSslSessionIdFromFD(this.fd)
                        message["function"] = "NSS_write"
                        message["contentType"] = "datalog"
                        send(message, this.buf.readByteArray((parseInt(this.len))))
                    }else {
                        log("The results of NSS and its PR_Write is likely not the information transmitted over the wire. Better do a full capture and just log the TLS keys")
                        var message = NSS.getPortsAndAddressesFromNSS(null, true, lib_addesses[current_module_name], enable_default_fd)
                        message["ssl_session_id"] = NSS.getSslSessionIdFromFD(this.fd)
                        message["function"] = "NSS_write"
                        this.message = message

                        this.message["contentType"] = "datalog"
                        var temp = this.buf.readByteArray((new Uint32Array([retval]))[0])
                        devlog(JSON.stringify(temp))
                        send(message, temp)
                    }

                }
            })

    }




    static parse_epoch_value_from_SSL_SetSecretCallback(sslSocketFD: NativePointer, epoch: number) {
        if (epoch == 1) { // client_early_traffic_secret
            NSS.getTLS_Keys(sslSocketFD, 2);
        } else if (epoch == 2) { // client|server}_handshake_traffic_secret
            NSS.getTLS_Keys(sslSocketFD, 1);

        } else if (epoch >= 3) { // {client|server}_application_traffic_secret_{N}
            return;
            // 通过 handshake_callback 拦截
        } else {
            devlog("[-] secret_callback invocation: UNKNOWN");
        }

    }

    static insert_hook_into_secretCallback(addr_of_installed_secretCallback: NativePointer) {
        Interceptor.attach(addr_of_installed_secretCallback,
            {
                onEnter(args: any) {
                    this.sslSocketFD = args[0];
                    this.epoch = args[1];
                    NSS.parse_epoch_value_from_SSL_SetSecretCallback(this.sslSocketFD, this.epoch);
                },
                onLeave(retval: any) {
                }

            });

    }


    static register_secret_callback(pRFileDesc: NativePointer) {
        var sslSocketFD = NSS.get_SSL_FD(pRFileDesc);
        if (sslSocketFD.isNull()) {
            devlog("[-] error while installing secret callback: unable get SSL socket descriptor");
            return;
        }
        var sslSocketStr = NSS.parse_struct_sslSocketStr(sslSocketFD);

        if (NSS.is_ptr_at_mem_location(sslSocketStr.secretCallback.readPointer()) == 1) {
            NSS.insert_hook_into_secretCallback(sslSocketStr.secretCallback.readPointer());
        } else {
            sslSocketStr.secretCallback.writePointer(NSS.secret_callback);
        }


        devlog("[**] secret callback (" + NSS.secret_callback + ") installed to address: " + sslSocketStr.secretCallback);


    }


    install_tls_keys_callback_hook() {

    }
}