
import {NSS } from "../ssl_lib/nss.js";
import { socket_library } from "./linux_agent.js";
import { log, devlog } from "../util/log.js";

export class NSS_Linux extends NSS {

    constructor(public moduleName:string, public socket_library:String){
        var library_method_mapping : { [key: string]: Array<string> }= {};
        library_method_mapping[`*${moduleName}*`] = ["PR_Write", "PR_Read", "PR_FileDesc2NativeHandle", "PR_GetPeerName", "PR_GetSockName", "PR_GetNameForIdentity", "PR_GetDescType"]
        library_method_mapping[`*libnss*`] = ["PK11_ExtractKeyValue", "PK11_GetKeyData"]
        library_method_mapping["*libssl*.so"] = ["SSL_ImportFD", "SSL_GetSessionID", "SSL_HandshakeCallback"]
        library_method_mapping[`*${socket_library}*`] = ["getpeername", "getsockname", "ntohs", "ntohl"]

        super(moduleName,socket_library,library_method_mapping);
    }

    
    execute_hooks(){
        this.install_plaintext_read_hook();
        this.install_plaintext_write_hook();
        this.install_tls_keys_callback_hook()
    }

    install_tls_keys_callback_hook() {

        NSS.getDescType = new NativeFunction(this.addresses[this.module_name]['PR_GetDescType'], "int", ["pointer"]);
        
        // SSL 握手函数:
        NSS.PR_GetNameForIdentity = new NativeFunction(this.addresses[this.module_name]['PR_GetNameForIdentity'], "pointer", ["pointer"]);
        /*  
                SSL_HandshakeCallback 函数声明
                SECStatus SSL_HandshakeCallback(PRFileDesc *fd, SSLHandshakeCallback cb, void *client_data);
                参考 https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/SSL_functions/sslfnc#1112702
//      */
        NSS.get_SSL_Callback = new NativeFunction(this.addresses[this.module_name]["SSL_HandshakeCallback"], "int", ["pointer", "pointer", "pointer"]);


        // SSL 密钥生成辅助函数
        NSS.PK11_ExtractKeyValue = new NativeFunction(this.addresses[this.module_name]["PK11_ExtractKeyValue"], "int", ["pointer"]);
        NSS.PK11_GetKeyData = new NativeFunction(this.addresses[this.module_name]["PK11_GetKeyData"], "pointer", ["pointer"]);

        Interceptor.attach(this.addresses[this.module_name]["SSL_ImportFD"],
            {
                onEnter(args: any) {
                    this.fd = args[1];
                },
                onLeave(retval: any) {

                    if (retval.isNull()) {
                        devlog("[-] SSL_ImportFD error: unknow null")
                        return
                    }


                    var retValue = NSS.get_SSL_Callback(retval, NSS.keylog_callback, NULL);
                    NSS.register_secret_callback(retval);


                    if (retValue < 0) {
                        devlog("Callback Error")
                        var getErrorText = new NativeFunction(Module.getExportByName('libnspr4.so', 'PR_GetErrorText'), "int", ["pointer"])
                        var outbuffer = Memory.alloc(200); 
                        console.log("typeof outbuffer: " + typeof outbuffer);
                        console.log("outbuffer: " + outbuffer); // 指针
                        getErrorText(outbuffer.readPointer())
                        devlog("Error msg: " + outbuffer)
                    } else {
                        devlog("[*] keylog callback successfull installed")
                    }

                }

            });


        Interceptor.attach(this.addresses[this.module_name]["SSL_HandshakeCallback"],
            {
                onEnter(args: any) {

                    this.originalCallback = args[1];

                    Interceptor.attach(ptr(this.originalCallback),
                        {
                            onEnter(args: any) {
                                var sslSocketFD = args[0];
                                devlog("[*] keylog callback successfull installed via applications callback function");
                                NSS.ssl_RecordKeyLog(sslSocketFD);
                            },
                            onLeave(retval: any) {
                            }
                        });

                },
                onLeave(retval: any) {
                }

            });


    }

}


export function nss_execute(moduleName:string, is_base_hook: boolean){
    var nss_ssl = new NSS_Linux(moduleName,socket_library);
    nss_ssl.execute_hooks();

    if (is_base_hook) {
        const init_addresses = nss_ssl.addresses[moduleName]; 
        if (Object.keys(init_addresses).length > 0) {
            (global as any).init_addresses[moduleName] = init_addresses;
        }
    }
}