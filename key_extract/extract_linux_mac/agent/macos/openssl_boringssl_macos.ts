
import {OpenSSL_BoringSSL } from "../ssl_lib/openssl_boringssl.js";
import { socket_library } from "./macos_agent.js";


export class OpenSSL_BoringSSL_MacOS extends OpenSSL_BoringSSL {

    // 安装 TLS 密钥回调函数hook
    install_tls_keys_callback_hook(){
        console.log(this.addresses) 
        if (ObjC.available) { 
            var CALLBACK_OFFSET = 0x2A8;

            var foundationNumber = Module.findExportByName('CoreFoundation', 'kCFCoreFoundationVersionNumber')?.readDouble();
            if(foundationNumber == undefined){
                CALLBACK_OFFSET = 0x2A8;
            }else if (foundationNumber >= 1751.108) {
                CALLBACK_OFFSET = 0x2B8; // >= iOS 14.x 
            }
            // hook SSL_CTX_set_info_callback 方法
            Interceptor.attach(this.addresses[this.module_name]["SSL_CTX_set_info_callback"], {
              onEnter: function (args : any) {
                ptr(args[0]).add(CALLBACK_OFFSET).writePointer(this.keylog_callback);
              }
            });
          
          }

    }

    constructor(public moduleName:string, public socket_library:String, is_base_hook: boolean){

        var library_method_mapping: { [key: string]: Array<string> } = {}

        library_method_mapping[`*${moduleName}*`] = ["SSL_read", "SSL_write", "BIO_get_fd", "SSL_get_session", "SSL_SESSION_get_id", "SSL_new", "SSL_CTX_set_info_callback"]
        library_method_mapping[`*${socket_library}*`] = ["getpeername*", "getsockname*", "ntohs*", "ntohl*"]  

        super(moduleName, socket_library, is_base_hook, library_method_mapping);
    }

    execute_hooks(){
        this.install_tls_keys_callback_hook();
    }

    

}


export function boring_execute(moduleName:string, is_base_hook: boolean){
    var boring_ssl = new OpenSSL_BoringSSL_MacOS(moduleName,socket_library, is_base_hook);
    boring_ssl.execute_hooks();
    
    if (is_base_hook) {
        const init_addresses = boring_ssl.addresses[moduleName];
        // 检查是否初始化，未初始化时添加到全局
        if (Object.keys(init_addresses).length > 0) {
            (global as any).init_addresses[moduleName] = init_addresses;
        }
    }
}