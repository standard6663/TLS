import { log, devlog } from "../util/log.js";
import { get_process_architecture } from "../util/process_infos.js";
import { readAddresses, getPortsAndAddresses } from "../shared/shared_functions.js";
import { enable_default_fd } from "../ssl_log.js";
// 检查文件描述符是否是有效的 socket 类型
function has_valid_socket_type(fd : number): boolean{
    var socktype = Socket.type(fd);
    if (socktype === 'tcp' || socktype === 'tcp6' || socktype === 'udp' || socktype === 'udp6'){
        if(socktype === 'udp6' && ObjC.available){
            return false 
        }
        return true;
    }
      
    return true;
}

export function socket_trace_execute() {    
    var socket_library:string =""
    switch(Process.platform){
        case "linux":
            socket_library = "libc"
            break
        case "darwin":
            socket_library = "libSystem.B.dylib"
            break;
        default:
            log(`Platform "${Process.platform} currently not supported!`)
    }
    
var library_method_mapping: { [key: string]: Array<string> } = {};
const socketFDs = new Map()

if(ObjC.available){
    library_method_mapping[`*${socket_library}*`] = ["getpeername*", "getsockname*","socket*", "ntohs*", "ntohl*", "recv*", "recvfrom*", "send*", "sendto*", "read*", "write*"]
}else{
    library_method_mapping[`*${socket_library}*`] = ["getpeername", "getsockname", "ntohs", "ntohl","socket", "recv", "recvfrom", "send", "sendto", "read", "write", "connect"]
}
// 读取 socket 相关方法的地址
var addresses: { [libraryName: string]: { [functionName: string]: NativePointer } };
addresses = readAddresses(socket_library,library_method_mapping);


if (!addresses[socket_library] || !addresses[socket_library]["socket"] || !addresses[socket_library]["connect"]) {
    throw new Error(
        `Missing required functions in ${socket_library}. Ensure "socket" and "connect" are exported by the library.`
    );
}



// 监听 socket() 调用
Interceptor.attach(addresses[socket_library]["socket"],
{
    onEnter: function (args: any) {

    },
    onLeave: function (retval: any) {
        this.fd = retval.toInt32();
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
        }
    }
});


// 监听 connect() 调用
Interceptor.attach(addresses[socket_library]["connect"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
       
       
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
        }
    }
});

// 监听 read() 调用
Interceptor.attach(addresses[socket_library]["read"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, true, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["src_addr"])
            send(message)
        }

    }
})

// 监听 recv() 调用
Interceptor.attach(addresses[socket_library]["recv"],
{
    onEnter: function (args: any) {
        this.fd= args[0].toInt32();
       
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, true, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["src_addr"])
            send(message)
        }


        
        
    }
})

// 监听 recvfrom() 调用
Interceptor.attach(addresses[socket_library]["recvfrom"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
       
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, true, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["src_addr"])
            send(message)
        }
    }
})

// 监听 send() 调用
Interceptor.attach(addresses[socket_library]["send"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
        
       
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_write"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
        }
    }
})

// 监听 sendto() 调用
Interceptor.attach(addresses[socket_library]["sendto"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_write"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
        }
    }
})

// 监听 write() 调用
Interceptor.attach(addresses[socket_library]["write"],
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();
    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_write"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
        }
    }
})

//挂钩 libsystem_kernel.dylib 库中的 write 和 read 函数
if(ObjC.available){
    Interceptor.attach(Module.getExportByName("libsystem_kernel.dylib","write"),
{
    onEnter: function (args: any) {
        var fd = args[0].toInt32();
        if(socketFDs.has(fd)){
            return;
        }
        if(has_valid_socket_type(fd)){
            var message = getPortsAndAddresses(fd as number, false, addresses[socket_library], enable_default_fd)
            if (message === null) {
                return;
            }
            message["function"] = "Full_write"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["dst_addr"])
            send(message)
            
        }
       
    },
    onLeave: function (retval: any) {
        
    }
})

Interceptor.attach(Module.getExportByName("libsystem_kernel.dylib","read"),
{
    onEnter: function (args: any) {
        this.fd = args[0].toInt32();

    },
    onLeave: function (retval: any) {
        if(socketFDs.has(this.fd)){
            return;
        }
        if(has_valid_socket_type(this.fd)){
            var message = getPortsAndAddresses(this.fd as number, true, addresses[socket_library], enable_default_fd)
            if (message === null) {

                return;
            }
            message["function"] = "Full_read"
            message["contentType"] = "netlog"
            socketFDs.set(this.fd, message["src_addr"])
            send(message)
        }
        

    }
})

}



}





