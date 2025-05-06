import { load_macos_hooking_agent } from "./macos/macos_agent.js";
import { load_linux_hooking_agent } from "./linux/linux_agent.js";
import { isLinux, isMacOS } from "./util/process_infos.js";
import { socket_trace_execute } from "./misc/socket_tracer.js"
import { devlog, log } from "./util/log.js";

// 存储全局地址，该地址是未通过动态加载器加载的hook模块的地址
(global as any).init_addresses = {};
(global as any).global_counter = 0;

interface IAddress{
    address: string,
    absolute: boolean
}


interface IOffsets {
    openssl?: {
        SSL_read?: IAddress,
        SSL_write?: IAddress,
        SSL_SESSION_get_id?: IAddress,
        BIO_get_fd?: IAddress,
        SSL_get_session?: IAddress,
        ssl_get_fd?: IAddress,
        SSL_new?: IAddress,
        SSL_CTX_set_keylog_callback?: IAddress
    },
    nss?: {
        SSL_GetSessionID?: IAddress,
        PR_GetSockName?: IAddress,
        PR_GetPeerName?: IAddress
        PR_Write?: IAddress,
        PR_Read?: IAddress,
        PR_FileDesc2NativeHandle?: IAddress,
        PR_GetNameForIdentity?: IAddress,
        PR_GetDescType?: IAddress
    },
    sspi?:{
        EncryptMessage: IAddress,
        DecryptMessage: IAddress
    },
    s2n?:{
        s2n_send: IAddress;
        s2n_recv: IAddress;
    }

    sockets?:{
        getpeername?: IAddress,
        getsockname?: IAddress,
        ntohs?: IAddress,
        ntohl?: IAddress
    }
}

//@ts-ignore
export let offsets: IOffsets = "{OFFSETS}";
//@ts-ignore
export let experimental: boolean = false;
//@ts-ignore
export let enable_socket_tracing: boolean = false;
//@ts-ignore
export let anti_root: boolean = false;
//@ts-ignore
export let enable_default_fd: boolean = false;
//@ts-ignore
export let patterns: string = "{PATTERNS}";

send("offset_hooking")
const enable_offset_based_hooking_state = recv('offset_hooking', value => {
    if (value.payload !== null && value.payload !== undefined) {
        offsets = value.payload;
    }
});
enable_offset_based_hooking_state.wait();

send("pattern_hooking")
const enable_pattern_based_hooking_state = recv('pattern_hooking', value => {
    if (value.payload !== null && value.payload !== undefined) {
        patterns = value.payload;
    }
});
enable_pattern_based_hooking_state.wait();


send("socket_tracing")
const enable_socket_tracing_state = recv('socket_tracing', value => {
    enable_socket_tracing = value.payload;
});
enable_socket_tracing_state.wait();


send("defaultFD")
const enable_default_fd_state = recv('defaultFD', value => {
    enable_default_fd = value.payload;
});
enable_default_fd_state.wait();


send("experimental")
const exp_recv_state = recv('experimental', value => {
    experimental = value.payload;
});
exp_recv_state.wait();

send("anti")
const antiroot_recv_state = recv('antiroot', value => {
    anti_root = value.payload;
});
antiroot_recv_state.wait();


export function getOffsets(){
    return offsets;
}

export function isPatternReplaced(): boolean {
    if(patterns === null){
        return false;
    }
    // 如果长度超过10，已被替换
    return patterns.length > 10;
}


function load_os_specific_agent() {
    if(isLinux()){
        if(enable_socket_tracing){
            socket_trace_execute();
        }
        log('Running Script on Linux')
        load_linux_hooking_agent()
    }else if(isMacOS()){
        if(enable_socket_tracing){
            socket_trace_execute();
        }
        log('Running Script on MacOS')
        load_macos_hooking_agent()
    }else{
        log('Running Script on unknown plattform')
        log("Error: not supported plattform!\nIf you want to have support for this plattform please make an issue at our github page.")
    }

}

load_os_specific_agent()












