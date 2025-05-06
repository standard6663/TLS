import { log, devlog, devlog_error } from "../util/log.js";
import { AF_INET, AF_INET6, AddressFamilyMapping, unwantedFDs, ModuleHookingType } from "./shared_structures.js";

// 等待库加载
function wait_for_library_loaded(module_name: string){
    let timeout_library = 5;
    let module_adress = Module.findBaseAddress(module_name);
    if(module_adress === NULL || module_adress === null){
        log("[*] Waiting "+timeout_library+" milliseconds for the loading of "+module_name); // 等待库加载
        setTimeout(wait_for_library_loaded, timeout_library)
    }
}

// SSL 库加载器
export function ssl_library_loader(plattform_name: string, module_library_mapping: { [key: string]: Array<[any, ModuleHookingType]> }, moduleNames: Array<string>, plattform_os: string, is_base_hook: boolean): void{
    for(let map of module_library_mapping[plattform_name]){
        let regex = new RegExp(map[0])
        let func = map[1]
        for(let module of moduleNames){
            if (regex.test(module)){
                try{
                    log(`${module} found & will be hooked on ${plattform_os}!`) 
                    try {
                        Module.ensureInitialized(module);
                    }catch(error){
                        wait_for_library_loaded(module);
                    }
                    
                    func(module, is_base_hook); 
                    
                }catch (error) {
                    devlog_error(`error: skipping module ${module}`) // 错误：跳过模块
                    // 启用 devlog 日志时，打印错误信息
                    devlog_error("Loader error: "+error) // 加载器错误信息
                }
                
            } 
        }
    }
}

// 获取 Socket 库
export function getSocketLibrary(){
    var moduleNames: Array<String> = getModuleNames()
    switch(Process.platform){
        case "linux":
            return moduleNames.find(element => element.match(/libc.*\.so/)) // 在 Linux 上查找 libc 库
        case "darwin":
            return "libSystem.B.dylib" // 在 macOS 上返回 libSystem.B.dylib
        default:
            log(`Platform "${Process.platform} currently not supported!`) // 当前平台不支持
            return ""
    }
}

// 获取模块名称
export function getModuleNames(){
    var moduleNames: Array<string> = []
    Process.enumerateModules().forEach(item => moduleNames.push(item.name))
    return moduleNames;
}

// 检查模块导出数量
export function checkNumberOfExports(moduleName: string): number {
    try {
        // 获取模块
        const module = Process.getModuleByName(moduleName);

        // 枚举模块的导出
        const exports = module.enumerateExports();

        // 获取导出数量
        const numberOfExports = exports.length;

        // 打印结果
        devlog(`The module "${moduleName}" has ${numberOfExports} exports.`); // 打印模块导出数量
        return numberOfExports;
    } catch (error) {
        devlog(`Error checking exports for module "${moduleName}": ${error}`); // 检查导出时发生错误
        return -1;
    }
}

// 读取给定方法的地址
export function readAddresses(moduleName: string, library_method_mapping: { [key: string]: Array<string> }): { [library_name: string]: { [functionName: string]: NativePointer } } {
    const resolver = new ApiResolver("module");
    const addresses: { [library_name: string]: { [functionName: string]: NativePointer } } = {};

    // 初始化 addresses[moduleName] 为一个空对象
    if (!addresses[moduleName]) {
        addresses[moduleName] = {};
    }

    for (const library_name in library_method_mapping) {
        library_method_mapping[library_name].forEach(function (method) {
            const matches = resolver.enumerateMatches("exports:" + library_name + "!" + method);
            let match_number = 0;
            let method_name = method.toString();

            if (method_name.endsWith("*")) { 
                method_name = method_name.substring(0, method_name.length - 1);
            }
            
            if(!matches || matches === null){
                devlog(`Unable to retrieve any matches for statement: exports: ${library_name}!${method}`); // 无法检索到匹配项
                return
            }

            if (matches.length == 0) {
                throw "Could not find " + library_name + "!" + method; // 找不到方法
            } else if (matches.length == 1) {
                devlog("Found " + method + " " + matches[0].address); // 找到方法并打印地址
            } else {
                // 针对 Frida 会返回重复项，或者找到多个结果的情况
                for (let k = 0; k < matches.length; k++) {
                    if (matches[k].name.endsWith(method_name)) {
                        match_number = k;
                        devlog("Found " + method + " " + matches[match_number].address); // 找到方法并打印地址
                        break;
                    }
                }
            }

            addresses[moduleName][method_name] = matches[match_number].address;
        });
    }

    return addresses;
}

export function readAddresses2(moduleName: string, library_method_mapping: { [key: string]: Array<string> }): { [library_name: string]: { [functionName: string]: NativePointer } } {
    var resolver = new ApiResolver("module");
    var addresses: { [library_name: string]: { [functionName: string]: NativePointer } } = {};
    
    // 初始化 addresses[library_name] 为一个空对象
    if (!addresses[moduleName]) {
        addresses[moduleName] = {};
    }

    for (let library_name in library_method_mapping) {
        library_method_mapping[library_name].forEach(function (method) {
            var matches = resolver.enumerateMatches("exports:" + library_name + "!" + method);
            var match_number = 0;
            var method_name = method.toString();

            if (method_name.endsWith("*")) { 
                method_name = method_name.substring(0, method_name.length - 1);
            }

            if (matches.length == 0) {
                throw "Could not find " + library_name + "!" + method; // 找不到方法
            } else if (matches.length == 1) {
                devlog("Found " + method + " " + matches[0].address); // 找到方法并打印地址
            } else {
                // 针对 Frida 会返回重复项，或者找到多个结果的情况
                for (var k = 0; k < matches.length; k++) {
                    if (matches[k].name.endsWith(method_name)) {
                        match_number = k;
                        devlog("Found " + method + " " + matches[match_number].address); // 找到方法并打印地址
                        break;
                    }
                }
            }

            addresses[moduleName][method_name] = matches[match_number].address;
        });
    }

    return addresses;
}

// 返回给定模块的基地址
export function getBaseAddress(moduleName: String): NativePointer | null {
    devlog("Module to find: "+moduleName); // 要查找的模块
    const modules = Process.enumerateModules()

    for(const module of modules){
        if(module.name == moduleName){
            return module.base;
        }
    }

    return null;
}

// 返回一个字典，包含 sockfd 的 "src_addr", "src_port", "dst_addr" 和 "dst_port"
export function getPortsAndAddresses(sockfd: number, isRead: boolean, methodAddresses: { [key: string]: NativePointer }, enable_default_fd : boolean): { [key: string]: string | number } {
    var message: { [key: string]: string | number } = {}
    if (enable_default_fd && (sockfd < 0)){
        message["src" + "_port"] = 1234
        message["src" + "_addr"] = "127.0.0.1"
        message["dst" + "_port"] = 2345
        message["dst" + "_addr"] = "127.0.0.1"
        message["ss_family"] = "AF_INET"
        return message
    }

    // 检查这个文件描述符是否已被标记为不需要处理
    if (unwantedFDs.has(sockfd)) {
        return {}; // 跳过进一步处理
    }

    var getpeername = new NativeFunction(methodAddresses["getpeername"], "int", ["int", "pointer", "pointer"])
    var getsockname = new NativeFunction(methodAddresses["getsockname"], "int", ["int", "pointer", "pointer"])
    var ntohs = new NativeFunction(methodAddresses["ntohs"], "uint16", ["uint16"])
    var ntohl = new NativeFunction(methodAddresses["ntohl"], "uint32", ["uint32"])

    var addrlen = Memory.alloc(4)
    var addr = Memory.alloc(128)
    var src_dst = ["src", "dst"]
    for (let i = 0; i < src_dst.length; i++) {
        addrlen.writeU32(128)
        if ((src_dst[i] == "src") !== isRead) {
            devlog("src") // 打印 "src"
            getsockname(sockfd, addr, addrlen)
        }
        else {
            devlog("dst") // 打印 "dst"
            getpeername(sockfd, addr, addrlen)
        }

        var family = addr.readU16();
        const familyName = AddressFamilyMapping[family] || `UNKNOWN`; // 获取地址族名称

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
            unwantedFDs.add(sockfd); // 标记该文件描述符为不需要处理
            return {};
        }
    }

    return message
}

// 将 Java 字节数组转换为字符串
export function byteArrayToString(byteArray: any) {
    return Array.from(byteArray, function (byte: number) {
        return ('0' + (byte & 0xFF).toString(16)).slice(-2);
    }).join('')
}

// 将字节数组转换为十六进制字符串
export function toHexString (byteArray: any) {
    const byteToHex: any = [];

    for (let n = 0; n <= 0xff; ++n){
        const hexOctet = n.toString(16).padStart(2, "0");
        byteToHex.push(hexOctet);
    }
    return Array.prototype.map.call(
        new Uint8Array(byteArray),
        n => byteToHex[n]
    ).join("");
}

// 将 Java 反射字节数组转换为字符串
export function reflectionByteArrayToString(byteArray: any) {
    var result = ""
    var arrayReflect = Java.use("java.lang.reflect.Array")
    for (var i = 0; i < arrayReflect.getLength(byteArray); i++) {
        result += ('0' + (arrayReflect.get(byteArray, i) & 0xFF).toString(16)).slice(-2);
    }
    return result
}

// 将 Java 字节数组转换为数字（大端法）
export function byteArrayToNumber(byteArray: any) {
    var value = 0;
    for (var i = 0; i < byteArray.length; i++) {
        value = (value * 256) + (byteArray[i] & 0xFF);
    }
    return value;
}

// 访问 Java 类的属性
export function getAttribute(Instance: Java.Wrapper, fieldName: string) {
    var clazz = Java.use("java.lang.Class")
    var field = Java.cast(Instance.getClass(), clazz).getDeclaredField(fieldName)
    field.setAccessible(true)
    return field.get(Instance)
}

// 检查模块中符号是否可用
export function isSymbolAvailable(moduleName: string, symbolName: string): boolean {
    const resolver = new ApiResolver("module");
    const matches = resolver.enumerateMatches("exports:" + moduleName + "!" + symbolName);

    if(matches){
        return matches.length > 0;
    }else{
        return false;
    }
}

// 包装函数，确保所有执行的函数符合要求的签名
export function invokeHookingFunction(func: (moduleName: string, is_base_hook: boolean) => void): (moduleName: string, is_base_hook: boolean) => void {
    return (moduleName: string, is_base_hook: boolean) => {
        func(moduleName, is_base_hook);
    };
}

// 从字节数组获取十六进制字符串
export function get_hex_string_from_byte_array(keyData: ArrayBuffer | Uint8Array): string{
    return Array
        .from(new Uint8Array(keyData)) // 将字节数组转换为 Uint8Array 然后转换为数组
        .map(byte => byte.toString(16).padStart(2, '0').toUpperCase()) // 将每个字节转换为两位十六进制字符串
        .join(''); // 将所有十六进制值连接成一个字符串
}
