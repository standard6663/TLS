import { devlog, devlog_error, log } from "../util/log.js";
import { isMacOS } from "../util/process_infos.js"

type Pattern = {
    primary: string;
    fallback: string;
};

type ActionPatterns = {
    "Dump-Keys": Pattern;
    "SSL_Read": Pattern;
    "SSL_Write": Pattern;
    "Install-Key-Log-Callback": Pattern;
    "KeyLogCallback-Function": Pattern;
};

export function get_CPU_specific_pattern(default_pattern : { [arch: string]: { primary: string; fallback: string } }): { primary: string; fallback: string } {
    let arch = Process.arch.toString(); // 获取架构，例如 "x64", "arm64"
    if(arch == "ia32"){
        arch = "x86"
    }
    
    if (default_pattern[arch]) {
        return default_pattern[arch];  // 返回架构对应的模式
    } else {
        throw new Error(`No patterns found for CPU architecture: ${arch}`);
    }
}

export class PatternBasedHooking {
    found_ssl_log_secret: boolean;
    module: Module;
    private patterns: any = {};
    private rescannedRanges: Set<string> = new Set(); 

    constructor(module: Module) {
        this.found_ssl_log_secret = false;
        this.module = module;
    }

    private createRegexFromModule(moduleName: string): RegExp {
        // 匹配模块的基本名称并确保它以 .so 结尾
        const baseName = moduleName.replace(/\d+(\.\d+)*\.so$/, '.so');
        // 创建一个正则表达式，用于匹配基础名称和版本号
        const regexPattern = `.*${baseName.replace(/\./g, '\\.')}$`;
        return new RegExp(regexPattern);
    }

    // 使用模式进行 Hook，并提供自定义函数处理 onEnter 和 onLeave
    hookByPattern(
        patterns: { primary: string; fallback: string },
        pattern_name: string,
        onMatchCallback: (args: any[]) => void,
        onCompleteCallback: (found: boolean) => void
    ): void {
        const moduleBase = this.module.base;
        const moduleSize = this.module.size;
        this.found_ssl_log_secret = false;

        var pattern: string = "";
        if (pattern_name === "primary_pattern") {
            pattern = patterns.primary;
        }else{
            pattern = patterns.fallback;
        }

        Memory.scan(moduleBase, moduleSize, pattern, {
            onMatch: (address) => {
                this.found_ssl_log_secret = true;
                log(`Pattern found at (${pattern_name}) address: ${address}`); // 找到模式的地址
                log(`Pattern based hooks installed.`); // 安装基于模式的 Hook

                // 使用提供的 onMatchCallback 附加 Hook
                Interceptor.attach(address, {
                    onEnter: function (args) {
                        onMatchCallback(args);
                    },
                    onLeave: function (retval) {
                    }
                });
            },
            onError: (reason) => {
                if(!this.found_ssl_log_secret){
                    devlog_error('There was an error scanning memory: '+reason); // 扫描内存时出错
                    devlog_error('Trying to rescan memory with permissions in mind'); // 尝试使用权限重新扫描内存
                    this.hookByPatternOnlyReadableParts(patterns, pattern_name, onMatchCallback,(pattern_success) => {
                        // 如果主模式不起作用，尝试回退模式
                        if (!pattern_success) {
                            devlog("Primary pattern failed, trying fallback pattern..."); // 主模式失败，尝试回退模式
                            this.hookByPatternOnlyReadableParts(patterns, "fallback_pattern", onMatchCallback, (pattern_success_alt) => {
                                if (!pattern_success_alt) {
                                    devlog("None of the patterns worked. You may need to adjust the patterns."); // 所有模式均失败，需要调整模式
                                }
                            });
                        }

                    });
                }
            },
            onComplete: () => {
                onCompleteCallback(this.found_ssl_log_secret);
            }
        });
    }

    // 仅扫描可读部分并进行 Hook
    hookByPatternOnlyReadableParts(
        patterns: { primary: string; fallback: string },
        pattern_name: string,
        onMatchCallback: (args: any[]) => void,
        onCompleteCallback: (found: boolean) => void
    ): void {
        devlog(`trying to scan only readable parts of ${this.module.name} ...`); // 尝试仅扫描模块的可读部分

        var pattern: string = "";
        if (pattern_name === "primary_pattern") {
            pattern = patterns.primary;
        }else{
            pattern = patterns.fallback;
        }

        // 枚举指定模块的所有可读内存范围并扫描每个范围
        this.module.enumerateRanges('r--').forEach((range: MemoryRange) => {
            const rangeKey = `${range.base}-${range.size}`; // 每个内存范围的唯一键
            
            devlog(`Scanning readable memory range in module: ${this.module.name}, Range: ${range.base} - ${range.base.add(range.size)}, Size: ${range.size}`); // 扫描模块中的可读内存范围
            

            Memory.scan(range.base, range.size, pattern, {
                onMatch: (address: NativePointer, size: number) => {
                    this.found_ssl_log_secret = true;
                    log(`Pattern found at (${pattern_name}) address: ${address.toString()}`); // 找到模式的地址
                    log(`Pattern based hooks installed.`); // 安装基于模式的 Hook

                    // 使用提供的 onMatchCallback 附加 Hook
                    Interceptor.attach(address, {
                        onEnter: function (args) {
                            onMatchCallback(args);
                        },
                        onLeave: function (retval) {
                        }
                    });
                },
                onError: (reason: string) => {
                    devlog_error(`Error scanning memory for range: ${range.base} - ${range.base.add(range.size)}, Reason: ${reason}`); // 扫描内存时出错
                },
                onComplete: () => {
                    if (this.rescannedRanges.has(rangeKey)) {
                        return;
                    }else{
                        onCompleteCallback(this.found_ssl_log_secret);
                    }
                }
            });
        });

    }

    hookModuleByPattern(
        patterns: { primary: string; fallback: string },
        onMatchCallback: (args: any[]) => void
    ): void {
        const moduleBase = this.module.base;
        const moduleSize = this.module.size;
        devlog(`Module Base Address: ${moduleBase}`); // 模块基地址
        devlog(`Module Size: ${moduleSize}`); // 模块大小

        // 首先使用主模式进行 Hook
        this.hookByPattern(patterns, "primary_pattern", onMatchCallback, (pattern_success) => {
            // 如果主模式不起作用，尝试回退模式
            if (!pattern_success) {
                devlog("Primary pattern failed, trying fallback pattern..."); // 主模式失败，尝试回退模式
                this.hookByPattern(patterns, "fallback_pattern", onMatchCallback, (pattern_success_alt) => {
                    if (!pattern_success_alt) {
                        devlog("None of the patterns worked. You may need to adjust the patterns."); // 所有模式均失败，可能需要调整模式
                    }
                });
            }
        });
    }

    private loadPatternsFromJSON(jsonContent: string): void {
        try {
            this.patterns = JSON.parse(jsonContent); // 从 JSON 加载模式
            devlog("Patterns loaded successfully from JSON."); // 成功加载模式
        } catch (error) {
            devlog("[-] Error loading or parsing JSON pattern:  "+ error); // 加载或解析 JSON 时出错
        }
    }

    private invoke_pattern_based_hooking(action: keyof ActionPatterns, module_name: string, platform: string, arch: string, hookCallback: (args: any[]) => void){
        var action_specific_patterns = this.get_action_specific_pattern(module_name, platform, arch,action);

        devlog(`Using ${action} patterns for ${platform} and ${arch}`); // 使用特定操作的模式
        this.hookModuleByPattern(action_specific_patterns, hookCallback);
    }

    // 根据当前的 CPU 架构和操作获取特定的模式
    private get_action_specific_pattern(module_name: string, platform: string, arch: string, action: keyof ActionPatterns): Pattern {
            const archPatterns = this.patterns.modules[module_name][platform][arch];
            if (archPatterns[action]) {
                return archPatterns[action];
            } else {
                devlog(`No patterns found for action: ${action} on architecture: ${arch}`); // 没有找到适合当前架构和操作的模式
            }    
    }

    public hook_DumpKeys(module_name: string, json_module_name: string, jsonContent: string, hookCallback: (args: any[]) => void): void {
        this.hook_with_pattern_from_json("Dump-Keys",module_name, json_module_name, jsonContent, hookCallback); // 使用模式从 JSON 中进行 Hook
    }

    public hook_tls_keylog_callback(module_name: string, json_module_name: string, jsonContent: string, hookCallback: (args: any[]) => void): void {
        this.hook_with_pattern_from_json("KeyLogCallback-Function",module_name, json_module_name, jsonContent, hookCallback);
        this.hook_with_pattern_from_json("Install-Key-Log-Callback",module_name, json_module_name, jsonContent, hookCallback);
    }

    public hook_ssl_read_and_write(module_name: string, json_module_name: string, jsonContent: string, hookCallback: (args: any[]) => void): void {
        this.hook_with_pattern_from_json("SSL_Read",module_name, json_module_name, jsonContent, hookCallback);
        this.hook_with_pattern_from_json("SSL_Write",module_name, json_module_name, jsonContent, hookCallback);
    }

    // 使用 JSON 中的模式进行 Hook
    private hook_with_pattern_from_json(action_type:keyof ActionPatterns, module_name: string, json_module_name: string, jsonContent: string, hookCallback: (args: any[]) => void): void {
        // 从 JSON 文件加载模式
        this.loadPatternsFromJSON(jsonContent);

        let platform = Process.platform.toString(); // e.g., linux, android
        if(isMacOS()){
            platform = "macos";
        }
        let arch = Process.arch.toString(); // e.g., x64, arm64
        if(arch == "ia32"){
            arch = "x86"
        }
        const regex = this.createRegexFromModule(module_name);

        // 根据平台和架构访问相应的模式
        if (this.patterns.modules[module_name] && 
            this.patterns.modules[module_name][platform] && 
            this.patterns.modules[module_name][platform][arch]) {
                this.invoke_pattern_based_hooking(action_type, module_name, platform, arch, hookCallback);
        }else if (this.patterns.modules[json_module_name] && 
            this.patterns.modules[json_module_name][platform] && 
            this.patterns.modules[json_module_name][platform][arch]) {
                this.invoke_pattern_based_hooking(action_type, json_module_name, platform, arch, hookCallback);
        }else {
            for (const jsonModuleName in this.patterns.modules) {
                if (regex.test(module_name)) {
                    if (this.patterns.modules[jsonModuleName][platform] && this.patterns.modules[jsonModuleName][platform][arch]) {
                        this.invoke_pattern_based_hooking(action_type, jsonModuleName, platform, arch, hookCallback);   
                    }
                }else{
                    devlog("[-] No patterns available for the current platform or architecture."); // 当前平台或架构没有可用的模式
                }
            }
            
        }
    }
}
