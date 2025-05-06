#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import sys
import frida
from AndroidFridaManager import FridaBasedException
import traceback
from ssl_logger import SSL_Logger
import logging


def write_debug_frida_file(debug_script_version):
    debug_script_file = "_ssl_log_debug.js"
    f = open(debug_script_file, 'wt', encoding='utf-8')
    f.write(debug_script_version)
    f.close()
    print(
        f"[!] written debug version of the frida script: {debug_script_file}")


class ArgParser(argparse.ArgumentParser):
    def error(self, message):
        print("sslkey_extract")
        print()
        print("Error: " + message)
        print()
        print(self.format_help().replace("usage:", "Usage:"))
        self.exit(0)


def main():

    parser = ArgParser(
        add_help=False,
        description="Extract TLS Keys.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False)

    args = parser.add_argument_group("Arguments")
    args.add_argument("-H", "--host", metavar="<ip:port>", required=False,
                      help="指定了远程设备的 IP 和端口，用于连接到远程的 Frida 设备")
    args.add_argument("-d", "--debug", required=False, action="store_const", const=True,
                      help="启用调试模式")
    args.add_argument("-f", "--full_capture", required=False, action="store_const", const=True, default=False,
                      help="捕获完整数据包，用-p <example.pcap>作为参数")
    args.add_argument("-k", "--keylog", metavar="<path>", required=False,
                      help="使用-k <example.log>捕获TLS密钥")
    args.add_argument("-p", "--pcap", metavar="<path>", required=False,
                      help="指定pcap文件")
    args.add_argument("-s", "--spawn", required=False, action="store_const", const=True,
                      help="如果不想hook已启动的程序，用该参数启动一个新的目标程序")
    args.add_argument("-v", "--verbose", required=False, action="store_const",
                      const=True, help="详细输出调试和日志信息")
    args.add_argument("exec", metavar="<executable/app name/pid>",
                      help="指定应用程序名称或者PID")
    parsed = parser.parse_args()

    if parsed.full_capture and parsed.pcap is None:
        parser.error("--full_capture需要添加-p参数指定数据包路径")
        exit(2)

    if parsed.full_capture and parsed.keylog is None:
        print("[*] 需要添加-k参数指定密钥材料路径")
        input()
    try:
        print("Start logging")
        print("Press Ctrl+C to stop logging\n")
        ssl_log = SSL_Logger(app=parsed.exec, pcap_name=parsed.pcap, verbose=parsed.verbose,
                             spawn=parsed.spawn, keylog=parsed.keylog, debug_mode=parsed.debug, full_capture=parsed.full_capture, host=parsed.host)

        ssl_log.install_signal_handler()
        ssl_log.start_extract_session()

        # 等待用户操作
        while ssl_log.running:
            pass
    except frida.TransportError as fe:
        print(f"[-] Problems while attaching to frida-server: {fe}")
        exit(2)
    except FridaBasedException as e:
        print(f"[-] Frida based error: {e}")
        exit(2)
    except frida.TimedOutError as te:
        print(f"[-] TimeOutError: {te}")
        exit(2)
    except frida.ProcessNotFoundError as pe:
        print(f"[-] ProcessNotFoundError: {pe}")
        exit(2)
    except Exception as ar:
        ex_type, ex_value, ex_traceback = sys.exc_info()

        trace_back = traceback.extract_tb(ex_traceback)

        stack_trace = list()

        for trace in trace_back:
            stack_trace.append("File : %s , Line : %d, Func.Name : %s, Message : %s" % (
                trace[0], trace[1], trace[2], trace[3]))

        if parsed.debug:
            print("Exception type : %s " % ex_type.__name__)
            print("Exception message : %s" % ex_value)
            print("Stack trace : %s" % stack_trace)

        if "unable to connect to remote frida-server: closed" in str(ar):
            print(
                "\n[-] frida-server is not running in remote device. Please run frida-server and rerun")

        print(f"\n[-] Unknown error: {ex_value}")

        ssl_log.pcap_cleanup(parsed.full_capture, parsed.pcap)
        ssl_log.cleanup(parsed.full_capture, parsed.debug)

    finally:
        ssl_log.pcap_cleanup(parsed.full_capture, parsed.pcap)
        ssl_log.cleanup(parsed.full_capture, parsed.debug)


if __name__ == "__main__":
    main()
