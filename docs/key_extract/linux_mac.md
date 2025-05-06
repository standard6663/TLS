# Linux和MacOS TLS 密钥获取

## 介绍

`extract.py` 是一个用于在 Linux和MacOS 系统中获取 TLS 密钥的工具，使用 Python 3 运行，需要安装frida（版本≥16）。可以根据需要调整参数。

## 代码结构
- agent目录下的文件是hook的源码，作用是在Frida中对目标程序挂钩。更改该目录下的代码后需要重新编译并将ssl_log.js文件放入extract目录。编译命令如下：
- `frida-compile agent/ssl_log.ts -o _ssl_log.js`
- extract目录下的文件用于启动和管理密钥获取程序

### 示例用法：
sudo python3 extract.py -k <密钥文件路径> <进程pid>



