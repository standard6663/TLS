# Windows TLS 密钥获取

## 介绍

`windows.py` 是一个用于在 Windows 系统中获取 TLS 密钥的工具，使用 Python 3 运行，需要安装frida。可以根据需要调整密钥存储路径，或者选择只获取特定库（schannel）的密钥。schannel库的密钥存储路径在schannel_get.js中修改，默认为`C:\\Windows\\schannel_key.log`。其他库密钥存储路径在windows.py中修改，默认和windows.py路径相同。

## 使用说明：单独运行 `schannel_get.js`
frida -p (lsass.pid) -l schannel_get.js


