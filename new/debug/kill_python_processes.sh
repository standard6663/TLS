#!/bin/bash

# 查找占用 443 端口的进程
pids_443=$(lsof -t -i :443)

if [ -n "$pids_443" ]; then
    echo "找到占用 443 端口的进程，PID: $pids_443"
    # 终止占用 443 端口的进程
    kill -9 $pids_443
    echo "已终止占用 443 端口的进程 PID: $pids_443"
else
    echo "没有进程占用 443 端口"
fi

# 查找 Python 进程
pids_python=$(ps -ef | grep python | grep -v grep | awk '{print $2}')

if [ -n "$pids_python" ]; then
    echo "找到 Python 进程，PID: $pids_python"
    # 终止 Python 进程
    kill -9 $pids_python
    echo "已终止 Python 进程 PID: $pids_python"
else
    echo "没有 Python 进程"
fi