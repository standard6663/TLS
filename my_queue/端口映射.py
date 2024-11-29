from multiprocessing import Process, Manager, Lock
import random
import time
import socket
import ssl

# 假设接收到的流量数据
mock_traffic = [
    {"源ip": "192.168.1.1", "源端口": 12345, "目的ip": "183.2.172.185", "目的端口": 443}
]

# 处理流量的进程任务
def handle_packet(packet_data, process_data, lock):
    with lock:
        print(f"进程 {Process().name} 启动")
        print(f"处理流量 -> 源IP: {packet_data['源ip']}:{packet_data['源端口']}, 目的IP: {packet_data['目的ip']}:{packet_data['目的端口']}")

    # 创建套接字
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ssl_socket = ssl.wrap_socket(client_socket)  # 为套接字启用 HTTPS

    try:
        # 与目的IP:Port建立连接
        ssl_socket.connect((packet_data["目的ip"], packet_data["目的端口"]))
        print(f"进程 {Process().name}: 已建立与 {packet_data['目的ip']}:{packet_data['目的端口']} 的 HTTPS 连接")

        # 记录端口和对应关系
        local_port = ssl_socket.getsockname()[1]  # 获取自动分配的本地端口
        process_data[local_port] = {
            "源IP:Port": f"{packet_data['源ip']}:{packet_data['源端口']}",
            "目的IP:Port": f"{packet_data['目的ip']}:{packet_data['目的端口']}",
        }
        with lock:
            print(f"进程 {Process().name}: 记录端口映射 -> {local_port}: {process_data[local_port]}")

        # 模拟保持连接并发送测试数据包
        while True:
            with lock:
                print(f"进程 {Process().name}: 保持与 {packet_data['目的ip']} 的连接中...")
            
            # 每隔 3 秒发送一个测试数据包
            test_data = "GET / HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n".format(packet_data["目的ip"])
            ssl_socket.send(test_data.encode())
            with lock:
                print(f"进程 {Process().name}: 发送测试数据包 -> {test_data.strip()}")
            
            # 接收并打印响应
            response = ssl_socket.recv(4096)
            with lock:
                print(f"进程 {Process().name}: 收到响应:\n{response.decode('utf-8', errors='ignore')}")
            
            time.sleep(3)  # 每隔3秒发送一个测试数据包

    except Exception as e:
        print(f"进程 {Process().name}: 通信失败 -> {e}")
    finally:
        ssl_socket.close()
        print(f"进程 {Process().name}: 关闭连接")

# 主程序：接收流量并启动新进程处理
def simulate_traffic():
    manager = Manager()
    process_data = manager.dict()  # 用于存储端口和流量的对应关系
    lock = Lock()

    processes = []
    for packet in mock_traffic:
        # 启动新进程处理流量
        p = Process(target=handle_packet, args=(packet, process_data, lock))
        processes.append(p)
        p.start()

    # 等待所有进程完成
    for p in processes:
        p.join()

    print("所有流量处理完成")
    print("端口映射关系:", dict(process_data))

# 主函数
if __name__ == "__main__":
    simulate_traffic()
