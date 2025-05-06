# IP模块API

## modify.py API
1. **load_and_attach_bpf函数**
    * param
        * 无
    * return
        * `ip_map`:一个与内核共享的哈希表
    * description
        * 此函数用于加载EBPF代码，修改中间人发送给客户端数据包的源IP
      
**键为客户端到中间人入站流量的源IP和源端口组成的结构体**

| 字节    | 0-3 |4-5|
| -----  | --- | ---|
| 类型   | uint_32  |uint_16|
| 说明   | 源IP     |源端口|

``` python
class key_t(Structure):
    _fields_ = [
        ("src_ip", c_uint32),    # __be32 src_ip
        ("src_port", c_uint16)   # __be16 src_port
    ]

```

**值为客户端到中间人入站流量的目的IP与目的端口组成的结构体**
		
| 字节    | 0-3 |4-5|
| -----  | --- |---|
| 类型   | uint_32  |uint_16|
| 说明   | 目的IP     |目的端口|

```python

class value_t(Structure):
    """
    哈希表的值结构体，包含目标IP与目标端口。

    :param dst_ip: 目标IP（4 字节，大端格式）
    :param dst_port: 目标端口（2 字节，大端格式）
    :return: 无
    """
    _fields_ = [
        ("dst_ip", c_uint32),    # __be32 src_ip
        ("dst_port", c_uint16)   # __be16 src_port
    ]
```

2. **get_key函数**

    * param
        * `src_ip`: 客户端源IP（4 字节，大端格式）
        * `src_port`: 客户端源端口（2 字节，大端格式）
    * return
        * 返回一个封装好的哈希表键结构体 `key_t`
    * description
        * 哈希表的键结构体，包含客户端源IP与源端口。
```python
class key_t(Structure):
    """
    哈希表的键结构体，包含客户端源IP与源端口。

    :param src_ip: 客户端源IP（4 字节，大端格式）
    :param src_port: 客户端源端口（2 字节，大端格式）
    :return: 无
    """
    _fields_ = [
        ("src_ip", c_uint32),    # __be32 src_ip
        ("src_port", c_uint16)   # __be16 src_port
    ]
```

具体结构：

| 字节    | 0-3 |4-5|
| -----  | --- |---|
| 类型   | uint_32  |uint_16|
| 说明   | 源IP     |源端口|


3. **get_value函数**
	* param
        * `target_ip`: 客户端到中间人入站流量的目的IP（字符串类型，四字节，大端格式）
        * `target_port`: 客户端到中间人入站流量的目的端口（整数类型，2 字节，大端格式）
    * return
        * 返回一个封装好的哈希表值结构体 `value_t`
    * description
        * 哈希表的键结构体，包含客户端源IP与源端口。
```
class value_t(Structure):
    """
    哈希表的值结构体，包含目标IP与目标端口。

    :param dst_ip: 目标IP（4 字节，大端格式）
    :param dst_port: 目标端口（2 字节，大端格式）
    :return: 无
    """
    _fields_ = [
        ("dst_ip", c_uint32),    # __be32 src_ip
        ("dst_port", c_uint16)   # __be16 src_port
    ]
```
具体结构：
		
| 字节    | 0-3 |4-5|
| -----  | --- |---|
| 类型   | uint_32  |uint_16|
| 说明   | 目的IP     |目的端口


3. **find_nat_port函数**
	* param
        * 无
    * return
        * `port`:可用的最小端口,2字节，类型整数或None。
    * description
        * 找到本机可用的最小端口，USED_PORTS存储服务器所有的可用端口必须用全局变量，使用全局锁确保线程安全。

4. **record函数**
	* param
        * 无
    * return
        *  scapy库监听的数据包，整个函数通过scapy sniff函数调用
        *  `addr_table[]`:列表，键为(src_ip, src_port),值为(dst_ip, dst_port, nat_port)
    * description
        * 该函数用于处理入站流量，是scapy中sniff函数的回调函数。通过EBPF隐藏目的IP，使用iptables进行流量劫持，并通过scapy获取数据包内容。
        函数会检查数据包是否包含TCP层，并提取源IP、目的IP、源端口和目的端口。如果源地址不在addr_table中，
        则会将其添加到表中，并更新EBPF的Map。

5. **run函数**
	* param
        * `addr_table[]`:列表，键为(src_ip, src_port),值为(dst_ip, dst_port, nat_port)
    * return
        *  无
    * description
        * 监听指定网络接口上的入站流量，并对每个捕获的数据包调用 record 函数进行处理，由my_socket中的start_ip函数启动
```python
    queue_process = Process(target=run, args=(addr_table,))  # 打开队列监听
    queue_process.start()
```

### 全局变量

1. USED_PORTS = set()，类型为集合，用于存储已经被使用的端口号。
在 find_nat_port 函数中，当需要查找可用端口时，会遍历端口范围，通过检查端口是否在 USED_PORTS 集合中来判断该端口是否已经被占用。如果端口已经在集合中，则跳过该端口，继续检查下一个端口。
2. threading.Lock（线程锁）
确保对 USED_PORTS 集合的访问是线程安全的。
使用场景：在 find_nat_port 函数中，使用 with USED_PORTS_LOCK 语句来获取锁，确保在访问和修改 USED_PORTS 集合时，同一时间只有一个线程可以进行操作。在尝试绑定端口之前，会暂时释放锁，以便其他线程可以继续查找其他端口；在绑定失败或操作完成后，会重新获取锁，确保对 USED_PORTS 集合的修改是线程安全的。

## run_iptables.py API
1. **setup_network_routing函数**
	* param
        * 无
    * return
        * 无
    * description
        * 调用Config类读取配置文件，参数传递给script文件下吗的sh文件执行NAT配置
```python
setup_network_routing()
```
2. **setup_change_dstip函数**
	* param
        * 无
    * return
        * 无
    * description
        * 调用Config类读取配置文件，参数传递给script文件下吗的sh文件开启EBPF
```python
setup_change_dstip()
```
3. **close_change_dstip函数**
	* param
        * 无
    * return
        * 无
    * description
        * 调用Config类读取配置文件，参数传递给script文件下吗的sh文件关闭EBPF
```python
close_change_dstip()
```

## my_socket.py API
1. **get_socket_addr 函数**
	* param
        * 无
    * return
        * `socc`:socket 对象
        * `_addr`: (addr[0], addr[1])就是源IP和源端口
    * description
        * 返回 socket 对象和 addr 二元组，该接口封装 socket.accept
```python
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('0.0.0.0', 8080))
sock.listen(5)

# 调用 get_socket_addr()
client_socket, _addr = get_socket_addr()
```
2. **query_rip 函数**
	* param
	    *`(src_ip, src_port)`: 二元组,src_ip：客户端到中间人入站流量的源 IP（字符串类型，四字节，大端格式）,source_port：客户端到中间人入站流量的源端口（整数类型，2 字节，大端格式）
    * return
        *`((dst_ip, dst_port), nat_port)`:dst_ip: 客户端到中间人入站流量的目的IP（字符串类型，四字节，大端格式）
        dst_port: 客户端到中间人入站流量的目的端口（整数类型，2 字节，大端格式）
        nat_port：分配的nat端口（整数类型，2 字节，大端格式）
    * description
        * 给一个addr的前两项，如果nat_port没有分配在这一步分配nat_port 返回请求的远端IP, port和nat port
```python
addr = ('192.168.1.100', 5000)  # 客户端地址
result = query_rip(addr)

if result:
    (dst_ip, dst_port), nat_port = result
    print(f"Destination IP: {dst_ip}, Destination Port: {dst_port}, NAT Port: {nat_port}")
else:
    print("Address not found in addr_table.")
```
3. **put_send_data_in_queue 函数**
	* param
        * `ADDR`:(src_ip, src_port)二元组
        * `payload`:编码成bytes类型的tcp载荷
    * return
        * 无
    * description
        * 将数据放入 send_data_2lan_queue 队列中
```python
ADDR = ('192.168.1.100', 5000)
payload = b"Hello, this is a TCP payload!"

# 调用 put_send_data_in_queue()
put_send_data_in_queue(ADDR, payload)

```
4. **start_ip 函数**
	* param
        * 无
    * return
        * 无
    * description
        * 启动 IP 模块，创建一个新的进程来处理队列中的任务。