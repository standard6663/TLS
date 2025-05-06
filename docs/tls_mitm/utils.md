# Utils

## Config APIs

### Config 类

`Config` 类用于加载配置文件，获取配置项。默认配置文件为`./config.yaml`，如需自定义配置，可将模板文件`./config.default.yaml`重命名为`./config.yaml`并修改其中的配置项。

在开发时，若需要添加配置项，可以在`Config.default_config`函数中添加默认配置项，并调用`Config.save_default_config`函数更新`./config.default.yaml`模板文件。

1. **Config.__init__**
    * param
        * `config_file`: 默认为`config.yaml`
    * return
        * `None`
    * description
        * `Config` 初始化函数，生成唯一的配置文件对象
2. **Config.load_config**
    * param
        * `None`
    * return
        * `None`
    * description
        * 从`Config.config_file`中加载配置
3. **Config.get**
    * param
        * `key`: 配置中的键
    * return
        * 配置中键`key`对应的值
    * description
        * 获取配置中键`key`对应的值
4. **Config.get_deeply**
    * param
        * `keys`: 多层键组成的列表
    * return
        * 根据`keys`获取的多层键对应的值
    * description
        * 获取多层键对应的值，例如`['a', 'b']`对应`config['a']['b']`
5. **Config.default_config**
    * param
        * `None`
    * return
        * `None`
    * description
        * 生成默认配置数据，如需添加配置项，在此处修改。
6. **Config.save_default_config**
    * param
        * `None`
    * return
        * `None`
    * description
        * 保存默认配置到配置模板文件`./config.default.yaml`中

使用示例：

```python
from utils.config import Config

CFG = Config() # 初始化配置对象

log_config = CFG.get('log') # 获取配置项
log_level = CFG.get_deeply(['log', 'level']) # 获取多层配置项
```

---

## Log APIs

### create_logger 函数

`create_logger` 函数用于创建日志对象，用于记录程序运行时的信息。

* param
    * `name`: 日志对象名称，通常使用调用处模块名`__name__`
* return
    * `logger`: 日志对象 `logging.Logger` 实例
* description
    * 创建日志对象，根据配置设置日志级别和输出位置，日志只记录高于设置等级的信息。
    * 使用示例：
        ```python
        from utils.logger import create_logger

        logger = create_logger(__name__)

        logger.debug('debug message')       # 记录开发调试信息
        logger.info('info message')         # 记录程序运行信息
        logger.warning('warning message')   # 记录警告信息，可能出现问题
        logger.error('error message')       # 记录错误信息，可能导致功能缺失
        logger.critical('critical message') # 记录严重错误信息，可能导致程序崩溃
        ```

## DataWriterToFile 类

### get_session_id函数
* param
    * `addr`: 地址信息，可能是二元组(src_ip, src_port)或四元组(src_ip, src_port, dst_ip, dst_port)
* return
    * 会话的唯一标识符（字符串）
* description
    * 根据 addr 获取会话的唯一标识符（包含四元组和时间戳）。

### write_data函数
* param
    * `session_id`: 会话的唯一标识符,str
    * `data`: 要写入的数据,bytes
* return
    * 无
* description
    * 将数据写入会话对应的文件。

### write_outbound函数
* param
    * `outbound_queue`: 出站流量队列，线程间队列，继承自 queue.Queue
* return
    * 无
* description
    * 处理出站流量队列，数据格式为三元组 (addr, plein, _)，addr 为二元组 (src_ip, src_port)。

### write_reply函数
* param
    * `reply_queue`: 远程服务器回复队列，进程间队列，继承自 multiprocessing.Queue
* return
    * 无
* description
    * 处理远程服务器回复队列，数据格式为二元组 (addr, plein)，addr 为四元组 (src_ip, src_port, dst_ip, dst_port)。

### start_outbound_writing函数
* param
    * `outbound_queue`: 存储数据队列，类型为queue
* return
    * `outbound_thread`:线程对象_thread
* description
    * 启动出站流量队列的写线程。

### start_reply_writing函数
* param
    * `reply_queue`: 远程服务器回复队列，继承自 multiprocessing.Queue
* return
    * `reply_thread`:写线程对象
* description
    * 启动远程服务器回复队列的写线程。

### stop_writing函数
* param
    * 无
* return
    * 无
* description
    * 停止写文件线程
```python
writer = DataWriterToFile(addr_table)

# 创建队列
outbound_queue = queue.Queue()
reply_queue = multiprocessing.Queue()

# 启动出站流量队列的写线程，并获取线程对象
outbound_thread = writer.start_outbound_writing(outbound_queue)

# 启动远程服务器回复队列的写线程，并获取线程对象
reply_thread = writer.start_reply_writing(reply_queue)

# 模拟数据
outbound_queue.put((("192.168.1.100", 5000), b"outbound data", None))
reply_queue.put((("192.168.1.100", 5000, "10.0.0.1", 80), b"reply data"))

# 等待线程结束（可选）
outbound_thread.join()
reply_thread.join()

# 停止所有写线程
writer.stop_writing()
```