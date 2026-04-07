import yaml
import os


class Config:
    _instance = None  # 类变量，保存唯一实例

    def __new__(cls, *args, **kwargs):
        """
        Config 单例模式，确保 Config 只有一个实例
        :param args: 参数
        :param kwargs: 关键字参数
        :return: Config 实例
        """
        if cls._instance is None:
            cls._instance = super(Config, cls).__new__(cls, *args, **kwargs)
        return cls._instance

    def __init__(self, config_file="config.default.yaml"):
        if not hasattr(self, '_initialized'):  # 确保初始化只执行一次
            self.config_file = config_file
            self.config = {}
            self.load_config()
            self._initialized = True

    def load_config(self):
        """
        从 YAML 文件加载配置
        """
        # 由于还未读取配置文件，因此直接打印错误提示，而不是使用 logger
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r', encoding='utf-8') as file:
                try:
                    self.config = yaml.safe_load(file) or {}
                except yaml.YAMLError as e:
                    print(f"Error loading YAML file: {e}")
        else:
            print(
                f"Config file {self.config_file} not found, using default settings.")
            self.config = self.default_config()

    def get(self, key: str, default=None):
        """
        获取配置项
        :param key: 配置项键
        :param default: 默认值, 默认为 None
        :return: 配置项值或默认值
        """
        return self.config.get(key, default)

    def get_deeply(self, keys: list, default=None) ->str :
        """
        获取嵌套配置项
        :param keys: 配置项键列表
        :param default: 默认值, 默认为 None
        :return: 配置项值或默认值
        """
        value = self.config
        for k in keys:
            value = value.get(k, "__not_found__")
            if value == "__not_found__":
                return default
        return value

    def default_config(self) -> dict:
        """
        返回默认配置
        :return: 默认配置dict
        """
        return {
            "log": {
                "file": "stdout",  # STDOUT or `filename`
                "level": "debug",   # debug, info, warning, error, critical
            },
            "NETWORK": {
                "DEVICE": "127.0.0.1",
                "INSIDE_IP": "192.168.4.1",       # 内部IP地址
                "EXTERNAL_IP": "192.168.0.112",   # 外部IP地址
                "NET_BRIDGE": "br0",             # 网络桥接接口
                "EXTERNAL_NIC": "enp7s0",        # 外部网络接口
                "FILTER_RULE": "tcp and src net 192.168.4.0/24",  # 过滤规则
                # "DST_PORT": "443",                # 目标端口
                "NETWORK SEGMENT": "192.168.4.0/24"
            },
            "MIDDLE":{
                "MIDDLE_IP": "192.168.0.112",
                "MIDDLE_PORT": "7891", #中间人劫持端口
            },
            "CONSOLE":{
                "CONSOLE_PROT":"12039",           # 网关端口
                "CONSOLE_SECRET":"midman_secret",
            },
            "DATABASE":{
                "DB_HOST":"10.201.200.191",
                "DB_PORT":"23306",
                "DB_NAME":"traffic_data",
                "DB_PASS": "tls_luo+zhi|",
                "DB_USER": "root"
            },
            "ROLE":{
                "GATEWAY": 'gateway',
                "MIDMAN": "midman"
            },
            "LOG_DIR": "log_file"  # 日志目录
        }

    def save_default_config(self):
        """
        仅在开发时调用，用于更新默认配置文件。
        """
        default = self.default_config()
        with open("./config.default.yaml", 'w', encoding='utf-8') as file:
            yaml.dump(default, file)
