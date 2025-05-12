import logging
from ..utils.config import Config

CFG = Config()

def create_logger(name: str) -> logging.Logger:
    """
    创建 logger
    :param name: 日志对象名称
    :return: logging.Logger 实例
    """
    #  create log formatter
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')

    # create log handler 
    logfile = CFG.get_deeply(['log', 'file'])
    if logfile == "stdout":
        handler = logging.StreamHandler() # wirte log to console
    else:
        handler = logging.FileHandler(logfile) # wirte log to file
    handler.setFormatter(formatter)

    # # create logger
    # logger = logging.getLogger(name)
    # # set logger handler
    # logger.addHandler(handler)

    # set log level
    level = CFG.get_deeply(['log', 'level'])
    if level == "debug":
        handler.setLevel(logging.DEBUG)
    elif level == "info":
        handler.setLevel(logging.INFO)
    elif level == "warning":
        handler.setLevel(logging.WARNING)
    elif level == "error":
        handler.setLevel(logging.ERROR)
    elif level == "critical":
        handler.setLevel(logging.CRITICAL)
    else:
        handler.setLevel(logging.INFO)

    # 创建/获取 Logger
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)  # 关键：Logger 的级别 ≤ Handler 的级别

    # 防止重复添加 Handler
    if not logger.handlers:
        logger.addHandler(handler)

    return logger