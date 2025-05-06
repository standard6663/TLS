import os
import subprocess
import time
import psutil  # 引入 psutil 库，用于获取进程信息
import threading  # 引入 threading 模块，用于多线程操作


class AutoRunMonitor:
    def __init__(self):
        current_directory = os.getcwd()
        self.env_var_name = "SSLKEYLOGFILE"
        self.env_var_value = os.path.join(current_directory, "browser.log")

    def update_status(self, message):
        """打印状态消息"""
        print(f"[STATUS]: {message}")

    def check_and_set_env_variable(self):
        """监控并设置环境变量"""
        while True:
            current_value = os.environ.get(self.env_var_name)
            if current_value != self.env_var_value:
                self.update_status(f"{self.env_var_name} not set or incorrect. Setting it now...")
                command = f'setx {self.env_var_name} "{self.env_var_value}"'
                subprocess.run(command, shell=True)
                os.environ[self.env_var_name] = self.env_var_value  # 更新当前 Python 进程的环境变量
            else:
                self.update_status(f"{self.env_var_name} is already set correctly.")
            time.sleep(1)

    def get_lsass_pid(self):
        """获取 lsass.exe 的进程 ID"""
        for process in psutil.process_iter(['pid', 'name']):
            try:
                if process.info['name'] and process.info['name'].lower() == 'lsass.exe':
                    return process.info['pid']
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        return None

    def run_frida_command(self):
        """执行 Frida 命令"""
        lsass_pid = self.get_lsass_pid()
        print(lsass_pid)
        if not lsass_pid:
            self.update_status("LSASS process not found. Cannot execute Frida command.")
            return

        command = ["frida.exe", "-p", str(lsass_pid), "-l", "schannel_get.js"]
        try:
            run_result = subprocess.run(command, capture_output=True, text=True, shell=True)
            if run_result.returncode == 0:
                self.update_status(f"Frida command executed successfully.\nOutput:\n{run_result.stdout}")
            else:
                self.update_status(f"Frida command execution failed:\n{run_result.stderr}")
        except Exception as e:
            self.update_status(f"An exception occurred:\n{str(e)}")


if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.realpath(__file__))
    os.chdir(script_dir)  # 切换到脚本所在目录
    monitor = AutoRunMonitor()
    # 1. 开始设置环境变量
    print("[INFO]: Starting environment variable monitoring...")
    env_thread = threading.Thread(target=monitor.check_and_set_env_variable, daemon=True)
    env_thread.start()
    # 2. 执行 Frida 命令
    print("[INFO]: Running Frida command...")
    monitor.run_frida_command()

    # 阻止脚本退出
    while True:
        time.sleep(1)
