import os
import subprocess
import time
import threading
import tkinter as tk
from tkinter import ttk

class EnvVariableMonitorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("not_stop_visual")
        self.is_monitoring = False
        self.is_repeatedly_running = False
        self.monitor_thread = None
        self.repeat_thread = None
        self.executable_path = "C:\\Users\\10544\\Desktop\\TLS\\tpm-c\\TPMnew\\x64\\Debug\\gen.exe"
        
        # 环境变量设置，确保格式一致
        self.env_var_name = "SSLKEYLOGFILE"
        self.env_var_value = "C:\\Users\\lenovo\\Desktop\\keylogfile.log"  # 修改为与当前值一致的路径
        # 创建GUI元素
        self.status_label = ttk.Label(root, text="Status: Not Monitoring", font=("Arial", 12))
        self.status_label.pack(pady=10)

        self.start_button = ttk.Button(root, text="Start Monitoring", command=self.start_monitoring)
        self.start_button.pack(pady=5)

        self.stop_button = ttk.Button(root, text="Stop Monitoring", command=self.stop_monitoring, state=tk.DISABLED)
        self.stop_button.pack(pady=5)

        self.start_repeat_button = ttk.Button(root, text="Start tpm Execution", command=self.start_tpm_execution)
        self.start_repeat_button.pack(pady=5)

        self.stop_repeat_button = ttk.Button(root, text="Stop tpm Execution", command=self.stop_tpm_execution, state=tk.DISABLED)
        self.stop_repeat_button.pack(pady=5)

        self.exit_button = ttk.Button(root, text="Exit", command=self.exit_app)
        self.exit_button.pack(pady=10)

    def check_and_set_env_variable(self):
        while self.is_monitoring:
            cmd = f'cmd /c echo %SSLKEYLOGFILE%'
            current_value = subprocess.check_output(cmd, shell=True, text=True).strip()
            current_value = current_value.replace('/', '\\').strip('"')
            expected_value = self.env_var_value.strip('"')
            print(f"Current value of {self.env_var_name}: '{current_value}'")  # 调试输出
            print(f"Current value of self.env_var_value: '{self.env_var_value}'")
            if current_value != expected_value:
                self.update_status(f"{self.env_var_name} not found or not set correctly. Setting it now...")
                command = f'setx {self.env_var_name} "{self.env_var_value}"'
                subprocess.run(command, shell=True)
                time.sleep(1) 

                current_value = subprocess.check_output(cmd, shell=True, text=True).strip()
                if current_value == expected_value:
                    print("111") 
                    self.update_status(f"{self.env_var_name} is now set correctly.")
            else:
                self.update_status(f"{self.env_var_name} is already set correctly.")

            time.sleep(1)  # 每隔1秒检查一次


    def update_status(self, message):
        self.status_label.config(text=f"Status: {message}")

    def start_monitoring(self):
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitor_thread = threading.Thread(target=self.check_and_set_env_variable, daemon=True)
            self.monitor_thread.start()
            self.start_button.config(state=tk.DISABLED)
            self.stop_button.config(state=tk.NORMAL)
            self.update_status("Monitoring started...")

    def stop_monitoring(self):
        if self.is_monitoring:
            self.is_monitoring = False
            self.start_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
            self.update_status("Monitoring stopped.")

    def run_executable(self):
        if os.path.exists(self.executable_path):
            run_command = [self.executable_path]
            run_result = subprocess.run(run_command, capture_output=True, text=True)
            
            if run_result.returncode == 0:
                self.update_status(f"Execution successful. Output:\n{run_result.stdout}")
            else:
                self.update_status(f"Execution failed:\n{run_result.stderr}")
        else:
            self.update_status("Executable not found. Please check the path.")

    def tpm_execution(self):
        while self.is_repeatedly_running:
            self.run_executable()
            time.sleep(5)  # 每隔5秒调用一次exe文件

    def start_tpm_execution(self):
        if not self.is_repeatedly_running and os.path.exists(self.executable_path):
            self.is_repeatedly_running = True
            self.repeat_thread = threading.Thread(target=self.tpm_execution, daemon=True)
            self.repeat_thread.start()
            self.start_repeat_button.config(state=tk.DISABLED)
            self.stop_repeat_button.config(state=tk.NORMAL)
            self.update_status("Started tpm execution every 5 seconds.")

    def stop_tpm_execution(self):
        if self.is_repeatedly_running:
            self.is_repeatedly_running = False
            self.start_repeat_button.config(state=tk.NORMAL)
            self.stop_repeat_button.config(state=tk.DISABLED)
            self.update_status("Stopped tpm execution.")

    def exit_app(self):
        self.stop_monitoring()
        self.stop_tpm_execution()
        self.root.quit()

if __name__ == "__main__":
    root = tk.Tk()
    app = EnvVariableMonitorApp(root)
    root.mainloop()
