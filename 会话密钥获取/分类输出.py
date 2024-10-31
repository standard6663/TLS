import time
import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class FileChangeHandler(FileSystemEventHandler):
    def __init__(self, file_path):
        self.file_path = os.path.abspath(file_path)
        self.last_size = 0
        self.last_content = ""

    def on_modified(self, event):
        if os.path.abspath(event.src_path) == self.file_path:
            print(f"File modified: {self.file_path}")
            time.sleep(0.1)  # 等待100毫秒，确保文件写入完成
            
            try:
                with open(self.file_path, 'r', encoding='utf-8') as file:
                    current_content = file.read()
                    current_size = len(current_content)

                    if current_size < self.last_size:
                        # 文件内容被删除或截断
                        deleted_content = self.last_content[current_size:]
                        print("Content deleted:")
                        print(deleted_content)
                        self.last_content = current_content
                        self.last_size = current_size
                    else:
                        # 文件内容被添加
                        new_content = current_content[self.last_size:]
                        if new_content:
                            print("New content added:")
                            #print(new_content)
                            lines = new_content.split('\n')
                            i = 0
                            while i < len(lines):
                                line = lines[i].strip()
                                if line.startswith("CLIENT_RANDOM"):
                                    print("TLS1.2")
                                    print(line)
                                    i += 1
                                elif line.startswith("CLIENT_HANDSHAKE_TRAFFIC_SECRET"):
                                    print("TLS1.3")
                                    if i + 4 < len(lines):
                                        print(line)  # CLIENT_HANDSHAKE_TRAFFIC_SECRET
                                        print(lines[i+1].strip())  # SERVER_HANDSHAKE_TRAFFIC_SECRET
                                        print(lines[i+2].strip())  # CLIENT_TRAFFIC_SECRET_0
                                        print(lines[i+3].strip())  # SERVER_TRAFFIC_SECRET_0
                                        print(lines[i+4].strip())  # EXPORTER_SECRET
                                        i += 5
                                    else:
                                        print(line)
                                        i += 1
                                else:
                                    i += 1
                            
                        self.last_content = current_content
                        self.last_size = current_size

            except IOError as e:
                print(f"Error reading file: {e}")

def monitor_file(file_path):
    print(f"Monitoring file: {file_path}")
    
    event_handler = FileChangeHandler(file_path)
    observer = Observer()
    observer.schedule(event_handler, path=os.path.dirname(file_path), recursive=False)
    observer.start()
    print("Observer started, monitoring file changes...")
    try:
        while True:
            time.sleep(1)  # 主线程保持运行
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

if __name__ == "__main__":
    file_path = "C:\\Users\\10544\\Desktop\\keylogfile.log"  # 替换路径
    monitor_file(file_path)