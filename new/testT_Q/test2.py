class test:
    def __init__(self, pid, queue):
        self.q = queue
        self.pid = pid
    def send(self,msg):
        self.q.put(msg)