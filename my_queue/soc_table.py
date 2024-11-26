class SocItem():
    def __init__(self, addr):
        self.dic = {"Exist":0,        #有效位，1表示完全有效，0表示透明代理连接关闭，-1表示不存在该项或该项已删除
        "hostIP":addr[0], "hostPort":addr[1], "tarIP":addr[2], "tarPort":addr[3],        #addr,  先内网再外网
        "socc":None,            #透明代理使用的socket对象
        "smch":None,            #协议状态机
        "mapPort": None,        #映射后的端口
        "locked": None,            #读写锁
        }
    
    def deprecate(self):
        """
        回收资源
        """
        del(self.dic["smch"])
        del(self.dic["socc"])
        del(self.dic["locked"])
        self.dic["Exist"] = -1
    def show(self):
        print(self.dic)

class Soc_table(list):
    def append(self, addr=(None, None, None, None)):
        """
        首先寻找空位，如果没有再创建新的
        """
        _idx = self._findExist()
        new_dict = SocItem(addr)
        if _idx is not None:
             self[_idx] = new_dict
        else:
            super().append(new_dict)
    
    def findAddr(self, addr):
        i = 0 
        for item in self:
            if item["hostIP"] == addr[0] and item["hostPort"] == addr[1] and item["tarIP"] == addr[2] and item["tarPort"] == addr[3]:
                return i        #INDEX
            i += 1
        return None
    
    def _findExist(self):
        i = 0
        for item in self:
            if item["Exist"] == -1:
                return i
            i += 1
        return None
    
    def show(self):
        for item in self:  
            item.show()

    def setTo0(self, index):
        """
        将对应项置0
        """
        self[index]["Exist"] = 0

    def pop(self, index):
        """
        重写pop方法
        """
        self[index].deprecate()


if __name__=="__main__":
    soc_tabll = soc_table()
    addrr = ("192.168.1.100", 80, "192.168.1.1", 8080)
    soc_tabll().append(addrr)
    soc_tabll().show()
