class AddrItem():
    def __init__(self, addr):
        self.dic = {
            "Exist": 1,  # 有效位，1表示完全有效，0表示透明代理连接关闭，-1表示不存在该项或该项已删除
            "hostIP": addr[0],
            "hostPort": addr[1],
            "tarIP": addr[2],
            "tarPort": addr[3],  # addr, 先内网再外网
        }
    
    def deprecate(self):
        """
        回收资源
        """
        self.dic["Exist"] = -1

    def show(self):
        print(self.dic)

class AddrTable(list):
    """"
    地址表
    由所有进程共享
    """
    def append(self, addr=(None, None, None, None)):
        """
        首先寻找空位，如果没有再创建新的
        """
        _idx = self._findExist()
        new_dict = AddrItem(addr)
        if _idx is not None:
             self[_idx] = new_dict
        else:
            super().append(new_dict)
    
    def findAddr(self, addr):
        i = 0
        if addr[2] == 'ANY' and addr[3] == 'ANY':       #只搜索客户主机
            for item in self:
                if item.dic['Exist'] > 0 and item.dic["hostIP"] == addr[0] and item.dic["hostPort"] == addr[1]:
                    return i        #INDEX
                i += 1
            return None
        else:
            for item in self:
                if item.dic["hostIP"] == addr[0] and item.dic["hostPort"] == addr[1] and item.dic["tarIP"] == addr[2] and item.dic["tarPort"] == addr[3]:
                    return i        #INDEX
                i += 1
            return None
    
    def _findExist(self):
        i = 0
        for item in self:
            if item.dic["Exist"] == -1:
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
        self[index].dic["Exist"] = 0

    def pop(self, index):
        """
        重写pop方法
        """
        self[index].deprecate()

class SocTable():
    """
    被动管理连接的表
    """
    def __init__(self):
        self.slist = [None] * 100

    def insert(self, INDEX, socc, smch):
        """
        输入一个INDEX，判断该位置是否为空项
        如果不是空，说明之前这个位置有过对象，但是连接断开了，需要回收资源
        """
        if self.slist[INDEX] is not None:
            del self.slist[INDEX][0]
            del self.slist[INDEX][1]
        self.slist[INDEX] = (0,0)
        self.slist[INDEX][0] = socc
        self.slist[INDEX][1] = smch
    
    def get_soc(self, INDEX):
        """
        输入一个INDEX，返回对应soc
        """
        return self.slist[INDEX][0]
    
    def get_smch(self, INDEX):
        """
        输入一个INDEX，返回对应smch
        """
        return self.slist[INDEX][1]


if __name__=="__main__":
    soc_tabll = AddrTable()
    addrr = ("192.168.1.100", 80, "192.168.1.1", 8080)
    soc_tabll().append(addrr)
    soc_tabll().show()
