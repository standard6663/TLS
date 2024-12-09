import socket

"""
we open a tcp service in the port 443 and bind it to the localhost.
but the client mistake it as 8.8.8.8
"""
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('127.0.0.1', 443))       #sudo
sock.listen(1)

soc, addr = sock.accept()

data = soc.recv(1024)
print(data.decode())

sock.close()