import socket
from concurrent.futures import ThreadPoolExecutor

def scanport(ip, port, timeout=1):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, port)) == 0:
            try:
                banner = s.recv(1024).decode(errors='ignore').strip()
                print(f'+ {ip}:{port} OPEN - {banner}')
            except:
                print(f'+ {ip}:{port} OPEN')
            finally:
                s.close()
        else:
            s.close()
    except:
        pass

def scan(ip, start=1, end=1024):
    print(f'Scanning {ip}...')
    with ThreadPoolExecutor(max_workers=100) as t:
        for p in range(start, end + 1):
            t.submit(scanport, ip, p)

if __name__ == '__main__':
    target = input('Target IP: ')
    scan(target)


