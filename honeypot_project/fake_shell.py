import socket, threading, time, uuid
import logger
from defense_reporter import process_session

HOST = "0.0.0.0"
PORT = 2222

BANNER     = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
FAKE_MOTD  = (
    b"\r\nWelcome to Ubuntu 22.04.3 LTS "
    b"(GNU/Linux 5.15.0-91-generic x86_64)\r\n"
    b"\r\n"
    b" * Documentation:  https://help.ubuntu.com\r\n"
    b" * Management:     https://landscape.canonical.com\r\n"
    b"\r\n"
    b"Last login: Mon Jan 15 09:12:33 2024 from 10.0.0.5\r\n"
)
PROMPT = b"root@ubuntu-server:~# "

RESPONSES = {
    "ls":           b"bin  boot  dev  etc  home  lib  media  opt  root  srv  tmp  usr  var\r\n",
    "ls -la":       b"total 64\r\ndrwxr-xr-x 18 root root 4096 Jan  3 10:22 .\r\n"
                    b"drwxr-xr-x 18 root root 4096 Jan  3 10:22 ..\r\n"
                    b"drwx------  4 root root 4096 Jan 15 09:12 .ssh\r\n"
                    b"-rw-r--r--  1 root root  570 Jan  3 10:22 .bashrc\r\n",
    "whoami":       b"root\r\n",
    "id":           b"uid=0(root) gid=0(root) groups=0(root)\r\n",
    "pwd":          b"/root\r\n",
    "hostname":     b"ubuntu-server\r\n",
    "uname -a":     b"Linux ubuntu-server 5.15.0-91-generic "
                    b"#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 "
                    b"x86_64 x86_64 x86_64 GNU/Linux\r\n",
    "cat /etc/passwd":  b"root:x:0:0:root:/root:/bin/bash\r\n"
                        b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
                        b"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\r\n"
                        b"...(truncated)\r\n",
    "cat /etc/shadow":  b"root:$6$xyz$fakehashhere:19723:0:99999:7:::\r\n"
                        b"...(truncated)\r\n",
    "cat /etc/os-release": b'NAME="Ubuntu"\r\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\r\n'
                           b'ID=ubuntu\r\nID_LIKE=debian\r\n',
    "ps aux":       b"USER       PID %CPU %MEM    VSZ   RSS TTY  STAT START  TIME COMMAND\r\n"
                    b"root         1  0.0  0.1  22548  1032 ?    Ss   Jan13  0:01 /sbin/init\r\n"
                    b"root       512  0.0  0.3  72296  3244 ?    Ss   Jan13  0:00 /usr/sbin/sshd\r\n",
    "ifconfig":     b"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n"
                    b"      inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255\r\n"
                    b"      ether 02:42:ac:11:00:02  txqueuelen 0\r\n",
    "ip addr":      b"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>\r\n"
                    b"    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\r\n",
    "netstat":      b"Active Internet connections\r\n"
                    b"Proto  Local Address    Foreign Address  State\r\n"
                    b"tcp    0.0.0.0:22       0.0.0.0:*        LISTEN\r\n"
                    b"tcp    0.0.0.0:80       0.0.0.0:*        LISTEN\r\n",
    "df -h":        b"Filesystem      Size  Used Avail Use% Mounted on\r\n"
                    b"/dev/sda1        50G   12G   36G  25% /\r\n"
                    b"tmpfs           2.0G     0  2.0G   0% /dev/shm\r\n",
    "free -h":      b"              total   used   free\r\n"
                    b"Mem:           3.8G   1.2G   2.6G\r\n"
                    b"Swap:          2.0G     0B   2.0G\r\n",
    "history":      b"    1  ls\r\n    2  cd /var/www\r\n    3  cat /etc/shadow\r\n"
                    b"    4  uname -a\r\n    5  history\r\n",
    "env":          b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\r\n"
                    b"HOME=/root\r\nSHELL=/bin/bash\r\nUSER=root\r\n",
    "uptime":       b" 10:32:11 up 12 days,  3:14,  1 user,  load average: 0.01, 0.05, 0.00\r\n",
}


def handle(conn, addr):
    ip, port = addr
    sid  = str(uuid.uuid4())[:8]
    cmds = []
    user, pwd = "unknown", "unknown"
    try:
        conn.settimeout(30.0)
        conn.send(BANNER)
        time.sleep(0.3)
        conn.send(b"login as: ")
        user = conn.recv(256).decode(errors="ignore").strip()
        conn.send(b"Password: ")
        pwd  = conn.recv(256).decode(errors="ignore").strip()
        time.sleep(1.2)   # realistic auth delay
        conn.send(FAKE_MOTD)
        conn.send(PROMPT)

        while True:
            try:
                data = conn.recv(1024).decode(errors="ignore").strip()
                if not data:
                    break
                cmds.append(data)
                cmd = data.lower().strip()
                if cmd in ("exit", "logout", "quit"):
                    conn.send(b"logout\r\n")
                    break
                resp = RESPONSES.get(
                    cmd,
                    f"bash: {data}: command not found\r\n".encode()
                )
                time.sleep(0.08)
                conn.send(resp)
                conn.send(PROMPT)
            except:
                break
    except:
        pass
    finally:
        logger.log(ip, port, "SSH", user, pwd, " | ".join(cmds), sid)
        if cmds:
            process_session(cmds, ip, "SSH", user, sid)
        conn.close()


def start():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(100)
    print(f"[SSH] Honeypot listening on port {PORT}")
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    start()
