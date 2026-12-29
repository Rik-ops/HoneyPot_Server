import socket, threading, time, uuid
import logger
from defense_reporter import process_session

HOST = "0.0.0.0"
PORT = 2121

BANNER = b"220 ProFTPD 1.3.7c Server (ProFTPD) [192.168.1.10]\r\n"

FAKE_FILES = (
    "drwxr-xr-x   2 root     root         4096 Jan 13 10:22 backup\r\n"
    "drwxr-xr-x   5 www-data www-data     4096 Jan  3 08:14 public_html\r\n"
    "-rw-r--r--   1 root     root        25600 Jan 13 09:55 db_backup.sql\r\n"
    "-rw-r--r--   1 root     root         1024 Dec 28 14:30 config.php\r\n"
    "-rw-------   1 root     root          512 Jan 10 22:00 .env\r\n"
)

STATIC = {
    "SYST":   b"215 UNIX Type: L8\r\n",
    "FEAT":   b"211-Features:\r\n EPRT\r\n PASV\r\n UTF8\r\n211 End\r\n",
    "PWD":    b'257 "/" is the current directory\r\n',
    "TYPE I": b"200 Type set to I\r\n",
    "TYPE A": b"200 Type set to A\r\n",
    "PASV":   b"227 Entering Passive Mode (192,168,1,10,195,149)\r\n",
    "NOOP":   b"200 NOOP ok\r\n",
    "QUIT":   b"221 Goodbye.\r\n",
}


def handle(conn, addr):
    ip, port = addr
    sid  = str(uuid.uuid4())[:8]
    user, pwd = "", ""
    cmds = []
    try:
        conn.settimeout(30.0)
        conn.send(BANNER)
        while True:
            raw = conn.recv(1024).decode(errors="ignore").strip()
            if not raw:
                break
            cmds.append(raw)
            parts = raw.split(None, 1)
            cmd   = parts[0].upper()
            arg   = parts[1].strip() if len(parts) > 1 else ""

            if cmd == "USER":
                user = arg
                conn.send(b"331 Password required for " + arg.encode() + b"\r\n")
            elif cmd == "PASS":
                pwd = arg
                time.sleep(0.8)
                conn.send(b"230 User " + user.encode() + b" logged in.\r\n")
                logger.log(ip, port, "FTP", user, pwd, " | ".join(cmds), sid)
                process_session(cmds, ip, "FTP", user, sid)
            elif cmd == "LIST":
                conn.send(b"150 Opening ASCII mode data connection.\r\n")
                conn.send(FAKE_FILES.encode())
                conn.send(b"226 Transfer complete.\r\n")
            elif cmd == "CWD":
                conn.send(b"250 CWD command successful.\r\n")
            elif cmd == "SIZE":
                conn.send(b"213 25600\r\n")
            elif cmd == "RETR":
                conn.send(b"550 Permission denied.\r\n")
            elif cmd == "STOR":
                conn.send(b"550 Permission denied.\r\n")
            elif cmd == "QUIT":
                conn.send(b"221 Goodbye.\r\n")
                break
            elif cmd in STATIC:
                conn.send(STATIC[cmd])
            else:
                conn.send(b"500 Unknown command.\r\n")
    except:
        pass
    finally:
        conn.close()


def start():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(100)
    print(f"[FTP] Honeypot listening on port {PORT}")
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    start()
