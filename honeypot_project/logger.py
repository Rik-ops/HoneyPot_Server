import sqlite3, os
import urllib.request
import json
from datetime import datetime

DB = "honeypot.db"

_location_cache = {}

def get_ip_location(ip):
    # Skip local and private network IPs
    if ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10.") or ip == "unknown":
        return "Local Network"
        
    if ip in _location_cache:
        return _location_cache[ip]
        
    try:
        url = f"http://ip-api.com/json/{ip}"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=3) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == "success":
                loc = f"{data.get('country')}, {data.get('city')} ({data.get('isp')})"
                _location_cache[ip] = loc
                return loc
    except:
        pass
    
    _location_cache[ip] = "Unknown Location"
    return "Unknown Location"

def init():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""CREATE TABLE IF NOT EXISTS attacks (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp  TEXT,
        ip         TEXT,
        port       INTEGER,
        service    TEXT,
        username   TEXT,
        password   TEXT,
        commands   TEXT,
        session_id TEXT
    )""")
    c.commit()
    c.close()

def log(ip, port, service, username="", password="", commands="", session_id=""):
    loc = get_ip_location(ip)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c = sqlite3.connect(DB)
    c.execute(
        "INSERT INTO attacks VALUES (NULL,?,?,?,?,?,?,?,?)",
        (ts, ip, port, service, username, password, commands, session_id)
    )
    c.commit()
    c.close()
    
    if loc != "Local Network":
        print(f"[LOG] {service} | {ip}:{port} ({loc}) | {username}/{password} | cmds: {commands[:50]}")
    else:
        print(f"[LOG] {service} | {ip}:{port} | {username}/{password} | cmds: {commands[:50]}")

init()
