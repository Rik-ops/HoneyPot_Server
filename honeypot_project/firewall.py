import subprocess, sqlite3, csv
from datetime import datetime

DB = "honeypot.db"

# ── Whitelist: these IPs are NEVER blocked ──────────────────────────────────
WHITELIST = [
    "127.0.0.1",
    "192.168.1.1",   # your router — change if needed
    "192.168.31.17",   # Tathagata's PC
    # "192.168.1.XX", # add your own PC's LAN IP here
]


def init_block_db():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""CREATE TABLE IF NOT EXISTS blocked_ips (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        ip        TEXT UNIQUE,
        reason    TEXT,
        rule_name TEXT,
        active    INTEGER DEFAULT 1
    )""")
    c.commit()
    c.close()


def is_whitelisted(ip: str) -> bool:
    return ip in WHITELIST


def is_already_blocked(ip: str) -> bool:
    c   = sqlite3.connect(DB)
    row = c.execute(
        "SELECT id FROM blocked_ips WHERE ip=? AND active=1", (ip,)
    ).fetchone()
    c.close()
    return row is not None


def block_ip(ip: str, reason: str = "Honeypot intrusion") -> bool:
    if is_whitelisted(ip):
        print(f"[FW] Skipped (whitelisted): {ip}")
        return False
    if is_already_blocked(ip):
        print(f"[FW] Already blocked: {ip}")
        return False

    rule = f"HONEYPOT_BLOCK_{ip.replace('.', '-')}"
    cmd  = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule}", "dir=in", "action=block",
        f"remoteip={ip}", "enable=yes", "profile=any"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            c  = sqlite3.connect(DB)
            c.execute(
                "INSERT OR IGNORE INTO blocked_ips VALUES (NULL,?,?,?,?,1)",
                (ts, ip, reason, rule)
            )
            c.commit()
            c.close()
            print(f"[FW] BLOCKED: {ip} — {reason}")
            return True
        else:
            print(f"[FW] Failed: {result.stderr.strip()}")
            print("[FW] Make sure Python is running as Administrator.")
            return False
    except FileNotFoundError:
        print("[FW] netsh not found — are you on Windows?")
        return False


def unblock_ip(ip: str) -> bool:
    rule   = f"HONEYPOT_BLOCK_{ip.replace('.', '-')}"
    cmd    = ["netsh", "advfirewall", "firewall",
              "delete", "rule", f"name={rule}"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            c = sqlite3.connect(DB)
            c.execute("UPDATE blocked_ips SET active=0 WHERE ip=?", (ip,))
            c.commit()
            c.close()
            print(f"[FW] Unblocked: {ip}")
            return True
        return False
    except:
        return False


def list_blocked() -> list:
    c    = sqlite3.connect(DB)
    rows = c.execute(
        "SELECT ip, timestamp, reason FROM blocked_ips "
        "WHERE active=1 ORDER BY timestamp DESC"
    ).fetchall()
    c.close()
    return rows


def export_blocked_csv(path="blocked_ips.csv"):
    c    = sqlite3.connect(DB)
    rows = c.execute(
        "SELECT timestamp, ip, reason, rule_name, active "
        "FROM blocked_ips ORDER BY timestamp DESC"
    ).fetchall()
    c.close()
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "ip", "reason", "rule_name", "active"])
        w.writerows(rows)
    print(f"[CSV] blocked_ips.csv — {len(rows)} rows exported")


def whitelist_ip(ip: str):
    if ip not in WHITELIST:
        WHITELIST.append(ip)
        print(f"[FW] Whitelisted: {ip}")


# ── Self-test ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_block_db()
    print("Currently blocked IPs:", list_blocked())
    print()
    print("Usage:")
    print('  from firewall import block_ip')
    print('  block_ip("1.2.3.4", "Manual test block")')
