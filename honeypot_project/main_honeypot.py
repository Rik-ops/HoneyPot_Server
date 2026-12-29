"""
main_honeypot.py  ←  RUN THIS FILE (as Administrator)
Starts all 3 honeypot services simultaneously:
  SSH  — port 2222
  FTP  — port 2121
  HTTP — port 8080
Logs everything to honeypot.db and auto-updates all 3 CSVs after each session.
"""
import threading, time, os, sqlite3
import logger
from firewall import init_block_db, whitelist_ip
import fake_shell, fake_ftp
import server.server as web_router

BANNER = r"""
  _   _  ___  _   _ _______   ______  _____  _____
 | | | |/ _ \| \ | |  ___\ \ / /  _ \|  _  ||_   _|
 | |_| | | | |  \| | |__  \ V /| |_) | | | |  | |
 |  _  | | | | . ` |  __|  \ / |  __/| | | |  | |
 | | | | |_| | |\  | |___  | | | |   \ \_/ /  | |
 |_| |_|\___/|_| \_|_____| |_| |_|    \___/   |_|

  Defensive Honeypot System — all traffic is silently logged
  SSH (2222)  |  FTP (2121)  |  WEB ROUTER (5000)
"""

def show_stats():
    """Print live DB stats every 30 seconds."""
    while True:
        time.sleep(30)
        try:
            c = sqlite3.connect("honeypot.db")
            attacks = c.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
            threats = c.execute("SELECT COUNT(*) FROM threat_intel").fetchone()[0]
            blocked = c.execute(
                "SELECT COUNT(*) FROM blocked_ips WHERE active=1"
            ).fetchone()[0]
            c.close()
            t = time.strftime("%H:%M:%S")
            print(f"[{t}] DB → attacks:{attacks}  threats:{threats}  blocked:{blocked}")
        except:
            pass

if __name__ == "__main__":
    print(BANNER)

    # ── Init database tables ───────────────────────────────────────────────
    logger.init()
    init_block_db()
    web_router.init_db()

    # ── Whitelist your own IPs here BEFORE starting ────────────────────────
    # whitelist_ip("192.168.1.YOUR_PC_IP")   # uncomment + edit your PC IP

    # ── Start honeypot services ────────────────────────────────────────────
    services = [
        ("[SSH  ] port 2222", fake_shell.start),
        ("[FTP  ] port 2121", fake_ftp.start),
        ("[WEB  ] port 5000", web_router.run_web),
    ]
    threads = []
    for label, fn in services:
        t = threading.Thread(target=fn, daemon=True, name=label)
        t.start()
        threads.append(t)
        print(f"  {label}  started")

    # ── Start stats printer ────────────────────────────────────────────────
    threading.Thread(target=show_stats, daemon=True).start()

    print()
    print("  All services active. Press Ctrl+C to stop.")
    print("  Logs     → honeypot.db")
    print("  Reports  → reports/")
    print("  CSVs     → run  python export_all.py  to refresh Power BI")
    print("-" * 54)

    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n  Shutting down honeypot. Exporting final CSVs...")
        os.system("python export_all.py")
        print("  Done.")
