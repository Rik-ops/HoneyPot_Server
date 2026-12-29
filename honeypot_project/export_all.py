"""
export_all.py
Run this any time you want to refresh Power BI with latest attack data.
Exports 3 CSV files from honeypot.db:
  - intrusion_log.csv   → raw attack sessions
  - threat_intel.csv    → classified threats + recommendations
  - blocked_ips.csv     → firewall block history
"""
import sqlite3, csv, time, datetime

DB = "honeypot.db"

def export(table: str, columns: list, filename: str):
    try:
        c    = sqlite3.connect(DB)
        rows = c.execute(
            f"SELECT {','.join(columns)} FROM {table} "
            f"ORDER BY timestamp DESC"
        ).fetchall()
        c.close()
        with open(filename, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(columns)
            w.writerows(rows)
        print(f"[CSV] {filename:<22} — {len(rows):>4} rows exported")
        return len(rows)
    except Exception as e:
        print(f"[ERR] Could not export {table}: {e}")
        return 0

print("=" * 48)
print("  Honeypot — Power BI Auto CSV Export")
print("  Started. Auto-refreshing every 60 seconds.")
print("  Press Ctrl+C to stop.")
print("=" * 48)

try:
    while True:
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[ {now} ] Exporting latest intelligence to CSV...")
        
        r1 = export("attacks",
                    ["timestamp","ip","port","service",
                     "username","password","commands","session_id"],
                    "intrusion_log.csv")

        r2 = export("threat_intel",
                    ["timestamp","ip","service","username",
                     "command","attack_type","severity",
                     "recommendation","blocked","score_impact","session_id"],
                    "threat_intel.csv")

        r3 = export("blocked_ips",
                    ["timestamp","ip","reason","rule_name","active"],
                    "blocked_ips.csv")

        print(f"  Total records exported: {r1 + r2 + r3}")
        print("  In Power BI → Home → Refresh")
        print("  Next export in 60 seconds...\n")
        print("-" * 48)
        
        time.sleep(60)
except KeyboardInterrupt:
    print("\n[STOP] Auto-export stopped.")
    print("=" * 48)
