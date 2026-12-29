import sqlite3, csv, os
from datetime import datetime
from threat_analyzer import analyze_session
from firewall import block_ip, init_block_db

DB  = "honeypot.db"
OUT = "reports"


def init_threat_db():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""CREATE TABLE IF NOT EXISTS threat_intel (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp      TEXT,
        ip             TEXT,
        service        TEXT,
        username       TEXT,
        command        TEXT,
        attack_type    TEXT,
        severity       TEXT,
        recommendation TEXT,
        blocked        TEXT,
        score_impact   INTEGER,
        session_id     TEXT
    )""")
    c.commit()
    c.close()
    init_block_db()

def save_threat_intel(result: dict, was_blocked: bool):
    c           = sqlite3.connect(DB)
    blocked_str = "Yes" if was_blocked else "No"
    impact      = 100 - result["security_score"]
    for f in result["findings"]:
        c.execute(
            "INSERT INTO threat_intel VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?)",
            (
                result["timestamp"], result["ip"], result["service"],
                result["username"],  f["command"],  f["attack_type"],
                f["severity"],       f["defense"],  blocked_str,
                impact,              result["session_id"]
            )
        )
    c.commit()
    c.close()

def generate_report(result: dict, was_blocked: bool) -> str:
    sep   = "=" * 52
    lines = [
        sep,
        "   HONEYPOT THREAT INTELLIGENCE REPORT",
        f"   Generated : {result['timestamp']}",
        sep, "",
        f"  ATTACKER IP    : {result['ip']}",
        f"  SESSION ID     : {result['session_id']}",
        f"  SERVICE        : {result['service']}",
        f"  USERNAME TRIED : {result['username']}",
        f"  THREAT LEVEL   : {result['threat_level']}",
        f"  SECURITY SCORE : {result['security_score']} / 100",
        f"  IP BLOCKED     : {'YES — firewall rule applied' if was_blocked else 'No (whitelisted or already blocked)'}",
        "",
        "--- COMMANDS ATTEMPTED ---"
    ]
    for cmd in result["commands"]:
        lines.append(f"  > {cmd}")

    lines += ["", "--- ATTACK CLASSIFICATION ---"]
    seen = set()
    for f in result["findings"]:
        if f["attack_type"] not in seen:
            lines.append(f"  [{f['severity']:6}]  {f['attack_type']}")
            seen.add(f["attack_type"])

    lines += [
        "", "--- FIREWALL RULE (auto-applied) ---",
        f"  {result['firewall_rule']}",
        "", "--- DEFENSE RECOMMENDATIONS ---"
    ]
    recs = {}
    for f in result["findings"]:
        if f["attack_type"] not in recs:
            recs[f["attack_type"]] = f["defense"]
    for i, (atype, rec) in enumerate(recs.items(), 1):
        lines += [f"  {i}. [{atype}]", f"     {rec}", ""]

    lines += [
        sep,
        "   APPLY ABOVE TO HARDEN YOUR REAL SERVER",
        sep
    ]
    return "\n".join(lines)

def process_session(commands: list, ip: str,
                    service="SSH", username="", session_id=""):
    init_threat_db()
    result = analyze_session(commands, ip, service, username, session_id)

    # ── Auto-block via Windows Firewall ────────────────────────────────────
    was_blocked = False
    if result["findings"]:
        was_blocked = block_ip(
            ip,
            f"Honeypot [{service}] — {result['threat_level']} threat"
        )

    report = generate_report(result, was_blocked)

    # ── Save .txt report ───────────────────────────────────────────────────
    os.makedirs(OUT, exist_ok=True)
    ts    = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    fname = f"{OUT}/report_{ts}_{ip}.txt"
    with open(fname, "w", encoding="utf-8") as f:
        f.write(report)

    print(report)
    print(f"\n[RPT] Saved → {fname}")

    if result["findings"]:
        save_threat_intel(result, was_blocked)

    return result
