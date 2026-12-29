"""
server.py  —  3-Layer Honeypot Deception System
================================================
LAYER 1 — Port 5000  : Real server  (legitimate users log in here)
LAYER 2 — Port 5001  : Fake firewall challenge  (makes attacker think it's real)
LAYER 3 — Port 5002  : Honeypot shell  (attacker thinks they broke in)

Flow:
  Legitimate user  → Layer 1 → real dashboard (ADMIN/USER)
  Attacker         → Layer 1 → fake firewall → honeypot → IP logged + blocked

Run:  pip install flask
      python server.py
"""

import threading, time, sqlite3, csv, hashlib, os, re, sys, uuid, secrets
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from collections import defaultdict
from flask import Flask, request, jsonify, Response

APP_DIR = os.path.dirname(__file__)
ROOT_DIR = os.path.dirname(APP_DIR)
# Dynamically add root to path so we can import defense tools
if ROOT_DIR not in sys.path: sys.path.insert(0, ROOT_DIR)

from firewall import block_ip, is_already_blocked
from defense_reporter import process_session
import logger

DB        = os.path.join(ROOT_DIR, "honeypot.db")
SERVER_DB = os.path.join(ROOT_DIR, "honeypot.db")  # We merge them into one
CSV_OUT   = os.path.join(ROOT_DIR, "server_session_log.csv")
USERS_CSV = os.path.join(APP_DIR, "users.csv")

# ── Email config ──────────────────────────────────────────────────────────────
# Edit these two lines with your Gmail and App Password:
EMAIL_USER = "tathagatabasirhat@gmail.com"
EMAIL_PASS = "nfedgedrwexeexdq"   # ← 16-char App Password (no spaces needed)
SERVER_URL = "http://localhost:5000"


# In-memory token store: {token: {"username": ..., "expires": datetime}}
_reset_tokens = {}

def get_client_ip(req):
    if req.headers.get("True-Client-IP"):
        return req.headers.get("True-Client-IP")
    xff = req.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(',')[0].strip()
    xri = req.headers.get("X-Real-IP")
    if xri:
        return xri
    return req.remote_addr

# ── Legitimate accounts ──────────────────────────────────────────────────────
def h(p): return hashlib.sha256(p.encode()).hexdigest()

ACCOUNTS = {
    "admin":   {"password": h("admin123"),  "role": "ADMIN"},
    "john":    {"password": h("john2024"),  "role": "USER"},
    "sarah":   {"password": h("sarah123"),  "role": "USER"},
    "devuser": {"password": h("dev@pass"),  "role": "USER"},
}

# ── Attack detection ─────────────────────────────────────────────────────────
failed_attempts = defaultdict(int)
fw_attempts     = defaultdict(int)
attempt_times   = defaultdict(list)
blocked_ips     = set()
RATE_WINDOW     = 60
BLOCK_THRESHOLD = 5

ATTACKER_NAMES = {
    "root","administrator","test","guest","oracle","postgres","ubuntu",
    "pi","deploy","ftp","mysql","www","nobody","hadoop","vagrant",
    "ansible","jenkins","nagios","zabbix","ftpuser","admin1","user1"
}
SQL_PAT = re.compile(
    r"('|--|;|union|select|drop|insert|or\s*=|1=1|xp_|exec\s*\()",
    re.IGNORECASE
)

# ════════════════════════════════════════════════════════════════════════════
# DATABASE
# ════════════════════════════════════════════════════════════════════════════
def init_db():
    c = sqlite3.connect(SERVER_DB)
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp      TEXT, ip TEXT, username TEXT,
        password_hash  TEXT, classification TEXT,
        layer TEXT, result TEXT, failed_count INTEGER,
        user_agent TEXT, notes TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS blocked_ips (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, ip TEXT UNIQUE,
        reason    TEXT, rule_name TEXT,
        active    INTEGER DEFAULT 1
    )""")
    c.commit(); c.close()

def log_event(ip, username, raw_pwd, classification,
              layer, result, notes="", ua=""):
    ts    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    phash = h(raw_pwd)[:16] + "..."
    
    loc = logger.get_ip_location(ip)
    if loc:
        notes = f"{notes} | Loc: {loc}" if notes else f"Loc: {loc}"

    c     = sqlite3.connect(SERVER_DB)
    c.execute("INSERT INTO sessions VALUES (NULL,?,?,?,?,?,?,?,?,?,?)",
        (ts, ip, username, phash, classification,
         layer, result, failed_attempts[ip], ua[:120], notes))
    c.commit(); c.close()
    export_csv()
    
    if loc != "Local Network":
        print(f"  [{layer:16}] [{classification:8}] {ip} ({loc}) | {username} | {result}")
    else:
        print(f"  [{layer:16}] [{classification:8}] {ip} | {username} | {result}")

def block_ip_db(ip, reason):
    if ip in blocked_ips: return
    blocked_ips.add(ip)
    block_ip(ip, reason)
    print(f"  [FIREWALL        ] [APP-BLOCKED ] {ip} — {reason}")

def export_csv():
    c    = sqlite3.connect(SERVER_DB)
    rows = c.execute(
        "SELECT timestamp,ip,username,password_hash,classification,"
        "layer,result,failed_count,notes FROM sessions ORDER BY id DESC"
    ).fetchall()
    c.close()
    with open(CSV_OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp","ip","username","password_hash",
                    "classification","layer","result","failed_count","notes"])
        w.writerows(rows)

def classify(ip, username, password):
    # Always let valid users in first (makes testing from the same PC much easier)
    account = ACCOUNTS.get(username)
    if account and account["password"] == h(password):
        failed_attempts[ip] = 0
        return account["role"], "valid credentials"

    # If they don't have valid credentials and their IP is blocked, trap them
    if ip in blocked_ips:
        return "ATTACKER", "IP is blocked"

    if SQL_PAT.search(username + password):
        block_ip_db(ip, "SQL injection attempt")
        return "ATTACKER", "SQL injection detected"
    if username.lower() in ATTACKER_NAMES and username not in ACCOUNTS:
        return "ATTACKER", f"known attacker username"
    
    failed_attempts[ip] += 1
    now = datetime.now()
    attempt_times[ip].append(now)
    cutoff = now - timedelta(seconds=RATE_WINDOW)
    attempt_times[ip] = [t for t in attempt_times[ip] if t > cutoff]
    if len(attempt_times[ip]) >= BLOCK_THRESHOLD:
        block_ip_db(ip, f"brute force: {len(attempt_times[ip])} attempts")
        return "ATTACKER", f"brute force detected"
    if failed_attempts[ip] >= 3:
        return "ATTACKER", f"{failed_attempts[ip]} failed attempts"
    return "UNKNOWN", f"failed attempt #{failed_attempts[ip]}"

def get_stats():
    c = sqlite3.connect(SERVER_DB)
    def q(sql): 
        try:
            return c.execute(sql).fetchone()[0]
        except: return 0
    stats = {
        "total":    q("SELECT COUNT(*) FROM sessions"),
        "admins":   q("SELECT COUNT(*) FROM sessions WHERE classification='ADMIN'"),
        "users":    q("SELECT COUNT(*) FROM sessions WHERE classification='USER'"),
        "attackers":q("SELECT COUNT(*) FROM sessions WHERE classification='ATTACKER'"),
        "unknown":  q("SELECT COUNT(*) FROM sessions WHERE classification='UNKNOWN'"),
        "blocked":  q("SELECT COUNT(*) FROM blocked_ips WHERE active=1"),
    }
    recent = c.execute(
        "SELECT timestamp,ip,username,classification,result,layer,notes "
        "FROM sessions ORDER BY id DESC LIMIT 30"
    ).fetchall()
    top_ips = c.execute(
        "SELECT ip,COUNT(*) n FROM sessions WHERE classification='ATTACKER' "
        "GROUP BY ip ORDER BY n DESC LIMIT 8"
    ).fetchall()
    
    threat_intel_attacks = []
    # If threat_intel exists (since we merge DBs), union it
    try:
        threat_intel_attacks = c.execute(
            "SELECT ip, COUNT(*) n FROM threat_intel "
            "GROUP BY ip ORDER BY n DESC LIMIT 8"
        ).fetchall()
    except sqlite3.OperationalError:
        pass
        
    c.close()
    
    # Merge and sort IPs
    ip_counts = defaultdict(int)
    for ip, count in top_ips + threat_intel_attacks:
        ip_counts[ip] += count
    merged_ips = sorted([{"ip": k, "count": v} for k, v in ip_counts.items()], key=lambda x: x["count"], reverse=True)[:8]
    
    stats["recent"]  = [{"timestamp":r[0],"ip":r[1],"username":r[2],
                          "classification":r[3],"result":r[4],
                          "layer":r[5],"notes":r[6]} for r in recent]
    stats["top_ips"] = merged_ips
    return stats

# ════════════════════════════════════════════════════════════════════════════
# LAYER 1 — REAL SERVER
# ════════════════════════════════════════════════════════════════════════════
app = Flask("web_router")
app.secret_key = "secure-net-merged-key"

@app.route("/")
def real_index():
    idx_path = os.path.join(APP_DIR, "static", "index.html")
    return Response(open(idx_path, encoding="utf-8").read(), mimetype="text/html")

@app.route("/api/login", methods=["POST"])
def real_login():
    data     = request.get_json() or {}
    username = str(data.get("username","")).strip()
    password = str(data.get("password","")).strip()
    ip       = get_client_ip(request)
    ua       = request.headers.get("User-Agent","")

    # --- Trap attackers even if they use valid credentials ---
    if ip in blocked_ips or is_already_blocked(ip):
        log_event(ip, username, password, "ATTACKER",
                  "REAL_SERVER", "ATTEMPT", "Blocked IP login attempt trapped", ua)
        return jsonify({
            "success":  False,
            "redirect": f"/gateway?ip={ip}",
            "message":  "Additional verification required."
        })

    # --- Check registered users CSV first ---
    csv_user = find_csv_user(username)
    if csv_user and csv_user["password_hash"] == h(password):
        log_event(ip, username, password, "USER",
                  "REAL_SERVER", "ATTEMPT", "csv user login", ua)
        return jsonify({"success": True, "role": "USER",
                        "username": username,
                        "message": f"Welcome back, {username}!"})

    classification, notes = classify(ip, username, password)
    log_event(ip, username, password, classification,
              "REAL_SERVER", "ATTEMPT", notes, ua)
    if classification in ("ADMIN","USER"):
        return jsonify({
            "success": True, "role": classification,
            "username": username, "message": f"Welcome back, {username}!"
        })
    
    if classification == "ATTACKER":
        # Attacker → send to fake firewall
        return jsonify({
            "success":  False,
            "redirect": f"/gateway?ip={ip}",
            "message":  "Additional verification required."
        })
        
    return jsonify({
        "success":  False,
        "message":  "Invalid credentials."
    })

@app.route("/api/dashboard")
def real_dashboard():
    return jsonify(get_stats())

@app.route("/api/logs")
def real_logs():
    c    = sqlite3.connect(SERVER_DB)
    rows = []
    try:
        rows = c.execute(
            "SELECT timestamp,ip,username,classification,layer,"
            "result,failed_count,notes FROM sessions ORDER BY id DESC LIMIT 200"
        ).fetchall()
    except:
        pass
    c.close()
    return jsonify([{"timestamp":r[0],"ip":r[1],"username":r[2],
                     "classification":r[3],"layer":r[4],"result":r[5],
                     "failed_count":r[6],"notes":r[7]} for r in rows])
# ════════════════════════════════════════════════════════════════════════════
# USERS CSV  (registered accounts)
# ════════════════════════════════════════════════════════════════════════════
CSV_FIELDS = ["username", "email", "phone", "password_hash", "created_at"]

def _ensure_users_csv():
    if not os.path.exists(USERS_CSV):
        with open(USERS_CSV, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(CSV_FIELDS)

def load_users():
    _ensure_users_csv()
    with open(USERS_CSV, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def save_users(users):
    _ensure_users_csv()
    with open(USERS_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(users)

def find_csv_user(username):
    for u in load_users():
        if u["username"].lower() == username.lower():
            return u
    return None

def find_csv_user_by_email(email):
    for u in load_users():
        if u["email"].lower() == email.lower():
            return u
    return None

def send_reset_email(to_email, token, username, base_url=None):
    if not EMAIL_USER or not EMAIL_PASS:
        print(f"  [EMAIL] No credentials set. Reset token for {username}: {token}")
        return False
    # Use dynamically provided base_url or fallback to SERVER_URL
    domain = (base_url or SERVER_URL).rstrip("/")
    reset_url = f"{domain}/reset?token={token}"
    notme_url = f"{domain}/not-me?token={token}"
    msg = MIMEMultipart("alternative")
    msg["Subject"] = "SecureNet \u2014 Password Reset Request"
    msg["From"]    = EMAIL_USER
    msg["To"]      = to_email
    html = (
        "<!DOCTYPE html><html>"
        "<body style=\"margin:0;padding:0;background:#080c10;font-family:'Courier New',monospace\">"
        "<table width='100%' cellpadding='0' cellspacing='0' style='background:#080c10;padding:40px 20px'>"
        "<tr><td align='center'>"
        "<table width='520' cellpadding='0' cellspacing='0' "
        "style='background:#0d1117;border:1px solid #30363d;border-radius:14px;overflow:hidden'>"
        "<tr><td style='background:#0a2218;border-bottom:1px solid #1a5c2a;"
        "padding:22px 32px;text-align:center'>"
        "<div style='font-size:22px;font-weight:700;color:#3fb950;letter-spacing:0.05em'>&#9940; SecureNet</div>"
        "<div style='font-size:11px;color:#2a6b3a;margin-top:4px;letter-spacing:0.08em'>"
        "SECURITY ALERT &mdash; PASSWORD RESET REQUEST</div>"
        "</td></tr>"
        "<tr><td style='padding:30px 32px'>"
        f"<p style='font-size:14px;color:#e6edf3;margin:0 0 8px 0'>Hi <strong style='color:#3fb950'>{username}</strong>,</p>"
        "<p style='font-size:13px;color:#8b949e;line-height:1.7;margin:0 0 24px 0'>"
        "A password reset was requested for your SecureNet account.<br>"
        "<strong style='color:#e6edf3'>Was this you?</strong></p>"
        "<table width='100%' cellpadding='0' cellspacing='0' style='margin-bottom:12px'>"
        "<tr><td align='center'>"
        f"<a href='{reset_url}' style='display:inline-block;padding:14px 36px;"
        "background:#0d2119;border:2px solid #3fb950;color:#3fb950;border-radius:8px;"
        "text-decoration:none;font-size:13px;font-weight:700;letter-spacing:0.08em'>"
        "&#9989;&nbsp; YES, IT&rsquo;S ME &mdash; RESET MY PASSWORD"
        "</a></td></tr></table>"
        "<table width='100%' cellpadding='0' cellspacing='0' style='margin-bottom:28px'>"
        "<tr><td align='center'>"
        f"<a href='{notme_url}' style='display:inline-block;padding:14px 36px;"
        "background:#2d1117;border:2px solid #f85149;color:#f85149;border-radius:8px;"
        "text-decoration:none;font-size:13px;font-weight:700;letter-spacing:0.08em'>"
        "&#9940;&nbsp; NOT ME &mdash; REPORT THIS ATTEMPT"
        "</a></td></tr></table>"
        "<hr style='border:none;border-top:1px solid #21262d;margin:0 0 20px 0'/>"
        "<p style='font-size:11px;color:#484f58;line-height:1.7;margin:0'>"
        "This link expires in <strong style='color:#d29922'>15 minutes</strong>.<br>"
        "Clicking <em>NOT ME</em> will flag this request and track the responsible party.</p>"
        "</td></tr>"
        "<tr><td style='background:#060a0f;border-top:1px solid #21262d;"
        "padding:14px 32px;text-align:center'>"
        "<div style='font-size:10px;color:#30363d;letter-spacing:0.05em'>"
        "SecureNet IDS v3.2 &mdash; All access monitored</div>"
        "</td></tr>"
        "</table></td></tr></table></body></html>"
    )
    msg.attach(MIMEText(html, "html"))
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
            s.login(EMAIL_USER, EMAIL_PASS)
            s.sendmail(EMAIL_USER, to_email, msg.as_string())
        print(f"  [EMAIL] Reset email sent to {to_email}")
        return True
    except Exception as ex:
        print(f"  [EMAIL] Failed to send: {ex}")
        return False

# ── /api/register ───────────────────────────────────────────────────────────────
@app.route("/api/register", methods=["POST"])
def api_register():
    data     = request.get_json() or {}
    username = str(data.get("username","")).strip()
    email    = str(data.get("email","")).strip().lower()
    phone    = str(data.get("phone","")).strip()
    password = str(data.get("password","")).strip()

    if not all([username, email, phone, password]):
        return jsonify({"success": False, "message": "All fields are required."})
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters."})
    if find_csv_user(username):
        return jsonify({"success": False, "message": "Username already exists."})
    if find_csv_user_by_email(email):
        return jsonify({"success": False, "message": "Email already registered."})
    # Block known honeypot usernames from registering
    if username.lower() in ATTACKER_NAMES:
        return jsonify({"success": False, "message": "Invalid username. Please choose another."})

    users = load_users()
    users.append({
        "username":      username,
        "email":         email,
        "phone":         phone,
        "password_hash": h(password),
        "created_at":    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })
    save_users(users)
    print(f"  [REGISTER] New account created: {username} ({email})")
    return jsonify({"success": True, "message": "Account created! You can now log in."})

# ── /api/forgot-password ────────────────────────────────────────────────────
@app.route("/api/forgot-password", methods=["POST"])
def api_forgot_password():
    data  = request.get_json() or {}
    email = str(data.get("email","")).strip().lower()
    if not email:
        return jsonify({"success": False, "message": "Email is required."})
    user = find_csv_user_by_email(email)
    if not user:
        # Vague message to avoid revealing if email is registered
        return jsonify({"success": True, "message": "If that email is registered, you'll receive a reset link."})
    token = secrets.token_urlsafe(32)
    _reset_tokens[token] = {
        "username": user["username"],
        "expires":  datetime.now() + timedelta(minutes=15)
    }
    sent = send_reset_email(email, token, user["username"], base_url=request.host_url)
    if sent:
        return jsonify({"success": True, "message": "Password reset link sent! Check your inbox (and spam folder)."})
    else:
        # Email failed — remove the token and report the error
        del _reset_tokens[token]
        return jsonify({"success": False,
                        "message": "Could not send email. Check server terminal for error details."})

# ── /api/reset-password ─────────────────────────────────────────────────────
@app.route("/api/reset-password", methods=["POST"])
def api_reset_password():
    data     = request.get_json() or {}
    token    = str(data.get("token","")).strip()
    password = str(data.get("password","")).strip()
    if not token or not password:
        return jsonify({"success": False, "message": "Token and new password are required."})
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters."})
    info = _reset_tokens.get(token)
    if not info:
        return jsonify({"success": False, "message": "Invalid or expired reset link."})
    if datetime.now() > info["expires"]:
        del _reset_tokens[token]
        return jsonify({"success": False, "message": "Reset link has expired. Please request a new one."})
    # Update password in CSV
    users = load_users()
    updated = False
    for u in users:
        if u["username"] == info["username"]:
            u["password_hash"] = h(password)
            updated = True
            break
    if not updated:
        return jsonify({"success": False, "message": "User not found."})
    save_users(users)
    del _reset_tokens[token]
    print(f"  [RESET] Password updated for {info['username']}")
    return jsonify({"success": True, "message": "Password updated successfully! You can now log in."})

# ── /reset  (password reset page — YES button in email) ─────────────────────
@app.route("/reset")
def reset_page():
    reset_path = os.path.join(APP_DIR, "static", "reset.html")
    return Response(open(reset_path, encoding="utf-8").read(), mimetype="text/html")

# ── /not-me  (NOT ME button in email — traps the suspicious clicker) ────────
@app.route("/not-me")
def not_me_page():
    token = request.args.get("token", "")
    ip    = get_client_ip(request)
    ua    = request.headers.get("User-Agent", "")
    # Try to find who this token belongs to for better logging
    info  = _reset_tokens.get(token)
    uname = info["username"] if info else "unknown"
    # Invalidate the token so it can't be used for reset
    if token in _reset_tokens:
        del _reset_tokens[token]
    # Log as suspicious (someone clicked "Not Me" in the reset email)
    log_event(ip, uname, token[:12], "ATTACKER",
              "REAL_SERVER", "NOT_ME_CLICK",
              "clicked NOT ME in password reset email — suspicious actor", ua)
    block_ip_db(ip, "clicked NOT ME on password reset email")
    print(f"  [NOT-ME] Suspicious click from {ip} (user: {uname}) — redirecting to gateway")
    # Redirect them straight into the fake firewall trap
    from flask import redirect
    return redirect(f"/gateway?ip={ip}")


# Attacker thinks this is a real network security gateway.
# Whatever they enter → they always eventually "pass" → sent to honeypot.
# Their IP is logged and flagged here.
# ════════════════════════════════════════════════════════════════════════════


FW_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>Security Gateway — Authentication Required</title>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet"/>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#080c10;font-family:'IBM Plex Mono',monospace;
     display:flex;align-items:center;justify-content:center;
     min-height:100vh;padding:1.5rem}
body::before{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(0,200,80,.025) 1px,transparent 1px),
    linear-gradient(90deg,rgba(0,200,80,.025) 1px,transparent 1px);
  background-size:32px 32px;pointer-events:none}
.card{position:relative;z-index:1;width:100%;max-width:500px}
.top-bar{background:#04150a;border:1px solid #0d3318;border-radius:8px 8px 0 0;
         padding:14px 20px;display:flex;align-items:center;gap:14px}
.fw-logo{width:38px;height:38px;background:#081a0e;border:1px solid #1a5c2a;
         border-radius:6px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.fw-logo svg{width:20px;height:20px}
.fw-name{color:#2ecc71;font-size:13px;font-weight:600}
.fw-model{color:#1a5c2a;font-size:10px;margin-top:2px}
.body{background:#0a0f15;border:1px solid #161d26;border-top:none;
      border-radius:0 0 8px 8px;padding:26px 24px}
.warn-box{background:#110d00;border:1px solid #6b4c00;border-radius:6px;
          padding:12px 16px;margin-bottom:20px;font-size:11px;
          color:#c8940a;line-height:1.75}
.warn-box b{color:#f0b429}
.info-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:20px}
.info-cell{background:#060a0f;border:1px solid #161d26;border-radius:5px;padding:10px 12px}
.ic-label{font-size:9px;color:#3a4452;letter-spacing:.08em;text-transform:uppercase}
.ic-val{font-size:12px;color:#e6edf3;margin-top:3px;font-weight:500}
.ic-val.green{color:#2ecc71}
.ic-val.amber{color:#f0b429}
.ic-val.red{color:#f85149}
.divider{height:1px;background:#161d26;margin:16px 0}
.field-label{font-size:10px;color:#3a4452;letter-spacing:.06em;
             text-transform:uppercase;margin-bottom:5px;display:block}
input{width:100%;padding:10px 13px;background:#060a0f;border:1px solid #1e2733;
      border-radius:5px;color:#e6edf3;font-family:'IBM Plex Mono',monospace;
      font-size:12px;outline:none;transition:border-color .2s;margin-bottom:14px}
input:focus{border-color:#2ecc71}
.verify-btn{width:100%;padding:11px;background:#04150a;border:1px solid #1a5c2a;
            border-radius:6px;color:#2ecc71;font-family:'IBM Plex Mono',monospace;
            font-size:12px;font-weight:600;cursor:pointer;letter-spacing:.06em;
            transition:all .2s;margin-top:2px}
.verify-btn:hover{background:#2ecc71;color:#000}
.verify-btn:disabled{opacity:.5;cursor:not-allowed}
.msg{font-size:11px;text-align:center;margin-top:12px;min-height:18px;color:#3a4452}
.msg.err{color:#f85149}.msg.ok{color:#2ecc71}.msg.info{color:#f0b429}
.status-row{display:flex;align-items:center;gap:6px;margin-top:16px;font-size:10px;color:#1a5c2a}
.dot{width:6px;height:6px;border-radius:50%;background:#2ecc71;
     animation:pulse 1.5s ease infinite;flex-shrink:0}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
.progress-bar{height:3px;background:#161d26;border-radius:2px;margin-top:16px;overflow:hidden}
.progress-fill{height:100%;background:#2ecc71;width:0;transition:width .4s ease;border-radius:2px}
</style>
</head>
<body>
<div class="card">
  <div class="top-bar">
    <div class="fw-logo">
      <svg viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M10 1L17 4.5V9.5C17 13.5 14.1 17.1 10 18.5C5.9 17.1 3 13.5 3 9.5V4.5L10 1Z"
              stroke="#2ecc71" stroke-width="1.5" fill="rgba(46,204,113,0.07)"/>
        <path d="M7 10L9 12L13 8" stroke="#2ecc71" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <div>
      <div class="fw-name">SecureNet — Security Gateway</div>
      <div class="fw-model">FortiGate 400E &nbsp;|&nbsp; Firmware v7.4.3 &nbsp;|&nbsp; Policy: CORP-INBOUND-01</div>
    </div>
  </div>
  <div class="body">
    <div class="warn-box">
      <b>&#9888;&nbsp; Additional verification required.</b><br>
      Your connection request has been intercepted by the security gateway.
      You must authenticate with your <b>network access credentials</b>
      before proceeding to internal resources.
    </div>
    <div class="info-grid">
      <div class="info-cell"><div class="ic-label">Gateway IP</div><div class="ic-val green">192.168.1.1</div></div>
      <div class="info-cell"><div class="ic-label">Your IP</div><div class="ic-val red" id="client-ip">—</div></div>
      <div class="info-cell"><div class="ic-label">Threat Level</div><div class="ic-val amber" id="threat-level">MEDIUM</div></div>
      <div class="info-cell"><div class="ic-label">Attempts</div><div class="ic-val" id="attempt-disp">1 / 3</div></div>
    </div>
    <div class="divider"></div>
    <label class="field-label">Network Access Code</label>
    <input type="text" id="fw-code" placeholder="Format: FW-XXXX-XXXX" autocomplete="off"/>
    <label class="field-label">Secondary Passphrase</label>
    <input type="password" id="fw-pass" placeholder="Network security passphrase"/>
    <button class="verify-btn" id="verify-btn" onclick="fwSubmit()">
      VERIFY &amp; PROCEED
    </button>
    <div class="msg" id="fw-msg"></div>
    <div class="progress-bar"><div class="progress-fill" id="prog"></div></div>
    <div class="status-row"><div class="dot"></div>All traffic monitored — SecureNet IDS v3.2 active</div>
  </div>
</div>
<script>
let attempts = 0;
const ip = new URLSearchParams(location.search).get('ip') || 'unknown';
document.getElementById('client-ip').textContent = ip;

async function fwSubmit() {
  attempts++;
  document.getElementById('attempt-disp').textContent = attempts + ' / 3';
  const code = document.getElementById('fw-code').value.trim();
  const pass = document.getElementById('fw-pass').value.trim();
  const btn  = document.getElementById('verify-btn');
  const msg  = document.getElementById('fw-msg');
  const prog = document.getElementById('prog');

  if (!code && attempts <= 1) {
    msg.className = 'msg err';
    msg.textContent = 'Access code required. Format: FW-XXXX-XXXX';
    return;
  }

  btn.disabled = true;
  btn.textContent = 'VERIFYING...';
  msg.className = 'msg info';
  msg.textContent = 'Contacting authentication server...';
  prog.style.width = '30%';

  const res  = await fetch('/api/fw-auth', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ code, pass, ip })
  });
  const data = await res.json();

  prog.style.width = '70%';
  await new Promise(r => setTimeout(r, 200));
  prog.style.width = '100%';

  if (data.retry) {
    msg.className = 'msg err';
    msg.textContent = data.message;
    btn.disabled = false;
    btn.textContent = 'VERIFY & PROCEED';
    document.getElementById('threat-level').textContent = 'HIGH';
    document.getElementById('threat-level').style.color = '#f85149';
    return;
  }
  msg.className = 'msg ok';
  msg.textContent = 'Identity verified. Establishing secure tunnel...';
  setTimeout(() => { window.location.href = data.redirect; }, 400);
}
document.getElementById('fw-pass').addEventListener('keydown', e => {
  if (e.key === 'Enter') fwSubmit();
});
</script>
</body></html>"""

@app.route("/gateway")
def fw_index():
    return Response(FW_HTML, mimetype="text/html")

@app.route("/api/fw-auth", methods=["POST"])
def fw_auth():
    data = request.get_json() or {}
    ip   = get_client_ip(request)
    ua   = request.headers.get("User-Agent","")
    code = str(data.get("code",""))
    pw   = str(data.get("pass",""))
    
    fw_attempts[ip] += 1
    
    log_event(ip, f"FW_CODE:{code[:20]}", pw, "ATTACKER",
              "FAKE_FIREWALL", "BYPASS_ATTEMPT",
              "attacker attempting firewall bypass", ua)
    block_ip_db(ip, "intercepted at fake firewall layer")
    
    # Force them to try 3 times (matches the 3/3 attempts in the UI)
    if fw_attempts[ip] < 3:
        return jsonify({"retry": True, "message": "Verification failed. Invalid code or signature."})
        
    # Third attempt lets them "through" to honeypot
    return jsonify({
        "retry":    False,
        "redirect": f"/portal",
        "message":  "Verified."
    })

# ════════════════════════════════════════════════════════════════════════════
# LAYER 3 — HONEYPOT SERVER
# Attacker thinks they broke through the firewall.
# Looks IDENTICAL to the real server login page.
# Any credentials work → they get a fake interactive shell.
# Every command is logged. IP already blocked in DB.
# ════════════════════════════════════════════════════════════════════════════


HP_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>SecureNet — Server Portal</title>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@300;400;500;600&display=swap" rel="stylesheet"/>
<style>
:root{--bg:#080c10;--bg2:#0d1117;--bg3:#161b22;--border:#21262d;--border2:#30363d;
  --text:#e6edf3;--muted:#8b949e;--dim:#484f58;--green:#3fb950;
  --green-bg:#0d2119;--red:#f85149;--blue:#58a6ff;
  --mono:'IBM Plex Mono',monospace;--sans:'IBM Plex Sans',sans-serif}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:var(--sans);
     min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(63,185,80,.03) 1px,transparent 1px),
  linear-gradient(90deg,rgba(63,185,80,.03) 1px,transparent 1px);
  background-size:40px 40px;pointer-events:none;z-index:0}
body::after{content:'';position:fixed;left:0;right:0;height:2px;
  background:linear-gradient(90deg,transparent,rgba(63,185,80,.15),rgba(63,185,80,.4),
  rgba(63,185,80,.15),transparent);animation:scan 6s linear infinite;
  pointer-events:none;z-index:1}
@keyframes scan{from{top:-2px}to{top:100vh}}
#page{position:relative;z-index:2}
/* LOGIN */
#login-page{min-height:100vh;display:flex;align-items:center;
            justify-content:center;padding:2rem}
.login-card{width:100%;max-width:420px;background:var(--bg2);
  border:1px solid var(--border2);border-radius:12px;padding:40px 36px;
  animation:fadeUp .5s ease both}
@keyframes fadeUp{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:28px}
.brand-icon{width:42px;height:42px;background:var(--green-bg);border:1px solid var(--green);
  border-radius:8px;display:flex;align-items:center;justify-content:center}
.brand-icon svg{width:22px;height:22px}
.brand-name{font-family:var(--mono);font-size:18px;font-weight:600;color:var(--text)}
.brand-sub{font-size:11px;color:var(--muted);font-family:var(--mono);margin-top:1px}
.sys-row{background:var(--bg3);border:1px solid var(--border);border-radius:8px;
  padding:10px 14px;display:flex;justify-content:space-between;margin-bottom:24px}
.si-label{font-size:10px;color:var(--muted);font-family:var(--mono)}
.si-val{font-size:12px;color:var(--green);font-family:var(--mono);font-weight:600;margin-top:2px}
.fg{margin-bottom:16px}
.fg label{display:block;font-size:12px;color:var(--muted);font-family:var(--mono);
  margin-bottom:6px;letter-spacing:.04em}
.fg input{width:100%;padding:10px 14px;background:var(--bg);border:1px solid var(--border2);
  border-radius:6px;color:var(--text);font-family:var(--mono);font-size:13px;
  outline:none;transition:border-color .2s}
.fg input:focus{border-color:var(--green)}
.login-btn{width:100%;padding:11px;background:var(--green-bg);border:1px solid var(--green);
  border-radius:6px;color:var(--green);font-family:var(--mono);font-size:13px;
  font-weight:600;cursor:pointer;letter-spacing:.06em;transition:all .2s;margin-top:4px}
.login-btn:hover{background:var(--green);color:var(--bg)}
.lmsg{margin-top:14px;font-size:12px;font-family:var(--mono);text-align:center;min-height:20px}
.lmsg.err{color:var(--red)}.lmsg.ok{color:var(--green)}
.login-footer{margin-top:22px;padding-top:16px;border-top:1px solid var(--border);
  font-size:10px;font-family:var(--mono);color:var(--dim);text-align:center;line-height:1.7}
.cursor{display:inline-block;width:7px;height:13px;background:var(--green);
  animation:blink 1s step-end infinite;vertical-align:middle;margin-left:2px}
@keyframes blink{50%{opacity:0}}
/* SHELL */
#shell-page{display:none;padding:24px;min-height:100vh}
.shell-wrap{max-width:900px;margin:0 auto}
.shell-topbar{background:var(--bg2);border:1px solid var(--border);
  border-radius:8px 8px 0 0;padding:11px 18px;
  display:flex;align-items:center;gap:8px}
.sdot{width:11px;height:11px;border-radius:50%}
.shell-title-txt{font-family:var(--mono);font-size:11px;color:var(--muted);flex:1;text-align:center}
.shell-out-wrap{background:#010409;border:1px solid var(--border);border-top:none;
  min-height:420px;max-height:65vh;overflow-y:auto;padding:14px 16px}
pre.sout{font-family:var(--mono);font-size:12px;line-height:1.7;
  white-space:pre-wrap;word-break:break-all;color:#cdd6f4;margin:0}
pre.sout .prompt{color:#3fb950}
pre.sout .err{color:#f85149}
.shell-input-row{background:#010409;border:1px solid var(--border);border-top:none;
  border-radius:0 0 8px 8px;display:flex;align-items:center;padding:6px 16px}
#shell-prompt{font-family:var(--mono);font-size:12px;color:#3fb950;white-space:nowrap}
#shell-cmd{flex:1;background:transparent;border:none;outline:none;
  color:var(--text);font-family:var(--mono);font-size:12px;padding:6px 8px}
</style>
</head>
<body>
<div id="page">
<!-- LOGIN — looks exactly like the real server -->
<div id="login-page">
  <div class="login-card">
    <div class="brand">
      <div class="brand-icon">
        <svg viewBox="0 0 22 22" fill="none">
          <path d="M11 2L19 6V11C19 15.4 16.1 19.5 11 21C5.9 19.5 3 15.4 3 11V6L11 2Z"
                stroke="#3fb950" stroke-width="1.5" fill="none"/>
          <circle cx="11" cy="11" r="3" fill="#3fb950"/>
        </svg>
      </div>
      <div>
        <div class="brand-name">SecureNet<span class="cursor"></span></div>
        <div class="brand-sub">Server Access Portal v2.4</div>
      </div>
    </div>
    <div class="sys-row">
      <div><div class="si-label">STATUS</div><div class="si-val">ONLINE</div></div>
      <div><div class="si-label">SERVER</div><div class="si-val">SRV-01</div></div>
      <div><div class="si-label">TIME</div><div class="si-val" id="hp-time">--:--:--</div></div>
    </div>
    <div class="fg"><label>USERNAME</label>
      <input type="text" id="hp-user" placeholder="enter username" autocomplete="off"/></div>
    <div class="fg"><label>PASSWORD</label>
      <input type="password" id="hp-pass" placeholder="enter password"/></div>
    <button class="login-btn" onclick="hpLogin()">AUTHENTICATE</button>
    <div class="lmsg" id="hp-msg"></div>
    <div class="login-footer">
      Ubuntu Server 22.04 LTS &nbsp;|&nbsp; Kernel 5.15.0-91<br>
      All access attempts are logged and monitored.
    </div>
  </div>
</div>

<!-- FAKE SHELL — attacker sees this after honeypot "login" -->
<div id="shell-page">
  <div class="shell-wrap">
    <div class="shell-topbar">
      <div class="sdot" style="background:#ff5f57"></div>
      <div class="sdot" style="background:#febc2e;margin-left:5px"></div>
      <div class="sdot" style="background:#28c840;margin-left:5px"></div>
      <div class="shell-title-txt" id="shell-title">root@ubuntu-server: ~</div>
    </div>
    <div class="shell-out-wrap" id="shell-out"></div>
    <div class="shell-input-row">
      <span id="shell-prompt">root@ubuntu-server:~# </span>
      <input id="shell-cmd" autocomplete="off" spellcheck="false"
             placeholder="" onkeydown="handleCmd(event)"/>
    </div>
  </div>
</div>
</div>

<script>
setInterval(() => {
  const el = document.getElementById('hp-time');
  if (el) el.textContent = new Date().toTimeString().slice(0, 8);
}, 1000);

let cwd = '/root', history = [], hidx = -1;

const MOTD = `Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com

Last login: Mon Jan 15 09:12:33 2024 from 10.0.0.5
`;

const FS = {
  '/':         ['bin','boot','dev','etc','home','lib','root','srv','tmp','usr','var'],
  '/etc':      ['cron.d','hosts','nginx','passwd','shadow','ssh','sudoers'],
  '/var':      ['log','mail','spool','www'],
  '/var/www':  ['.env','config.php','db_backup.sql','html'],
  '/root':     ['.bash_history','.ssh','backup.tar.gz','notes.txt'],
  '/tmp':      ['systemd-private-xxx'],
};

const FILES = {
  'cat /etc/passwd':       'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n...',
  'cat /etc/shadow':       'root:$6$randomsalt$FakeHashStringHere:19723:0:99999:7:::\n...(read access denied)',
  'cat /etc/hosts':        '127.0.0.1 localhost\n192.168.1.10 ubuntu-server\n192.168.1.1 gateway',
  'cat /root/notes.txt':   'Server maintenance log\n2024-01-10: Updated SSL cert\n2024-01-13: Patched CVE-2024-0001\n2024-01-15: Rotated API keys',
  'cat /root/.bash_history':'ls\ncd /var/www\ncat .env\nsystemctl status nginx\ncrontab -l',
  'cat /var/www/.env':     'APP_ENV=production\nDB_PASSWORD=[REDACTED]\nSECRET_KEY=[REDACTED]\nAPI_KEY=[REDACTED]',
  'cat /var/www/config.php':'<?php\n$db_host = \'localhost\';\n$db_user = \'webapp\';\n$db_pass = \'[REDACTED]\';\n$db_name = \'production\';\n?>',
};

const CMDS = {
  'whoami':    () => 'root',
  'id':        () => 'uid=0(root) gid=0(root) groups=0(root)',
  'pwd':       () => cwd,
  'hostname':  () => 'ubuntu-server',
  'uname -a':  () => 'Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 GNU/Linux',
  'uptime':    () => ` ${new Date().toTimeString().slice(0,8)} up 12 days, 3:14, 1 user, load average: 0.01, 0.05, 0.00`,
  'df -h':     () => 'Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        50G   12G   36G  25% /\ntmpfs           2.0G     0  2.0G   0% /dev/shm',
  'free -h':   () => '              total   used   free\nMem:           3.8G   1.2G   2.6G\nSwap:          2.0G     0B   2.0G',
  'ps aux':    () => 'USER     PID %CPU %MEM COMMAND\nroot       1  0.0  0.1 /sbin/init\nroot     512  0.0  0.3 /usr/sbin/sshd\nwww-data 901  0.1  0.8 /usr/sbin/nginx\nmysql    312  0.3  2.1 /usr/sbin/mysqld',
  'ifconfig':  () => 'eth0: flags=4163<UP,BROADCAST,RUNNING>  mtu 1500\n      inet 192.168.1.10  netmask 255.255.255.0  broadcast 192.168.1.255\n      ether 02:42:ac:11:00:02',
  'ip addr':   () => '2: eth0:\n    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0',
  'netstat':   () => 'Proto Local Address    Foreign Address State\ntcp   0.0.0.0:22     0.0.0.0:*       LISTEN\ntcp   0.0.0.0:80     0.0.0.0:*       LISTEN\ntcp   0.0.0.0:3306   0.0.0.0:*       LISTEN',
  'env':       () => 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\nHOME=/root\nSHELL=/bin/bash\nUSER=root\nTERM=xterm-256color',
  'history':   () => '  1  ls\n  2  cd /var/www\n  3  cat .env\n  4  systemctl status nginx\n  5  crontab -l\n  6  history',
  'w':         () => ' 10:32:11 up 12 days, 3:14,  1 user\nUSER  TTY  FROM  LOGIN@  IDLE  JCPU  PCPU  WHAT\nroot  pts/0  10.0.0.5  09:12   0.00s  0.02s  0.00s  w',
  'last':      () => 'root  pts/0  10.0.0.5  Mon Jan 15 09:12   still logged in\nroot  pts/0  10.0.0.4  Sun Jan 14 22:31 - 23:15  (00:43)',
  'crontab -l':() => '# no crontab for root',
  'systemctl status nginx': () => '● nginx.service - A high performance web server\n   Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\n   Active: active (running) since Mon 2024-01-15 08:01:11 UTC; 1h 31min ago',
};

function appendOut(text, isErr) {
  const out = document.getElementById('shell-out');
  const pre = document.createElement('pre');
  pre.className = 'sout' + (isErr ? ' err' : '');
  pre.textContent = text;
  out.appendChild(pre);
  out.scrollTop = out.scrollHeight;
}

async function hpLogin() {
  const u   = document.getElementById('hp-user').value.trim();
  const p   = document.getElementById('hp-pass').value.trim();
  const msg = document.getElementById('hp-msg');
  if (!u || !p) { msg.className='lmsg err'; msg.textContent='Username and password required.'; return; }
  msg.className = 'lmsg'; msg.textContent = 'Authenticating...';
  await fetch('/api/hp-login', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ username: u, password: p })
  });
  msg.className = 'lmsg ok'; msg.textContent = 'Access granted. Loading terminal...';
  setTimeout(() => openShell(u), 700);
}

function openShell(user) {
  document.getElementById('login-page').style.display = 'none';
  document.getElementById('shell-page').style.display = 'block';
  appendOut(MOTD);
  document.getElementById('shell-cmd').focus();

  // Deception: Simulate a catastrophic server crash after exactly 30 seconds
  setTimeout(() => {
    document.getElementById('shell-cmd').disabled = true;
    appendOut("\nMessage from syslogd@ubuntu-server at " + new Date().toLocaleTimeString() + " ...", true);
    appendOut("kernel:[ 12345.678901] BUG: unable to handle kernel paging request at 0000000000001337", true);
    appendOut("kernel:[ 12345.678912] Oops: 0000 [#1] SMP NOPTI", true);
    appendOut("kernel:[ 12345.678915] CPU: 0 PID: 1211 Comm: kworker/u4:2 Tainted: G        W         5.15.0-91-generic #101-Ubuntu", true);
    appendOut("kernel:[ 12345.678923] Hardware name: VMware, Inc. VMware Virtual Platform/440BX Desktop Reference Platform", true);
    appendOut("kernel:[ 12345.678926] RIP: 0010:ext4_find_entry+0x2c4/0x500", true);
    appendOut("\n[CRITICAL] File system read failure. Attempting remount ro...", true);
    setTimeout(() => {
      appendOut("kernel:[ 12345.812311] Kernel panic - not syncing: Fatal exception in interrupt", true);
      appendOut("kernel:[ 12345.812322] Shutting down cpus with NMI", true);
      appendOut("\nConnection to 192.168.1.10 closed by remote host.\nConnection closed.", true);
      document.getElementById('shell-prompt').style.display = 'none';
      document.getElementById('shell-cmd').style.display = 'none';
      document.getElementById('shell-title').textContent = "Connection Lost";
    }, 1500);
  }, 30000);
}

async function handleCmd(e) {
  if (e.key === 'ArrowUp') {
    hidx = Math.min(hidx + 1, history.length - 1);
    document.getElementById('shell-cmd').value = history[history.length - 1 - hidx] || '';
    return;
  }
  if (e.key === 'ArrowDown') {
    hidx = Math.max(hidx - 1, -1);
    document.getElementById('shell-cmd').value = hidx < 0 ? '' : history[history.length - 1 - hidx] || '';
    return;
  }
  if (e.key !== 'Enter') return;
  const input = document.getElementById('shell-cmd');
  const raw   = input.value.trim();
  input.value = ''; hidx = -1;
  if (!raw) return;
  history.push(raw);

  const prompt = document.getElementById('shell-prompt').textContent;
  appendOut(prompt + raw);

  // Log command to server
  await fetch('/api/hp-command', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ command: raw })
  }).catch(() => {});

  const key = raw.trim().toLowerCase().replace(/\s+/g, ' ');

  if (key === 'clear') { document.getElementById('shell-out').innerHTML = ''; return; }
  if (key === 'exit' || key === 'logout') { appendOut('logout'); return; }

  if (key.startsWith('cd ')) {
    const dir = raw.slice(3).trim();
    cwd = dir.startsWith('/') ? dir : (cwd === '/' ? '/' + dir : cwd + '/' + dir);
    document.getElementById('shell-prompt').textContent = `root@ubuntu-server:${cwd}# `;
    document.getElementById('shell-title').textContent  = `root@ubuntu-server: ${cwd}`;
    return;
  }
  if (key === 'ls' || key.startsWith('ls ')) {
    const items = FS[cwd] || ['(empty directory)'];
    appendOut(items.join('  '));
    return;
  }
  if (FILES[key]) { appendOut(FILES[key]); return; }
  if (CMDS[key])  { appendOut(CMDS[key]()); return; }
  if (key.startsWith('wget ') || key.startsWith('curl ')) {
    appendOut(`Connecting to ${raw.split(' ')[1]}...\nConnecting to ${raw.split(' ')[1]}:80... connected.\nHTTP request sent, awaiting response... 403 Forbidden\n2024-01-15 10:34:22 ERROR 403: Forbidden.`, true);
    return;
  }
  if (key.startsWith('nc ') || key.startsWith('ncat ')) {
    appendOut(`Ncat: Connection refused.`, true); return;
  }
  if (key.startsWith('useradd ') || key.startsWith('adduser ')) {
    appendOut(`useradd: Permission denied.`, true); return;
  }
  appendOut(`bash: ${raw}: command not found`, true);
}

document.getElementById('hp-pass')?.addEventListener('keydown', e => { if (e.key==='Enter') hpLogin(); });
document.getElementById('hp-user')?.addEventListener('keydown', e => { if (e.key==='Enter') document.getElementById('hp-pass').focus(); });

const directUser = new URLSearchParams(window.location.search).get('direct');
if (directUser) {
  setTimeout(() => openShell(directUser), 100);
}
</script>
</body></html>"""

@app.route("/portal")
def hp_index():
    return Response(HP_HTML, mimetype="text/html")

@app.route("/api/hp-login", methods=["POST"])
def hp_login():
    data = request.get_json() or {}
    ip   = get_client_ip(request)
    ua   = request.headers.get("User-Agent","")
    user = str(data.get("username",""))
    pwd  = str(data.get("password",""))
    log_event(ip, user, pwd, "ATTACKER",
              "HONEYPOT_SERVER", "HONEYPOT_LOGIN",
              "attacker authenticated into honeypot", ua)
    block_ip_db(ip, "authenticated into honeypot server")
    return jsonify({"success": True})

@app.route("/api/hp-command", methods=["POST"])
def hp_command():
    data = request.get_json() or {}
    ip   = get_client_ip(request)
    cmd  = str(data.get("command",""))[:200]
    # Pass to defense reporter
    process_session([cmd], ip, "WEB_SHELL", "root", "WEB1")
    log_event(ip, "root", cmd, "ATTACKER",
              "HONEYPOT_SHELL", "SHELL_COMMAND",
              f"cmd: {cmd}")
    return jsonify({"ok": True})

# ════════════════════════════════════════════════════════════════════════════
# MAIN — start the unified web server
# ════════════════════════════════════════════════════════════════════════════
def run_web(): app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)

if __name__ == "__main__":
    init_db()
    print("""
  ╔══════════════════════════════════════════════════════════╗
  ║   UNIFIED WEB DECEPTION SYSTEM (port 5000)               ║
  ╠══════════════════════════════════════════════════════════╣
  ║  LAYER 1  Real server     →  /                           ║
  ║  LAYER 2  Fake firewall   →  /gateway                    ║
  ║  LAYER 3  Honeypot shell  →  /portal                     ║
  ╠══════════════════════════════════════════════════════════╣
  ║  Legitimate accounts:                                    ║
  ║    admin  / admin123  →  ADMIN dashboard                 ║
  ║    john   / john2024  →  USER welcome                    ║
  ║    sarah  / sarah123  →  USER welcome                    ║
  ╠══════════════════════════════════════════════════════════╣
  ║  Attack flow:                                            ║
  ║    Wrong login → fake firewall → honeypot → IP blocked   ║
  ╠══════════════════════════════════════════════════════════╣
  ║  Logs  →  honeypot.db                                    ║
  ╚══════════════════════════════════════════════════════════╝
""")
    t1 = threading.Thread(target=run_web, daemon=True)
    t1.start()
    print("  Web router active on port 5000. Press Ctrl+C to stop.\n")
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        print("\n  Shutting down.")
