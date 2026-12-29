import re
from datetime import datetime

# ── Attack pattern library ──────────────────────────────────────────────────
PATTERNS = {
    "Privilege Escalation": {
        "severity": "HIGH",
        "patterns": [
            r"sudo", r"su\s", r"chmod\s+[47]", r"chown\s+root",
            r"setuid", r"/etc/sudoers", r"pkexec", r"doas"
        ],
        "defense": "Audit sudoers file. Use least-privilege accounts. "
                   "Enable auditd to log all privilege changes."
    },
    "Credential Access": {
        "severity": "HIGH",
        "patterns": [
            r"/etc/shadow", r"/etc/passwd", r"cat.*passwd",
            r"unshadow", r"john", r"hashcat", r"hydra",
            r"medusa", r"mimikatz"
        ],
        "defense": "Set /etc/shadow to chmod 000. Use PAM with "
                   "account lockout after 5 failed login attempts."
    },
    "Malware / Download": {
        "severity": "HIGH",
        "patterns": [
            r"wget\s+http", r"curl\s+-[Oo]", r"python.*urllib",
            r"nc\s+-e", r"bash\s+-i", r"python.*socket",
            r"perl\s+-e", r"/dev/tcp/"
        ],
        "defense": "Block outbound port 80/443 for server processes. "
                   "Use application firewall (AppArmor / SELinux)."
    },
    "Persistence": {
        "severity": "HIGH",
        "patterns": [
            r"crontab", r"cron\.d", r"rc\.local", r"systemctl enable",
            r"useradd", r"adduser", r"usermod", r"\.bashrc",
            r"\.ssh/authorized_keys", r"at\s+now"
        ],
        "defense": "Monitor /etc/cron*, new user creation events, "
                   "and .ssh/authorized_keys with auditd rules."
    },
    "Data Exfiltration": {
        "severity": "HIGH",
        "patterns": [
            r"scp\s", r"rsync.*@", r"tar.*\|.*nc", r"base64.*\|",
            r"zip.*&&.*wget", r"mysqldump", r"pg_dump"
        ],
        "defense": "Enable DLP rules. Restrict outbound connections "
                   "from database servers. Log all file transfers."
    },
    "Reconnaissance": {
        "severity": "MEDIUM",
        "patterns": [
            r"nmap", r"netstat", r"ss\s+-", r"ifconfig", r"ip\s+addr",
            r"ps\s+aux", r"top", r"uname\s+-", r"cat\s+/proc",
            r"lscpu", r"df\s+-", r"mount", r"env", r"printenv"
        ],
        "defense": "Hide system info from unprivileged users. "
                   "Restrict /proc access with hidepid=2."
    },
    "Lateral Movement": {
        "severity": "HIGH",
        "patterns": [
            r"ssh\s+\d", r"ssh\s+\w+@", r"ping\s+192",
            r"arp\s+-", r"nmap.*-sn", r"for.*in.*192\.168"
        ],
        "defense": "Segment network. Disable SSH agent forwarding. "
                   "Use jump hosts only for internal SSH."
    },
    "Log Tampering": {
        "severity": "HIGH",
        "patterns": [
            r"rm.*\.log", r"> /var/log", r"shred.*log",
            r"history -c", r"unset HISTFILE", r"export HISTSIZE=0"
        ],
        "defense": "Send logs to remote syslog server immediately. "
                   "Use immutable log storage (chattr +i)."
    }
}

SEVERITY_SCORE = {"HIGH": 30, "MEDIUM": 15, "LOW": 5}


def analyze_commands(commands: list) -> list:
    findings = []
    for cmd in commands:
        for attack_type, info in PATTERNS.items():
            for pat in info["patterns"]:
                if re.search(pat, cmd, re.IGNORECASE):
                    findings.append({
                        "command":     cmd,
                        "attack_type": attack_type,
                        "severity":    info["severity"],
                        "defense":     info["defense"]
                    })
                    break
    return findings


def score_attack(findings: list) -> int:
    score = 100
    seen  = set()
    for f in findings:
        if f["attack_type"] not in seen:
            score -= SEVERITY_SCORE.get(f["severity"], 0)
            seen.add(f["attack_type"])
    return max(0, score)


def generate_firewall_block(ip: str) -> str:
    return (
        f'netsh advfirewall firewall add rule '
        f'name="HONEYPOT_BLOCK_{ip.replace(".", "-")}" '
        f'dir=in action=block remoteip={ip}'
    )


def analyze_session(commands: list, ip: str,
                    service: str = "SSH",
                    username: str = "",
                    session_id: str = "") -> dict:
    findings      = analyze_commands(commands)
    score         = score_attack(findings)
    fw_rule       = generate_firewall_block(ip)
    unique_types  = list({f["attack_type"] for f in findings})

    max_sev = "LOW"
    for f in findings:
        if f["severity"] == "HIGH":
            max_sev = "HIGH"
            break
        elif f["severity"] == "MEDIUM":
            max_sev = "MEDIUM"

    return {
        "timestamp":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip":             ip,
        "service":        service,
        "username":       username,
        "session_id":     session_id,
        "commands":       commands,
        "findings":       findings,
        "attack_types":   unique_types,
        "threat_level":   max_sev,
        "security_score": score,
        "firewall_rule":  fw_rule
    }
