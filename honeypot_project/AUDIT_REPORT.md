# Honeypot Project — Architecture & Audit Report

## Architecture Overview
**main_honeypot.py**
  ├── SSH honeypot  (fake_shell.py)    → port 2222, raw sockets
  ├── FTP honeypot  (fake_ftp.py)      → port 2121, raw sockets
  └── Web router    (server/server.py) → port 5000, Flask
       ├── Layer 1: Real login dashboard
       ├── Layer 2: Fake firewall challenge
       └── Layer 3: Honeypot web shell

*Each service → logger.py → honeypot.db → threat_analyzer.py → defense_reporter.py → firewall.py + CSVs*

---

## Critical Lags & Issues
1. **Dead Code**: `fake_http.py` is never used. `main_honeypot.py` starts the Flask web server, not `fake_http.py`. The entire HTTP honeypot module (158 lines) is orphaned.
2. **CSV export on EVERY session** (defense_reporter.py:125). `_auto_export_csvs()` dumps the entire DB to 3 CSV files after every single connection. Under load this becomes a major I/O bottleneck. *(Note: Addressed partially by the new standalone `export_all.py` loop).*
3. **SQLite connection churn**. Every log(), block_ip(), save_threat_intel(), is_already_blocked() opens and closes a new connection. No pooling, no reuse.
4. **init_threat_db() called redundantly** (defense_reporter.py:98). Runs CREATE TABLE IF NOT EXISTS on every session — wasteful.
5. **Duplicate blocked_ips tables**. Both `firewall.py` and `server/server.py` maintain their own blocked_ips table in the same DB. They can diverge.
6. **Per-command session processing for web shell** (server.py:772). Every single keystroke/command triggers a full process_session() → threat analysis → report generation → CSV export. Should batch per-session.
7. **No connection timeouts** on SSH/FTP raw sockets — a slowloris-style attacker could hold connections open indefinitely.
8. **SQL injection** in `export_all.py:18` (`f"SELECT {','.join(columns)} FROM {table}"`). Not dangerous with current hardcoded inputs, but a bad pattern.
9. **os.system("python export_all.py")** on shutdown (main_honeypot.py:83). Insecure and fragile. Should call the export function directly.
10. **In-memory whitelist** — lost on restart. No persistence.

---

## Improvements by Priority

### High Priority
| Area | What to do |
|---|---|
| Batch CSV exports | Export on a timer (e.g., every 60s) instead of per-session. |
| Connection pooling | Use a single shared SQLite connection with WAL mode. |
| Remove dead code | Delete `fake_http.py` or integrate it. |
| Session batching | Accumulate web shell commands, process once on disconnect. |
| Add timeouts | `conn.settimeout(30)` on all socket accept/recv. |
| Consolidate blocked_ips | Single source of truth, not two tables. |

### Medium Priority
| Area | What to do |
|---|---|
| Config file | Move hardcoded ports, credentials, whitelist to config.yaml. |
| Structured logging | Replace print() with Python logging module. |
| Report rotation | Clean up old reports in reports/ directory. |
| Geo-IP enrichment | Add IP geolocation to threat intel. |
| MITRE ATT&CK mapping | Map attack patterns to ATT&CK technique IDs. |
| Graceful shutdown | Signal each service to stop cleanly, not daemon thread kill. |

### Low Priority / Nice-to-Have
| Area | What to do |
|---|---|
| Alerting | Email/Discord/Slack webhook on HIGH severity detections. |
| IP reputation | Check against AbuseIPDB, VirusTotal APIs. |
| TLS support | Add SSL to honeypot services for realism. |
| Tests | Unit tests for threat_analyzer patterns. |
| Metrics endpoint | Prometheus /metrics for monitoring. |
| Docker support | Containerize for easy deployment. |
| Rate limiting | Per-IP rate limits on SSH/FTP to prevent abuse. |
