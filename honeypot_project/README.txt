================================================================
  HONEYPOT PROJECT — SETUP & USAGE GUIDE
  Network Intrusion Detection + Power BI Dashboard
================================================================

FOLDER STRUCTURE
----------------
honeypot_project/
│
├── main_honeypot.py        ← RUN THIS to start everything
├── generate_sample_data.py ← RUN ONCE to create test data
├── export_all.py           ← RUN to refresh Power BI CSVs
│
├── fake_shell.py           ← SSH honeypot  (port 2222)
├── fake_ftp.py             ← FTP honeypot  (port 2121)
├── fake_http.py            ← HTTP honeypot (port 8080)
│
├── logger.py               ← saves all attacks to honeypot.db
├── threat_analyzer.py      ← classifies attacker commands
├── defense_reporter.py     ← generates defense reports + auto-updates CSVs
├── firewall.py             ← blocks attacker IPs via Windows Firewall
│
├── honeypot.db             ← SQLite database (auto-created)
│
├── reports/                ← defense report .txt files (auto-created)
│   └── report_DATE_IP.txt
│
├── intrusion_log.csv       ← Power BI source 1 (auto-updated)
├── threat_intel.csv        ← Power BI source 2 (auto-updated)
├── blocked_ips.csv         ← Power BI source 3 (auto-updated)
│
└── README.txt              ← this file


FIRST-TIME SETUP
----------------
1. Open terminal AS ADMINISTRATOR
   (Right-click Command Prompt → Run as administrator)

2. Go to the project folder:
   cd C:\Users\YourName\honeypot_project

3. Add YOUR PC's IP to the whitelist in firewall.py:
   Open firewall.py → find WHITELIST → add your IP
   Example: "192.168.1.55"
   This prevents you from accidentally blocking yourself.

4. Generate sample data for Power BI testing:
   python generate_sample_data.py
   This creates honeypot.db + all 3 CSVs with 500 fake attacks.

5. Load CSVs into Power BI:
   Open Power BI Desktop
   Home → Get Data → Text/CSV
   Load: intrusion_log.csv, threat_intel.csv, blocked_ips.csv

6. Build your Power BI dashboard (see POWER BI section below)

7. Start the honeypot:
   python main_honeypot.py


DAILY USAGE
-----------
- Start: python main_honeypot.py  (always as Administrator)
- Refresh Power BI: python export_all.py  then click Refresh in Power BI
- View reports: open reports/ folder → read .txt files
- Stop: press Ctrl+C  (exports CSVs automatically on exit)


POWER BI DASHBOARD — SUGGESTED VISUALS
---------------------------------------
Source: intrusion_log.csv
  - Line chart   : timestamp (X) vs COUNT of ip (Y) → attacks over time
  - Bar chart    : ip vs COUNT → top attacker IPs
  - Donut chart  : service → SSH vs FTP vs HTTP breakdown
  - Table        : all columns → full attack log
  - Card KPI     : COUNT(ip) → total attempts
  - Card KPI     : DISTINCTCOUNT(ip) → unique attacker IPs
  - Slicer       : timestamp → filter by date range

Source: threat_intel.csv
  - Bar chart    : attack_type vs COUNT → most common attack types
  - Matrix       : severity vs service → threat heat map
  - Table        : command, attack_type, recommendation → action items
  - Card KPI     : average score_impact → severity score
  - Slicer       : severity → filter HIGH / MEDIUM / LOW

Source: blocked_ips.csv
  - Card KPI     : COUNT where active=1 → currently blocked IPs
  - Table        : timestamp, ip, reason → block history
  - Bar chart    : ip vs COUNT → most blocked attackers


POWER BI — COLUMN DATA TYPES
------------------------------
intrusion_log.csv:
  timestamp  → Date/Time
  port       → Whole Number
  all others → Text

threat_intel.csv:
  timestamp    → Date/Time
  score_impact → Whole Number
  all others   → Text

blocked_ips.csv:
  timestamp → Date/Time
  active    → Whole Number
  all others → Text


PORTS USED
----------
  2222  → Fake SSH server  (real SSH is usually port 22)
  2121  → Fake FTP server  (real FTP is usually port 21)
  8080  → Fake HTTP admin panel

To attract real internet attackers, forward these ports on your
router to this PC. Only do this on a dedicated machine.


HOW THE AUTO-DEFENSE WORKS
---------------------------
1. Attacker connects to any honeypot service
2. Their commands/credentials are logged to honeypot.db
3. threat_analyzer.py classifies each command:
     - Privilege Escalation, Credential Access, Malware Download,
       Persistence, Data Exfiltration, Lateral Movement,
       Reconnaissance, Log Tampering
4. defense_reporter.py generates a .txt report in reports/
     showing exactly what the attacker tried + how to patch your
     real server against that attack
5. firewall.py calls Windows Defender Firewall to block the IP
6. All 3 CSVs are updated automatically
7. Refresh Power BI to see the new data


REQUIREMENTS
------------
  - Windows 10 / 11
  - Python 3.8 or higher
  - Python standard library only (no pip installs needed)
  - Power BI Desktop (free from Microsoft)
  - Run as Administrator (for firewall blocking)


================================================================
  Project: Network Intrusion Detection using Honeypot + Power BI
================================================================
