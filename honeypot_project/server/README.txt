================================================================
  HONEYPOT SERVER — WEB PORTAL WITH USER CLASSIFICATION
================================================================

FOLDER STRUCTURE
----------------
server/
├── server.py           ← Flask backend  (RUN THIS)
├── requirements.txt    ← pip install -r requirements.txt
├── server_logs.db      ← SQLite DB (auto-created)
├── session_log.csv     ← Power BI source (auto-updated)
└── static/
    └── index.html      ← Full frontend (login + dashboard)


SETUP
-----
1. Install dependency (one time only):
   pip install flask

2. Run the server:
   python server.py

3. Open browser:
   http://localhost:5000


TEST ACCOUNTS
-------------
  USERNAME    PASSWORD     ROLE
  --------    --------     ----
  admin       admin123     ADMIN  → sees full dashboard + logs
  john        john2024     USER   → sees user welcome page
  sarah       sarah123     USER   → sees user welcome page

Try wrong passwords or attacker usernames (root, administrator,
oracle, test, guest) to see the ATTACKER classification in action.


HOW CLASSIFICATION WORKS
-------------------------
Every login attempt is classified as one of 4 types:

  ADMIN    → correct admin credentials
             → sees: full dashboard with KPIs, live logs,
               classification breakdown, top attacker IPs

  USER     → correct user credentials
             → sees: personal welcome screen with session info

  ATTACKER → any of these triggers:
             - known attacker username (root, administrator, etc.)
             - 3+ failed attempts from same IP
             - 5+ attempts in 60 seconds (brute force)
             - SQL injection pattern in username/password
             → sees: convincing "Invalid credentials" message
               (they cannot tell it is a honeypot)
               IP is flagged for firewall blocking

  UNKNOWN  → single failed login attempt
             → sees: "Invalid credentials"
             → upgrades to ATTACKER after 3 attempts


POWER BI
--------
Load session_log.csv into Power BI.
It auto-updates after every login attempt.

Columns:
  timestamp       Date/Time
  ip              Text
  username        Text
  password_hash   Text  (first 16 chars only — never stores plaintext)
  role            Text  (ADMIN / USER / UNKNOWN)
  classification  Text  (ADMIN / USER / ATTACKER / UNKNOWN)
  user_agent      Text
  endpoint        Text
  result          Text  (SUCCESS / FAILED)
  failed_count    Number
  notes           Text  (reason for classification)

Suggested visuals:
  - Donut chart  : classification breakdown
  - Bar chart    : top IPs by attempt count
  - Line chart   : login attempts over time
  - Table        : full log with all columns
  - Card KPIs    : total, admins, users, attackers, blocked


ADDING NEW USERS
----------------
Edit the ACCOUNTS dict in server.py:

  import hashlib
  # generate hash:  hashlib.sha256(b"yourpassword").hexdigest()

  ACCOUNTS = {
      "admin":   {"password": "...", "role": "ADMIN"},
      "newuser": {"password": hashlib.sha256(b"pass").hexdigest(), "role": "USER"},
  }

================================================================
