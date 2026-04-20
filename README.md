# 🛡️ Security Log Analyser & Intrusion Detector

A Python-based blue team tool that parses Linux `auth.log` files to detect real attack patterns — brute force, password spray, suspicious logins, privilege escalation, and threat intel matches. Maps findings to **MITRE ATT&CK** techniques.

> This is the kind of tool SOC analysts and incident responders use daily to hunt for attackers in logs.

---

## Features

- 🔍 **Brute force detection** — flags IPs with 5+ failed logins
- 🎯 **Password spray detection** — one IP targeting many usernames
- 🌐 **Threat intel matching** — checks IPs against known malicious hosts
- 🌙 **Off-hours login alerts** — logins between 11pm–5am
- 👑 **Root login detection** — direct SSH root access flagging
- ⚡ **Sudo command monitoring** — sensitive privilege escalation commands
- 🗺️ **MITRE ATT&CK mapping** — every finding tagged to a technique
- 📊 **JSON reports** — structured output for further analysis
- 🧪 **Demo mode** — generates a realistic synthetic log to try immediately

---

## Quick Start

```bash
# Try it immediately with demo mode (no real log needed)
python3 log_analyser.py --demo

# Analyse a real Linux auth log
python3 log_analyser.py --log /var/log/auth.log

# Analyse and save JSON report
python3 log_analyser.py --log /var/log/auth.log --output threat_report.json
```

---

## Example Output

```
  ──────────────────────────────────────────────────────
  EVENT SUMMARY
  ──────────────────────────────────────────────────────
  Failed login attempts    : 24
  Successful logins        : 5
  Invalid user attempts    : 6
  Sudo commands            : 3

  THREAT FINDINGS  (4 alerts)

  [1] CRITICAL — THREAT_INTEL_MATCH
       Known malicious IP: 185.220.101.45 — Tor exit node
       MITRE: T1078 — Valid Accounts
       Action: Immediately block IP. Investigate all sessions.

  [2] HIGH — BRUTE_FORCE_SSH
       18 failed login attempts from 185.220.101.45
       MITRE: T1110.001 — Brute Force: Password Guessing
       Action: Block via firewall. Deploy fail2ban.

  [3] HIGH — ROOT_LOGIN
       Direct root login via SSH from 198.51.100.7
       MITRE: T1078.003 — Local Accounts
       Action: Set PermitRootLogin no in sshd_config.

  [4] MEDIUM — OFF_HOURS_LOGIN
       Successful login at 03:47 — user 'root' from 198.51.100.7
       MITRE: T1078 — Valid Accounts
       Action: Verify with user. Check session activity.
```

---

## Detection Rules

| Rule | Trigger | MITRE Technique |
|---|---|---|
| BRUTE_FORCE_SSH | ≥5 failed logins from one IP | T1110.001 |
| PASSWORD_SPRAY | One IP → ≥3 different usernames | T1110.003 |
| THREAT_INTEL_MATCH | IP in known malicious list | T1078 |
| OFF_HOURS_LOGIN | Successful login 11pm–5am | T1078 |
| ROOT_LOGIN | Direct SSH root access | T1078.003 |
| SENSITIVE_SUDO | `bash`, `passwd`, `chmod 777` etc. | T1548.003 |

---

## Skills Demonstrated

- Log parsing and regex pattern matching
- Intrusion detection system (IDS) logic
- MITRE ATT&CK framework mapping
- Threat intelligence integration
- Blue team / SOC analyst methodology
- Structured reporting for incident response

---

## Requirements

```bash
# Pure Python 3.8+ — no external libraries needed
python3 log_analyser.py --demo
```

---

*Part of my cybersecurity portfolio — Mohamed Hishamudeen*
