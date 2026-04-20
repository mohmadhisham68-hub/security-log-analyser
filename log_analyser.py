#!/usr/bin/env python3
"""
Security Log Analyser & Intrusion Detector
===========================================
Parses system/auth log files to detect suspicious activity:
brute-force attempts, privilege escalation, port scans, and anomalous
login patterns. Generates a structured threat intelligence report.

Author : Mohamed Hishamudeen
Purpose: Cybersecurity portfolio — SOC / blue team tooling
Usage  : python3 log_analyser.py --log auth.log
         python3 log_analyser.py --demo   (generates sample log and analyses it)
"""

import re
import json
import argparse
import datetime
import random
from collections import defaultdict
from pathlib import Path


BANNER = """
  ╔══════════════════════════════════════════════════╗
  ║   Security Log Analyser & Intrusion Detector    ║
  ║   Blue Team / SOC Tooling  — Mohamed Hishamudeen║
  ╚══════════════════════════════════════════════════╝
"""

# ── Thresholds ───────────────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD   = 5    # Failed logins from one IP = brute force alert
SPRAY_THRESHOLD         = 3    # One IP hitting many usernames = password spray
SCAN_THRESHOLD          = 10   # One IP hitting many ports = port scan

# ── Regex patterns for common Linux auth log formats ─────────────────────────
PATTERNS = {
    "failed_login": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Failed password for (?:invalid user )?(\S+) from ([\d.]+)"
    ),
    "successful_login": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Accepted (?:password|publickey) for (\S+) from ([\d.]+)"
    ),
    "invalid_user": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Invalid user (\S+) from ([\d.]+)"
    ),
    "sudo_usage": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*sudo.*: (\S+) : .*COMMAND=(.*)"
    ),
    "sudo_failure": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*sudo.*: (\S+) : .*(incorrect password|authentication failure)"
    ),
    "new_session": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*pam_unix.*session opened for user (\S+)"
    ),
    "port_scan": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*DPT=(\d+).*SRC=([\d.]+)"
    ),
}

# ── Known malicious IPs (simplified threat intel feed) ───────────────────────
THREAT_INTEL = {
    "185.220.101.45": "Tor exit node — known attack relay",
    "89.248.167.131": "Shodan scanner",
    "198.20.70.114":  "Rapid7 scanner",
    "45.33.32.156":   "nmap.org scanning host",
    "80.82.77.33":    "Mass scanner — Shodan",
}


# ── Demo log generator ────────────────────────────────────────────────────────
def generate_demo_log(filepath: str) -> None:
    """Generate a realistic synthetic auth.log for demonstration."""
    lines = []
    base_date = "Jan 15"
    ips = {
        "192.168.1.50": "internal",
        "10.0.0.5":     "internal",
        "185.220.101.45": "external-malicious",
        "203.0.113.42": "external",
        "198.51.100.7": "external",
    }
    users = ["root", "admin", "ubuntu", "deploy", "hisham", "testuser"]

    # Normal successful logins
    for h in [8, 9, 17, 18]:
        lines.append(f"{base_date} {h:02d}:12:34 server sshd[1234]: Accepted password for hisham from 192.168.1.50 port 22 ssh2")
        lines.append(f"{base_date} {h:02d}:13:10 server sshd[1235]: pam_unix(sshd:session): session opened for user hisham")

    # Brute force attack from external IP
    for i in range(18):
        port = 49000 + i
        user = random.choice(["root", "admin", "ubuntu"])
        lines.append(f"{base_date} 02:{i:02d}:15 server sshd[2{i:03d}]: Failed password for {user} from 185.220.101.45 port {port} ssh2")

    # Password spray — one IP, many usernames
    for i, user in enumerate(users):
        lines.append(f"{base_date} 03:{i:02d}:44 server sshd[3{i:03d}]: Failed password for invalid user {user} from 203.0.113.42 port 5120{i} ssh2")

    # Suspicious successful login at 3am
    lines.append(f"{base_date} 03:47:22 server sshd[3999]: Accepted password for root from 198.51.100.7 port 52301 ssh2")
    lines.append(f"{base_date} 03:47:23 server sshd[4000]: pam_unix(sshd:session): session opened for user root")

    # Privilege escalation
    lines.append(f"{base_date} 03:48:01 server sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash")
    lines.append(f"{base_date} 03:49:12 server sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/passwd")

    # Sudo failure
    lines.append(f"{base_date} 09:22:01 server sudo: hisham : authentication failure ; logname= uid=1001")

    # Invalid users
    for user in ["guest", "oracle", "postgres", "ftpuser"]:
        lines.append(f"{base_date} 14:33:0{users.index(user) if user in users else 5} server sshd[5001]: Invalid user {user} from 198.51.100.7 port 44123")

    # Write to file
    with open(filepath, "w") as f:
        f.write("\n".join(sorted(lines)) + "\n")
    print(f"[*] Demo log generated: {filepath}  ({len(lines)} entries)")


# ── Parsing ───────────────────────────────────────────────────────────────────
def parse_log(filepath: str) -> dict:
    """Parse a log file and extract security events."""
    events = {
        "failed_logins":    [],   # (timestamp, username, ip)
        "successful_logins":[],
        "invalid_users":    [],
        "sudo_commands":    [],
        "sudo_failures":    [],
        "new_sessions":     [],
    }

    path = Path(filepath)
    if not path.exists():
        print(f"[!] Log file not found: {filepath}")
        return events

    with open(filepath, "r", errors="ignore") as f:
        for line in f:
            for event_type, pattern in PATTERNS.items():
                if event_type == "port_scan":
                    continue
                match = pattern.search(line)
                if match and event_type in events:
                    events[event_type].append(match.groups())

    return events


# ── Detection logic ───────────────────────────────────────────────────────────
def detect_threats(events: dict) -> list:
    """Apply detection rules to parsed events. Returns list of threat findings."""
    findings = []

    # ── Rule 1: Brute Force Detection ────────────────────────────────────────
    ip_fail_count = defaultdict(int)
    for _, _, ip in events["failed_logins"]:
        ip_fail_count[ip] += 1

    for ip, count in ip_fail_count.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            findings.append({
                "severity": "HIGH",
                "rule":     "BRUTE_FORCE_SSH",
                "description": f"Brute force attack detected: {count} failed login attempts from {ip}",
                "source_ip": ip,
                "count": count,
                "mitre_technique": "T1110.001 — Brute Force: Password Guessing",
                "recommendation": f"Block IP {ip} via firewall. Review /etc/hosts.deny. Consider fail2ban."
            })

    # ── Rule 2: Password Spray Detection ─────────────────────────────────────
    ip_user_map = defaultdict(set)
    for _, user, ip in events["failed_logins"] + events["invalid_users"]:
        ip_user_map[ip].add(user)

    for ip, users in ip_user_map.items():
        if len(users) >= SPRAY_THRESHOLD:
            findings.append({
                "severity": "HIGH",
                "rule":     "PASSWORD_SPRAY",
                "description": f"Password spray detected: {ip} attempted {len(users)} different usernames",
                "source_ip": ip,
                "targeted_users": list(users),
                "mitre_technique": "T1110.003 — Brute Force: Password Spraying",
                "recommendation": "Implement account lockout policy. Review exposed usernames."
            })

    # ── Rule 3: Threat Intel IP Match ─────────────────────────────────────────
    all_ips = set()
    for events_list in events.values():
        for entry in events_list:
            # IP is typically the last field
            if entry and len(entry) >= 3:
                all_ips.add(entry[-1])

    for ip in all_ips:
        if ip in THREAT_INTEL:
            findings.append({
                "severity": "CRITICAL",
                "rule":     "THREAT_INTEL_MATCH",
                "description": f"Known malicious IP observed in logs: {ip} — {THREAT_INTEL[ip]}",
                "source_ip": ip,
                "intel_note": THREAT_INTEL[ip],
                "mitre_technique": "T1078 — Valid Accounts (possible compromise vector)",
                "recommendation": f"Immediately block {ip}. Investigate all sessions from this IP."
            })

    # ── Rule 4: Suspicious Off-Hours Login ────────────────────────────────────
    for ts, user, ip in events["successful_logins"]:
        hour_match = re.search(r"(\d{2}):\d{2}:\d{2}", ts)
        if hour_match:
            hour = int(hour_match.group(1))
            if hour >= 23 or hour <= 5:
                findings.append({
                    "severity": "MEDIUM",
                    "rule":     "OFF_HOURS_LOGIN",
                    "description": f"Successful login at suspicious hour ({ts}): user '{user}' from {ip}",
                    "source_ip": ip,
                    "user": user,
                    "timestamp": ts,
                    "mitre_technique": "T1078 — Valid Accounts",
                    "recommendation": "Verify with user. Check for session activity after login."
                })

    # ── Rule 5: Root Login Detection ──────────────────────────────────────────
    for ts, user, ip in events["successful_logins"]:
        if user == "root":
            findings.append({
                "severity": "HIGH",
                "rule":     "ROOT_LOGIN",
                "description": f"Direct root login via SSH from {ip} at {ts}",
                "source_ip": ip,
                "mitre_technique": "T1078.003 — Local Accounts",
                "recommendation": "Disable root SSH login. Set PermitRootLogin no in sshd_config."
            })

    # ── Rule 6: Sudo Activity ─────────────────────────────────────────────────
    sensitive_cmds = ["/bin/bash", "/bin/sh", "/usr/bin/passwd", "/bin/su", "chmod 777"]
    for ts, user, cmd in events["sudo_commands"]:
        if any(sc in cmd for sc in sensitive_cmds):
            findings.append({
                "severity": "MEDIUM",
                "rule":     "SENSITIVE_SUDO_COMMAND",
                "description": f"Sensitive sudo command by '{user}' at {ts}: {cmd.strip()}",
                "user": user,
                "command": cmd.strip(),
                "mitre_technique": "T1548.003 — Sudo and Sudo Caching",
                "recommendation": "Review sudo policy. Restrict NOPASSWD and sensitive command access."
            })

    return findings


# ── Reporting ─────────────────────────────────────────────────────────────────
def print_findings(findings: list, events: dict) -> None:
    """Print threat findings to the terminal."""
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: severity_order.get(x["severity"], 9))

    colors = {
        "CRITICAL": "\033[1;91m",  # Bold Red
        "HIGH":     "\033[91m",    # Red
        "MEDIUM":   "\033[93m",    # Yellow
        "LOW":      "\033[92m",    # Green
    }
    reset = "\033[0m"

    print(f"\n  {'─'*54}")
    print(f"  EVENT SUMMARY")
    print(f"  {'─'*54}")
    print(f"  Failed login attempts    : {len(events['failed_logins'])}")
    print(f"  Successful logins        : {len(events['successful_logins'])}")
    print(f"  Invalid user attempts    : {len(events['invalid_users'])}")
    print(f"  Sudo commands            : {len(events['sudo_commands'])}")
    print(f"  {'─'*54}")

    if not findings:
        print("\n  ✓ No threats detected.")
        return

    print(f"\n  THREAT FINDINGS  ({len(findings)} alert(s))\n")
    for i, f in enumerate(findings, 1):
        sev = f["severity"]
        c   = colors.get(sev, "")
        print(f"  [{i}] {c}{sev}{reset} — {f['rule']}")
        print(f"       {f['description']}")
        print(f"       MITRE: {f['mitre_technique']}")
        print(f"       Action: {f['recommendation']}")
        print()


def save_report(findings: list, events: dict, output_file: str) -> None:
    """Save full threat report as JSON."""
    report = {
        "report_metadata": {
            "generated_at": datetime.datetime.now().isoformat(),
            "tool": "Security Log Analyser v1.0 — Mohamed Hishamudeen",
            "total_findings": len(findings)
        },
        "event_summary": {
            k: len(v) for k, v in events.items()
        },
        "findings": findings
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  [*] Full report saved to: {output_file}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Security Log Analyser — Blue team intrusion detection tool"
    )
    parser.add_argument("--log",    help="Path to log file (e.g. /var/log/auth.log)")
    parser.add_argument("--demo",   action="store_true", help="Generate and analyse a demo log file")
    parser.add_argument("--output", help="Save JSON threat report to file")
    args = parser.parse_args()

    if args.demo:
        demo_path = "demo_auth.log"
        generate_demo_log(demo_path)
        log_path = demo_path
    elif args.log:
        log_path = args.log
    else:
        parser.print_help()
        return

    print(f"  [*] Analysing: {log_path}")
    print(f"  [*] Started  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    events   = parse_log(log_path)
    findings = detect_threats(events)

    print_findings(findings, events)

    if args.output:
        save_report(findings, events, args.output)


if __name__ == "__main__":
    main()
