"""
incident_report.py  —  Incident summary generator (Habiba, Incident Lead)
Course: Data Privacy (CSCN26H)

After an attack, the Incident Lead has to tell people what happened. This reads
the evidence we already produce - alerts.log (from detect.py) and security.log
(from the app) - and writes a short, plain-language incident report per attacker
IP: when they were first and last seen, which accounts they targeted, which
alerts fired, whether any login succeeded, what data changed, and whether the
lockout blocked them.

It only READS the logs, so it changes nothing and cannot clash with the other
tools.

    python incident_report.py                 # report on every IP that raised an alert
    python incident_report.py --ip 127.0.0.1  # just one IP
    python incident_report.py --out incident.txt
"""
import argparse
import os
import sys
from collections import defaultdict
from datetime import datetime

import detect          # reuse parse_log and the TIME_FMT

ALERTS_FILE = os.environ.get("ALERTS_FILE", "alerts.log")
LOG_FILE = os.environ.get("LOG_FILE", "security.log")


def read_alerts(path):
    """alerts.log lines -> list of dicts. Format: time | ip | user | sev | rule | details"""
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            parts = [p.strip() for p in raw.rstrip("\n").split("|")]
            if len(parts) < 6:
                continue
            try:
                t = datetime.strptime(parts[0], detect.TIME_FMT)
            except ValueError:
                continue
            out.append({"time": t, "ip": parts[1], "user": parts[2],
                        "severity": parts[3], "rule": parts[4],
                        "details": "|".join(parts[5:])})
    return out


SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def build_report(alerts, events, only_ip=None):
    ips = sorted({a["ip"] for a in alerts} | ({only_ip} if only_ip else set()))
    if only_ip:
        ips = [only_ip]
    lines = []
    lines.append("=" * 68)
    lines.append("  SECURITY INCIDENT REPORT")
    lines.append(f"  Generated: {datetime.now():%Y-%m-%d %H:%M:%S}")
    lines.append(f"  Prepared by: Incident Lead (Habiba)")
    lines.append("=" * 68)

    if not ips:
        lines.append("\nNo alerts found - no incident to report.")
        return "\n".join(lines)

    for ip in ips:
        a_ip = [a for a in alerts if a["ip"] == ip]
        e_ip = [e for e in events if e.ip == ip]
        if not a_ip and not e_ip:
            continue

        worst = max((a["severity"] for a in a_ip), key=lambda s: SEV_RANK.get(s, 0), default="-")
        accounts = sorted({a["user"] for a in a_ip if a["user"] not in ("", "unknown")})
        rules = sorted({a["rule"] for a in a_ip})
        times = [a["time"] for a in a_ip] or [e.time for e in e_ip]

        succeeded = [e for e in e_ip if e.name == "LOGIN_SUCCESS"]
        changes = [e for e in e_ip if e.name in ("DATA_MODIFIED", "DATA_DELETED", "DATA_CREATED")]
        denied = [e for e in e_ip if e.name in ("WRITE_DENIED", "UNAUTHORIZED_ACCESS")]
        locked = [e for e in e_ip if "LOCK" in e.name or e.name == "ACCESS_BLOCKED_LOCKED"]

        lines.append("")
        lines.append("-" * 68)
        lines.append(f"Attacker IP      : {ip}")
        lines.append(f"Highest severity : {worst}")
        lines.append(f"First seen       : {min(times):%Y-%m-%d %H:%M:%S}")
        lines.append(f"Last seen        : {max(times):%Y-%m-%d %H:%M:%S}")
        lines.append(f"Accounts targeted: {', '.join(accounts) if accounts else '-'}")
        lines.append(f"Alerts raised    : {len(a_ip)}  ({', '.join(rules) if rules else '-'})")
        lines.append("")
        lines.append("What happened:")
        lines.append(f"  - Login succeeded : {'YES - ' + str(len(succeeded)) + ' time(s)' if succeeded else 'no'}")
        lines.append(f"  - Records changed : {len(changes)}"
                     + (f" (latest: {changes[-1].name} on {changes[-1].fields.get('table','?')})" if changes else ""))
        lines.append(f"  - Requests denied : {len(denied)}")
        lines.append(f"  - Blocked by lock : {'yes' if locked else 'no'}")
        lines.append("")

        # recommended action, based on what we saw
        rec = []
        if succeeded:
            rec.append("account credentials are compromised - reset the affected password(s)")
        if changes:
            rec.append("data was changed - run verify_restore.py and restore from the latest backup")
        if not locked and (succeeded or len(denied) >= 3):
            rec.append("set HARDENING=on and restart the app to block this IP")
        if not rec:
            rec.append("attempts were blocked - monitor this IP and keep hardening on")
        lines.append("Recommended action:")
        for r in rec:
            lines.append(f"  * {r}")

    lines.append("")
    lines.append("=" * 68)
    lines.append("Evidence: alerts.log, security.log (integrity provable with verify_logs.py).")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Generate an incident summary from the logs")
    ap.add_argument("--ip", help="report on a single attacker IP")
    ap.add_argument("--alerts", default=ALERTS_FILE, help="alerts file (default: alerts.log)")
    ap.add_argument("--log", default=LOG_FILE, help="security log (default: security.log)")
    ap.add_argument("--out", help="also write the report to this file")
    args = ap.parse_args()

    alerts = read_alerts(args.alerts)
    events = detect.parse_log(args.log)
    report = build_report(alerts, events, only_ip=args.ip)
    print(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(report + "\n")
        print(f"\n[+] Written to {args.out}")


if __name__ == "__main__":
    main()
