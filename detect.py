"""
detect.py  —  Log-based intrusion detection for the Employee Management System
Course: Data Privacy (CSCN26H)

Reads the app log (security.log), runs every detection rule over the parsed
events and writes the alerts to alerts.log, one per line:

    time | ip | user | severity | rule | details

Severity levels: LOW < MEDIUM < HIGH

Adding a rule = write one function `rule_xxx(events) -> list[Alert]`
and add it to RULES at the bottom of the rules section.

Usage:
    python detect.py
    python detect.py --log security.log --out alerts.log
    python detect.py --since "2026-12-03 10:00:00"    # ignore older log lines
"""
import argparse
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

LOW, MEDIUM, HIGH = "LOW", "MEDIUM", "HIGH"
SEVERITY_ORDER = {LOW: 1, MEDIUM: 2, HIGH: 3}

TIME_FMT = "%Y-%m-%d %H:%M:%S"

# "2026-12-03 23:40:01,123 - WARNING - UNAUTHORIZED_ACCESS | user=alyaa | ip=127.0.0.1 | ..."
LINE_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d+) - (?P<level>\w+) - "
    r"(?P<event>[A-Z_]+) \|(?P<rest>.*)$"
)


@dataclass
class Event:
    time: datetime
    level: str
    name: str          # e.g. UNAUTHORIZED_ACCESS, LOGIN_FAILED, ACCOUNT_LOCKED
    fields: dict       # key=value pairs from the log line

    @property
    def ip(self):
        return self.fields.get("ip", "unknown")

    @property
    def user(self):
        return self.fields.get("user", "unknown")


@dataclass
class Alert:
    time: datetime
    ip: str
    user: str
    severity: str
    rule: str
    details: str

    def line(self):
        return (f"{self.time.strftime(TIME_FMT)} | {self.ip} | {self.user} | "
                f"{self.severity} | {self.rule} | {self.details}")


# ── Parsing ────────────────────────────────────────────────────────────────────

def parse_log(path, since=None):
    events = []
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print(f"[!] Log file not found: {path}")
        return events
    with f:
        for raw in f:
            m = LINE_RE.match(raw.rstrip("\n"))
            if not m:
                continue                      # werkzeug request lines, startup text, ...
            t = datetime.strptime(m["time"], TIME_FMT) + timedelta(milliseconds=int(m["ms"]))
            if since and t < since:
                continue
            fields = {}
            for part in m["rest"].split("|"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    fields[k.strip()] = v.strip()
            events.append(Event(t, m["level"], m["event"], fields))
    events.sort(key=lambda e: e.time)
    return events


# ── Rules ──────────────────────────────────────────────────────────────────────

# Unauthorized access (Alyaa)
UA_WINDOW = timedelta(minutes=5)
UA_THRESHOLD = 3


def rule_unauthorized_access(events):
    """Denied access to protected pages/data.

    - every denied attempt                                  -> LOW
    - 3+ denied attempts from the same IP/user in 5 minutes -> MEDIUM
      (one MEDIUM per burst; further attempts in that same burst
       are folded into it instead of creating more alerts)
    """
    alerts = []
    recent = defaultdict(deque)     # (ip, user) -> times of denials inside the window
    escalated = set()               # (ip, user) groups currently in a MEDIUM burst

    for e in events:
        if e.name != "UNAUTHORIZED_ACCESS":
            continue
        key = (e.ip, e.user)
        q = recent[key]
        q.append(e.time)
        while q and e.time - q[0] > UA_WINDOW:
            q.popleft()

        if len(q) >= UA_THRESHOLD:
            if key not in escalated:
                escalated.add(key)
                alerts.append(Alert(e.time, e.ip, e.user, MEDIUM, "unauthorized_access",
                                    f"{len(q)} denied attempts within 5 min "
                                    f"(latest: {e.fields.get('endpoint', '?')})"))
        else:
            escalated.discard(key)
            alerts.append(Alert(e.time, e.ip, e.user, LOW, "unauthorized_access",
                                f"denied access to {e.fields.get('endpoint', '?')} "
                                f"({e.fields.get('reason', 'denied')})"))
    return alerts


# Brute force (Habiba)
BF_WINDOW = timedelta(seconds=60)
BF_THRESHOLD = 5


def rule_brute_force(events):
    """Password guessing against one account.

    Threshold: 5 failed logins for the same account from the same IP within
    60 seconds. A real user who mistypes makes 1-2 mistakes (normal_traffic.py),
    so 5 keeps a safe margin; brute_force.py makes ~12 failures in about a second.

    - 5+ failed logins from the same IP/user in 60 sec          -> MEDIUM
      (one MEDIUM per burst; further failures are folded into it)
    - a LOGIN_SUCCESS for that same IP/user right after a burst -> HIGH
      (the password was guessed: account likely compromised)

    With HARDENING=on the lockout refuses login attempts after a few failures;
    those refused attempts (ACCESS_BLOCKED_LOCKED on /login) still count here,
    so the attack is detected even while it is being blocked.
    """
    alerts = []
    recent = defaultdict(deque)     # (ip, user) -> times of failed logins inside the window
    burst = {}                      # (ip, user) -> failures counted in the current MEDIUM burst

    for e in events:
        is_fail = e.name == "LOGIN_FAILED"
        is_blocked = (e.name == "ACCESS_BLOCKED_LOCKED"
                      and e.fields.get("endpoint") == "/login"
                      and e.fields.get("method") == "POST")
        is_success = e.name == "LOGIN_SUCCESS"
        if not (is_fail or is_blocked or is_success):
            continue

        key = (e.ip, e.user)
        q = recent[key]
        while q and e.time - q[0] > BF_WINDOW:
            q.popleft()
        if not q:
            burst.pop(key, None)    # quiet for 60s: the previous burst is over

        if is_success:
            # escalate only if the success comes during / right after a burst
            if key in burst:
                alerts.append(Alert(e.time, e.ip, e.user, HIGH, "brute_force",
                                    f"login SUCCEEDED after {burst[key]} failed attempts "
                                    f"- account likely compromised"))
            q.clear()               # a successful login resets the counter
            burst.pop(key, None)
            continue

        q.append(e.time)
        if key in burst:
            burst[key] += 1         # same burst: no new alert
        elif len(q) >= BF_THRESHOLD:
            burst[key] = len(q)
            note = " (lockout is already blocking them)" if is_blocked else ""
            alerts.append(Alert(e.time, e.ip, e.user, MEDIUM, "brute_force",
                                f"{len(q)} failed login attempts within 60s{note} "
                                f"- possible brute force"))
    return alerts


# Data tampering (Youssef)
TAMPER_WINDOW = timedelta(seconds=60)
TAMPER_THRESHOLD = 3
TAMPER_EVENTS = {"DATA_MODIFIED", "DATA_DELETED"}


def rule_data_tampering(events):
    """Suspicious changes to records.

    - any blocked write (WRITE_DENIED)                             -> MEDIUM
    - 3+ modifications/deletions from the same IP/user in 60 sec    -> HIGH
      (one HIGH per burst; further writes in that same burst are
       folded into it instead of creating more alerts)
    """
    alerts = []
    recent = defaultdict(deque)     # (ip, user) -> times of writes inside the window
    escalated = set()               # (ip, user) groups currently in a HIGH burst

    for e in events:
        # a write that hardening/access-control refused
        if e.name == "WRITE_DENIED":
            alerts.append(Alert(e.time, e.ip, e.user, MEDIUM, "data_tampering",
                                f"blocked write to {e.fields.get('endpoint', '?')} "
                                f"({e.fields.get('reason', 'denied')})"))
            continue

        if e.name not in TAMPER_EVENTS:
            continue
        key = (e.ip, e.user)
        q = recent[key]
        q.append(e.time)
        while q and e.time - q[0] > TAMPER_WINDOW:
            q.popleft()

        if len(q) >= TAMPER_THRESHOLD:
            if key not in escalated:
                escalated.add(key)
                alerts.append(Alert(e.time, e.ip, e.user, HIGH, "data_tampering",
                                    f"{len(q)} record changes within 60s "
                                    f"(latest: {e.name} on {e.fields.get('table', '?')})"))
        else:
            escalated.discard(key)
    return alerts


RULES = [
    rule_unauthorized_access,
    rule_brute_force,       # Habiba
    rule_data_tampering,    # Youssef
]


# ── Main ───────────────────────────────────────────────────────────────────────

def run(log_path, out_path, since=None):
    events = parse_log(log_path, since)
    alerts = []
    for rule in RULES:
        alerts.extend(rule(events))
    alerts.sort(key=lambda a: a.time)      # stable: keeps rule order for equal times

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# time | ip | user | severity | rule | details\n")
        for a in alerts:
            f.write(a.line() + "\n")
    return events, alerts


def main():
    ap = argparse.ArgumentParser(description="Detect attacks in the app log")
    ap.add_argument("--log", default="security.log")
    ap.add_argument("--out", default="alerts.log")
    ap.add_argument("--since", help='only analyse lines at/after "YYYY-MM-DD HH:MM:SS"')
    args = ap.parse_args()
    since = datetime.strptime(args.since, TIME_FMT) if args.since else None

    events, alerts = run(args.log, args.out, since)

    print(f"Parsed {len(events)} security events from {args.log}")
    for a in alerts:
        print("  " + a.line())
    counts = {s: sum(a.severity == s for a in alerts) for s in SEVERITY_ORDER}
    print(f"\n{len(alerts)} alert(s)  ->  LOW={counts[LOW]}  MEDIUM={counts[MEDIUM]}  "
          f"HIGH={counts[HIGH]}   (written to {args.out})")


if __name__ == "__main__":
    main()
