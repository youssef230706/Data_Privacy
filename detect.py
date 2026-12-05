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
    python detect.py --watch                          # real-time: print new alerts live
    python detect.py --watch --all                    # ...also report alerts already in the log
"""
import argparse
import os
import queue
import re
import smtplib
import sys
import threading
import time
from collections import Counter, defaultdict, deque
from email.message import EmailMessage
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

def parse_line(raw):
    """One log line -> Event, or None for lines that are not security events."""
    m = LINE_RE.match(raw.rstrip("\n"))
    if not m:
        return None                           # werkzeug request lines, startup text, ...
    t = datetime.strptime(m["time"], TIME_FMT) + timedelta(milliseconds=int(m["ms"]))
    fields = {}
    for part in m["rest"].split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k.strip()] = v.strip()
    return Event(t, m["level"], m["event"], fields)


def parse_log(path, since=None):
    events = []
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print(f"[!] Log file not found: {path}")
        return events
    with f:
        for raw in f:
            e = parse_line(raw)
            if e is None:
                continue
            if since and e.time < since:
                continue
            events.append(e)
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


# Password spraying (Habiba) — one IP, MANY accounts
# This catches what rule_brute_force misses: instead of hammering one account,
# the attacker tries one or two common passwords against lots of accounts, so no
# single account reaches 5 failures. We look at the IP instead of the account.
SPRAY_WINDOW = timedelta(minutes=5)
SPRAY_ACCOUNTS = 3          # distinct accounts attacked from one IP


def rule_brute_force_spray(events):
    """Credential spraying: one IP fails logins across several accounts.

    - failed logins for 3+ different accounts from the same IP in 5 min -> MEDIUM
      (one MEDIUM per IP burst; more accounts in the same burst are folded in)

    A normal shared machine (e.g. one office PC, one 127.0.0.1 in our lab) might
    see two people mistype, so the line is drawn at three different accounts.
    """
    alerts = []
    recent = defaultdict(deque)     # ip -> deque of (time, user) failed logins in the window
    flagged = set()                 # ips already reported for the current burst

    for e in events:
        is_fail = e.name == "LOGIN_FAILED"
        is_blocked = (e.name == "ACCESS_BLOCKED_LOCKED"
                      and e.fields.get("endpoint") == "/login"
                      and e.fields.get("method") == "POST")
        is_success = e.name == "LOGIN_SUCCESS"
        if not (is_fail or is_blocked or is_success):
            continue

        q = recent[e.ip]
        # a user who logs in successfully was a real user mistyping, not a sprayed
        # account - drop their failures so honest typos never look like spraying
        if is_success:
            filtered = deque((t, u) for t, u in q if u != e.user)
            recent[e.ip] = filtered
            if not filtered:
                flagged.discard(e.ip)
            continue

        q.append((e.time, e.user))
        while q and e.time - q[0][0] > SPRAY_WINDOW:
            q.popleft()
        accounts = {u for _, u in q}

        if not accounts:
            flagged.discard(e.ip)
        elif len(accounts) >= SPRAY_ACCOUNTS and e.ip not in flagged:
            flagged.add(e.ip)
            alerts.append(Alert(e.time, e.ip, e.user, MEDIUM, "brute_force_spray",
                                f"failed logins for {len(accounts)} different accounts "
                                f"from one IP within 5 min - possible password spraying"))
    return alerts


# Slow brute force (Habiba) — one account, guesses spread out to dodge the 5-in-60s rule
SLOW_WINDOW = timedelta(hours=1)
SLOW_THRESHOLD = 10         # failures for one account from one IP in an hour


def rule_brute_force_slow(events):
    """Low-and-slow guessing: enough failures to be an attack, but spread over an
    hour so no 60-second window ever reaches 5.

    - 10+ failed logins for the same IP/account in 1 hour -> MEDIUM
      (one MEDIUM per hour-long burst)

    A forgetful user does not fail ten times in an hour, so this stays quiet on
    the normal-traffic baseline.
    """
    alerts = []
    recent = defaultdict(deque)     # (ip, user) -> failed-login times in the hour window
    flagged = set()

    for e in events:
        is_fail = e.name == "LOGIN_FAILED"
        is_blocked = (e.name == "ACCESS_BLOCKED_LOCKED"
                      and e.fields.get("endpoint") == "/login"
                      and e.fields.get("method") == "POST")
        is_success = e.name == "LOGIN_SUCCESS"
        if not (is_fail or is_blocked or is_success):
            continue

        key = (e.ip, e.user)
        if is_success:
            recent[key].clear()     # legit user got in: not a slow attack
            flagged.discard(key)
            continue

        q = recent[key]
        q.append(e.time)
        while q and e.time - q[0] > SLOW_WINDOW:
            q.popleft()

        if not q:
            flagged.discard(key)
        elif len(q) >= SLOW_THRESHOLD and key not in flagged:
            flagged.add(key)
            alerts.append(Alert(e.time, e.ip, e.user, MEDIUM, "brute_force_slow",
                                f"{len(q)} failed logins for one account in 1 hour "
                                f"- possible slow brute force"))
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
    rule_brute_force,           # Habiba
    rule_brute_force_spray,     # Habiba
    rule_brute_force_slow,      # Habiba
    rule_data_tampering,        # Youssef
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


# ── Real-time mode: python detect.py --watch (Alyaa) ───────────────────────────
# Follows the log like `tail -f`. Every time new lines arrive, ALL rules above are
# re-run over every event seen so far (so burst/threshold logic works exactly as
# in the one-time run) and only alerts that were not reported before are printed,
# colour-coded, appended to alerts.log and (optionally) e-mailed.

COLOURS = {LOW: "\033[96m", MEDIUM: "\033[93m", HIGH: "\033[1;91m"}   # cyan / yellow / bold red
RESET = "\033[0m"
ALERTS_HEADER = "# time | ip | user | severity | rule | details\n"


def _env_on(name, default="off"):
    return os.environ.get(name, default).strip().lower() in ("on", "1", "true", "yes")


class EmailNotifier:
    """Optional e-mail for MEDIUM/HIGH alerts. OFF unless ALERT_EMAIL_ENABLED=on.

    Sends from a background thread, so a slow or broken SMTP server never
    blocks or crashes the watcher: errors are printed as warnings only.
    """

    def __init__(self):
        self.enabled = _env_on("ALERT_EMAIL_ENABLED")
        self.host = os.environ.get("ALERT_EMAIL_HOST", "").strip()
        self.port = int(os.environ.get("ALERT_EMAIL_PORT", "587") or 587)
        self.use_tls = _env_on("ALERT_EMAIL_USE_TLS", "on")
        self.user = os.environ.get("ALERT_EMAIL_USER", "").strip()
        self.password = os.environ.get("ALERT_EMAIL_PASSWORD", "")
        self.sender = os.environ.get("ALERT_EMAIL_FROM", "").strip() or self.user
        self.to = [a.strip() for a in os.environ.get("ALERT_EMAIL_TO", "").split(",") if a.strip()]
        level = os.environ.get("ALERT_EMAIL_MIN_SEVERITY", MEDIUM).strip().upper()
        self.min_level = SEVERITY_ORDER.get(level, SEVERITY_ORDER[MEDIUM])
        self.min_level = max(self.min_level, SEVERITY_ORDER[MEDIUM])   # only MEDIUM / HIGH
        self.queue = queue.Queue()
        self.thread = None
        if self.enabled and not (self.host and self.sender and self.to):
            print("[!] ALERT_EMAIL_ENABLED=on but ALERT_EMAIL_HOST / _FROM / _TO are not all set "
                  "- e-mail notifications disabled.")
            self.enabled = False
        if self.enabled:
            self.thread = threading.Thread(target=self._worker, daemon=True)
            self.thread.start()

    def describe(self):
        if not self.enabled:
            return "off"
        lvl = [s for s, n in SEVERITY_ORDER.items() if n == self.min_level][0]
        return f"on ({lvl}+ -> {', '.join(self.to)} via {self.host}:{self.port})"

    def notify(self, alert):
        if self.enabled and SEVERITY_ORDER[alert.severity] >= self.min_level:
            self.queue.put(alert)

    def _worker(self):
        while True:
            alert = self.queue.get()
            if alert is None:
                return
            try:
                msg = EmailMessage()
                msg["Subject"] = f"[{alert.severity}] Security alert: {alert.rule} ({alert.user} @ {alert.ip})"
                msg["From"] = self.sender
                msg["To"] = ", ".join(self.to)
                msg.set_content("A security alert was raised by detect.py --watch:\n\n"
                                f"  time     : {alert.time.strftime(TIME_FMT)}\n"
                                f"  severity : {alert.severity}\n"
                                f"  rule     : {alert.rule}\n"
                                f"  user     : {alert.user}\n"
                                f"  ip       : {alert.ip}\n"
                                f"  details  : {alert.details}\n")
                with smtplib.SMTP(self.host, self.port, timeout=15) as s:
                    if self.use_tls:
                        s.starttls()
                    if self.user:
                        s.login(self.user, self.password)
                    s.send_message(msg)
                print(f"    [mail] sent {alert.severity} alert to {', '.join(self.to)}", flush=True)
            except Exception as exc:                     # never crash the watcher
                print(f"    [mail] could not send e-mail: {exc}", flush=True)

    def close(self, timeout=10):
        if self.thread:
            self.queue.put(None)
            self.thread.join(timeout)


def _use_colour(no_colour):
    if no_colour or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")          # turns on ANSI colour support in the Windows console
    return True


def _alerts_file_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return Counter(l.rstrip("\n") for l in f if l.strip() and not l.startswith("#"))
    except FileNotFoundError:
        return Counter()


def _append_alert(path, alert):
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", encoding="utf-8") as f:
        if new:
            f.write(ALERTS_HEADER)
        f.write(alert.line() + "\n")


def watch(log_path, out_path, interval=1.0, show_existing=False, no_colour=False):
    try:
        from dotenv import load_dotenv          # ALERT_EMAIL_* settings
        load_dotenv()
    except ImportError:
        pass
    colour = _use_colour(no_colour)
    mailer = EmailNotifier()

    print("=" * 70)
    print(f"  LIVE DETECTION  -  watching {log_path}   (Ctrl+C to stop)")
    print(f"  alerts are appended to {out_path}   |   e-mail: {mailer.describe()}")
    print("=" * 70, flush=True)

    events = []                 # every security event seen so far
    reported = Counter()        # alert lines already handled (multiset: no duplicates)
    in_file = _alerts_file_lines(out_path)   # already in alerts.log -> don't append twice
    offset, partial = 0, b""
    # lines already in the log when we start are history, not "new": they are
    # analysed silently (so later alerts know the context) unless --all is given
    silent = os.path.exists(log_path) and not show_existing
    waiting_msg = False
    total_new = 0

    try:
        while True:
            if not os.path.exists(log_path):
                if not waiting_msg:
                    print(f"[i] {log_path} does not exist yet - waiting for it...", flush=True)
                    waiting_msg = True
                if offset:                       # log was deleted: start over when it returns
                    events, reported, offset, partial = [], Counter(), 0, b""
                silent = False
                time.sleep(interval)
                continue
            if waiting_msg:
                print(f"[i] {log_path} found - watching.", flush=True)
                waiting_msg = False

            size = os.path.getsize(log_path)
            if size < offset:                    # truncated / replaced: start over
                print(f"[i] {log_path} was truncated or replaced - starting over.", flush=True)
                events, reported, offset, partial = [], Counter(), 0, b""
                silent = False

            if size > offset:
                with open(log_path, "rb") as f:
                    f.seek(offset)
                    chunk = f.read(size - offset)
                offset += len(chunk)
                lines = (partial + chunk).split(b"\n")
                partial = lines.pop()            # unfinished last line: wait for the rest
                new_events = [e for e in (parse_line(l.decode("utf-8", errors="replace").rstrip("\r"))
                                          for l in lines) if e is not None]
                if new_events:
                    events.extend(new_events)
                    events.sort(key=lambda e: e.time)
                    alerts = []
                    for rule in RULES:
                        alerts.extend(rule(events))
                    alerts.sort(key=lambda a: a.time)

                    left = Counter(reported)
                    fresh = []
                    for a in alerts:
                        if left[a.line()] > 0:
                            left[a.line()] -= 1
                        else:
                            fresh.append(a)
                    reported = Counter(a.line() for a in alerts)

                    if silent:
                        print(f"[i] {len(events)} existing event(s) / {len(alerts)} existing alert(s) "
                              f"already in the log - showing only NEW alerts from now on.", flush=True)
                    else:
                        for a in fresh:
                            total_new += 1
                            text = f"[ALERT] {a.line()}"
                            print(f"{COLOURS[a.severity]}{text}{RESET}" if colour else text, flush=True)
                            if in_file[a.line()] > 0:
                                in_file[a.line()] -= 1      # detect.py already wrote this one
                            else:
                                _append_alert(out_path, a)
                            mailer.notify(a)
            silent = False
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\nStopped watching. {total_new} new alert(s) this session (saved in {out_path}).")
    finally:
        mailer.close()


def main():
    ap = argparse.ArgumentParser(description="Detect attacks in the app log")
    ap.add_argument("--log", default="security.log")
    ap.add_argument("--out", default="alerts.log")
    ap.add_argument("--since", help='only analyse lines at/after "YYYY-MM-DD HH:MM:SS"')
    ap.add_argument("--watch", action="store_true",
                    help="real-time mode: follow the log and print new alerts as they happen")
    ap.add_argument("--all", action="store_true",
                    help="with --watch: also report alerts for lines already in the log")
    ap.add_argument("--interval", type=float, default=1.0, help="with --watch: seconds between checks")
    ap.add_argument("--no-color", action="store_true", help="with --watch: plain text output")
    args = ap.parse_args()

    if args.watch:
        watch(args.log, args.out, args.interval, args.all, args.no_color)
        return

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
