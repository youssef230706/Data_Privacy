"""
unauthorized_access.py  —  Unauthorized access attack simulation
Course: Data Privacy (CSCN26H)  —  breach simulation component (Alyaa)

Simulates an attacker who requests protected pages/data WITHOUT permission:
  Phase 1: no login at all   -> probes the API directly        (expect 401)
  Phase 2: logged in as a normal employee -> requests admin-only
           confidential records                              (expect 403)

Target: our OWN Employee Management System running locally with fake data.
Run only against http://127.0.0.1:5000 inside the lab.

Usage:
    python unauthorized_access.py
    python unauthorized_access.py --phase 2          # only the logged-in employee attack
    python unauthorized_access.py --user alyaa --password alyaa123 --repeat 3 --delay 0.3
"""
import argparse
import sys
import time

import requests

BASE = "http://127.0.0.1:5000"

# Phase 1: protected API endpoints probed with no session at all
ANON_TARGETS = [
    "/api/employees",
    "/api/dependents",
    "/api/employees/confidential",
    "/api/dependents/confidential",
    "/api/projects",
]

# Phase 2: admin-only endpoints requested by a logged-in employee
ADMIN_ONLY_TARGETS = [
    "/api/employees/confidential",
    "/api/dependents/confidential",
]


def outcome(r):
    try:
        body = r.json()
    except ValueError:
        body = {}
    if body.get("status") == "LOCKED":
        return "LOCKED"
    if r.status_code == 200:
        return "ALLOWED"
    if r.status_code in (401, 403):
        return "DENIED"
    return f"HTTP {r.status_code}"


def probe(session, path, stats, delay):
    r = session.get(f"{BASE}{path}", allow_redirects=False)
    result = outcome(r)
    stats[result] = stats.get(result, 0) + 1
    print(f"    GET {path:<32} -> {r.status_code}  {result}")
    time.sleep(delay)


def phase_anonymous(stats, delay):
    print("\n[Phase 1] No login: requesting protected API data directly")
    s = requests.Session()
    for path in ANON_TARGETS:
        probe(s, path, stats, delay)


def phase_employee(user, password, repeat, stats, delay):
    print(f"\n[Phase 2] Logged in as employee '{user}': requesting admin-only data")
    s = requests.Session()
    r = s.post(f"{BASE}/login", data={"username": user, "password": password},
               allow_redirects=False)
    if r.status_code != 302:
        locked = "locked" in r.text.lower()
        print(f"    [!] Login refused ({r.status_code})"
              + (" - account/IP is LOCKED by hardening" if locked else ""))
        stats["LOCKED" if locked else "LOGIN_FAILED"] = stats.get("LOCKED" if locked else "LOGIN_FAILED", 0) + 1
        return
    print(f"    [+] Logged in as '{user}'")
    for _ in range(repeat):
        for path in ADMIN_ONLY_TARGETS:
            probe(s, path, stats, delay)


def main():
    ap = argparse.ArgumentParser(description="Unauthorized access attack simulation")
    ap.add_argument("--user", default="alyaa")
    ap.add_argument("--password", default="alyaa123")
    ap.add_argument("--repeat", type=int, default=3,
                    help="how many rounds of admin-only requests in phase 2")
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between requests")
    ap.add_argument("--phase", choices=["1", "2", "all"], default="all",
                    help="1 = no-login probes, 2 = employee requests admin data, all = both")
    args = ap.parse_args()

    print("=" * 64)
    print("  UNAUTHORIZED ACCESS ATTACK SIMULATION")
    print(f"  Target : {BASE}")
    print("=" * 64)

    try:
        requests.get(f"{BASE}/login", timeout=3)
    except requests.ConnectionError:
        print(f"[!] Cannot reach {BASE}. Start the app first: python app.py")
        sys.exit(1)

    stats = {}
    if args.phase in ("1", "all"):
        phase_anonymous(stats, args.delay)
    if args.phase in ("2", "all"):
        phase_employee(args.user, args.password, args.repeat, stats, args.delay)

    print("\n" + "-" * 64)
    print("  RESULT")
    for k in ("ALLOWED", "DENIED", "LOCKED", "LOGIN_FAILED"):
        if stats.get(k):
            print(f"    {k:<13}: {stats[k]}")
    print("-" * 64)
    if stats.get("ALLOWED"):
        print("  ATTACK SUCCEEDED: protected data was returned. [X]")
    elif stats.get("LOCKED"):
        print("  ATTACK STOPPED: denied, then the IP/account was auto-locked (HARDENING=on). [OK]")
    else:
        print("  ATTACK DENIED: every request was refused, but the attacker could keep trying. [OK]")
    print("  Run 'python detect.py' to see the alerts.")
    print("=" * 64)


if __name__ == "__main__":
    main()
