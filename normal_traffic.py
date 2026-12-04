"""
normal_traffic.py  —  Normal (benign) employee traffic simulation
Course: Data Privacy (CSCN26H)

Simulates ordinary employees using the Employee Management System:
valid logins, the same page/API visits the real web UI makes, realistic
pauses, then logout. Used as the "baseline": running detect.py after this
script should produce ZERO alerts (no false positives).

Each kind of normal behaviour is one function in BEHAVIOURS below.
Teammates add their own normal behaviours there:
  - Habiba : normal logins with typos (1 wrong password, then the right one)
  - Youssef: normal admin edits (admin updates a record legitimately)

Usage:
    python normal_traffic.py                 # 2 rounds, realistic pauses (1-4 s)
    python normal_traffic.py --rounds 5
    python normal_traffic.py --fast          # short pauses, for quick testing
"""
import argparse
import random
import sys
import time

import requests

BASE = "http://127.0.0.1:5000"

# Valid employee accounts (seeded by app.py)
EMPLOYEES = {
    "yahia":   "yahia123",
    "mostafa": "mostafa123",
    "youssef": "youssef123",
    "alyaa":   "alyaa123",
    "habiba":  "habiba123",
}
ADMIN = ("admin", "admin123")

# What the web UI loads after login (see static/js/app.js)
DASHBOARD_CALLS = ["/api/me", "/api/departments", "/api/employees",
                   "/api/projects", "/api/dependents"]
# Pages an employee may click on afterwards (all read-only and allowed)
BROWSE_CALLS = ["/api/employees", "/api/departments", "/api/projects", "/api/dependents"]

PAUSE = (1.0, 4.0)   # seconds between clicks; overridden by --fast


# ── helpers ────────────────────────────────────────────────────────────────────

def pause():
    time.sleep(random.uniform(*PAUSE))


def get(s, path):
    r = s.get(f"{BASE}{path}", allow_redirects=False)
    print(f"      GET {path:<30} -> {r.status_code}")
    return r


def login(s, user, password):
    r = s.post(f"{BASE}/login", data={"username": user, "password": password},
               allow_redirects=False)
    ok = r.status_code == 302
    print(f"    login '{user}' -> {'OK' if ok else 'FAILED (' + str(r.status_code) + ')'}")
    return ok


def open_dashboard(s):
    get(s, "/")
    for path in DASHBOARD_CALLS:
        get(s, path)


def logout(s):
    s.get(f"{BASE}/logout", allow_redirects=False)


# ── normal behaviours (one function each) ─────────────────────────────────────

def employee_browsing():
    """An employee logs in correctly, opens the dashboard, clicks around, logs out."""
    user = random.choice(list(EMPLOYEES))
    print(f"  [employee_browsing] {user}")
    s = requests.Session()
    if not login(s, user, EMPLOYEES[user]):
        return
    pause()
    open_dashboard(s)
    for _ in range(random.randint(2, 4)):
        pause()
        get(s, random.choice(BROWSE_CALLS))
    pause()
    logout(s)


def admin_viewing():
    """The admin logs in and views data, including the confidential pages (allowed)."""
    print("  [admin_viewing] admin")
    s = requests.Session()
    if not login(s, *ADMIN):
        return
    pause()
    open_dashboard(s)
    pause()
    get(s, "/api/employees/confidential")
    pause()
    get(s, "/api/dependents/confidential")
    pause()
    logout(s)


def normal_login_with_typo():
    """A real user mistypes their password once (sometimes twice), then logs in.

    This is BENIGN: it produces 1-2 LOGIN_FAILED events followed by a
    LOGIN_SUCCESS from the same user/IP. It stays well below the brute-force
    threshold, so the detector should NOT flag it (no false positive).
    """
    user = random.choice(list(EMPLOYEES))
    real = EMPLOYEES[user]
    typos = random.randint(1, 2)                 # one or two honest mistakes
    print(f"  [normal_login_with_typo] {user} ({typos} typo(s) then correct)")
    s = requests.Session()
    for _ in range(typos):
        wrong = real[:-1] + random.choice("xyz0129")   # a near-miss of the real password
        login(s, user, wrong)
        pause()
    if not login(s, user, real):                 # the correct password
        return
    pause()
    open_dashboard(s)
    pause()
    logout(s)



def normal_admin_edit():
    """The admin opens a record and clicks Save with no real change (Youssef).

    This is ordinary admin activity: it writes ONE record back with the same
    values (a DATA_MODIFIED event). It stays well under the data-tampering
    threshold (3 changes in 60s), so the baseline keeps 0 alerts.
    """
    print("  [normal_admin_edit] admin")
    s = requests.Session()
    if not login(s, *ADMIN):
        return
    pause()
    r = get(s, "/api/employees")
    try:
        employees = r.json()
    except ValueError:
        logout(s)
        return
    if not employees:
        logout(s)
        return
    emp = random.choice(employees)
    payload = {
        "first_name": emp.get("first_name"),
        "last_name":  emp.get("last_name"),
        "email":      emp.get("email"),
        "phone":      emp.get("phone"),
        "salary":     emp.get("salary"),
        "department_id": (emp.get("department") or {}).get("id"),
    }
    pause()
    rr = s.put(f"{BASE}/api/employees/{emp['id']}", json=payload, allow_redirects=False)
    print(f"      PUT /api/employees/{emp['id'][:8]}...        -> {rr.status_code}")
    pause()
    logout(s)


# (function, weight): higher weight = happens more often
BEHAVIOURS = [
    (employee_browsing, 4),
    (admin_viewing,     1),
    (normal_admin_edit, 1),          # Youssef
    (normal_login_with_typo, 1),     # Habiba
]


def main():
    global PAUSE
    ap = argparse.ArgumentParser(description="Normal employee traffic simulation")
    ap.add_argument("--rounds", type=int, default=2,
                    help="each round runs every behaviour once, then a few random extra ones")
    ap.add_argument("--fast", action="store_true", help="short pauses (0.1-0.3 s)")
    args = ap.parse_args()
    if args.fast:
        PAUSE = (0.1, 0.3)

    try:
        requests.get(f"{BASE}/login", timeout=3)
    except requests.ConnectionError:
        print(f"[!] Cannot reach {BASE}. Start the app first: python app.py")
        sys.exit(1)

    print("=" * 60)
    print("  NORMAL TRAFFIC SIMULATION")
    print("=" * 60)
    funcs = [f for f, _ in BEHAVIOURS]
    weights = [w for _, w in BEHAVIOURS]
    for rnd in range(1, args.rounds + 1):
        print(f"\nRound {rnd}/{args.rounds}")
        plan = funcs + random.choices(funcs, weights=weights, k=2)
        random.shuffle(plan)
        for behaviour in plan:
            behaviour()
    print("\nDone. Run 'python detect.py' - normal traffic should give 0 alerts.")


if __name__ == "__main__":
    main()
