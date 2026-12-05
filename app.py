"""
Developer: Shubham
File: app.py
Purpose: Flask backend for Employee Management System
Last updated: May 2026
TODO: Add user authentication, API docs, and more tests
"""
# ── DB helpers ─────────────────────────────────────────────────────────────────

# NOTE: All SQL queries are written and tested by Shubham (DBMS Lab, 2026)
# ── Bootstrap schema + seed ────────────────────────────────────────────────────

# If you want to reset the DB, delete instance/company.db and restart the app.
# ── Page ───────────────────────────────────────────────────────────────────────

# Main page route. Renders the custom index.html template.
# ── Departments API ────────────────────────────────────────────────────────────

# All department-related endpoints below are written by Shubham.
# ── Employees API ──────────────────────────────────────────────────────────────

# All employee-related endpoints below are written by Shubham.
# ── Projects API ───────────────────────────────────────────────────────────────

# All project-related endpoints below are written by Shubham.
# ── Dependents API ─────────────────────────────────────────────────────────────

# All dependents-related endpoints below are written by Shubham.

import sqlite3
import logging
import uuid
import os
import time
import threading
from collections import defaultdict, deque
from dotenv import load_dotenv


from datetime import date, timedelta
from flask import Flask, render_template, request, jsonify, g, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from log_chain import ChainedFileHandler
load_dotenv()
# Same file, same line format as before. ChainedFileHandler (Alyaa) also appends
# an HMAC-SHA256 hash-chain entry per line to security.chain (see verify_logs.py).
logging.basicConfig(
    handlers=[ChainedFileHandler(os.environ.get('LOG_FILE', 'security.log'))],
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
app = Flask(__name__)
app.secret_key = os.environ['SECRET_KEY']
DATABASE = 'instance/company.db'

# Session timeout (Youssef): the login cookie expires after this many minutes of
# inactivity. SESSION_REFRESH_EACH_REQUEST (default True) makes it a sliding/idle
# timeout, so activity keeps the session alive.
SESSION_TIMEOUT_MIN = int(os.environ.get('SESSION_TIMEOUT_MINUTES', '15'))
app.permanent_session_lifetime = timedelta(minutes=SESSION_TIMEOUT_MIN)


# ── DB helpers ─────────────────────────────────────────────────────────────────

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    return db


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rv = cur.fetchall()
    return (rv[0] if rv else None) if one else rv


def mutate(sql, args=()):
    db = get_db()
    db.execute(sql, args)
    db.commit()


def row2dict(row):
    return dict(row) if row else None


# ── Bootstrap schema + seed ────────────────────────────────────────────────────

def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS departments (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            budget      REAL NOT NULL DEFAULT 0,
            created_at  TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS employees (
            id              TEXT PRIMARY KEY,
            first_name      TEXT NOT NULL,
            last_name       TEXT NOT NULL,
            email           TEXT UNIQUE NOT NULL,
            phone           TEXT NOT NULL DEFAULT '',
            salary          REAL NOT NULL DEFAULT 0,
            department_id   TEXT REFERENCES departments(id) ON DELETE SET NULL,
            created_at      TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS projects (
            id              TEXT PRIMARY KEY,
            name            TEXT NOT NULL,
            budget          REAL NOT NULL DEFAULT 0,
            status          TEXT NOT NULL DEFAULT 'active',
            department_id   TEXT REFERENCES departments(id) ON DELETE SET NULL,
            start_date      TEXT NOT NULL,
            end_date        TEXT,
            created_at      TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS dependents (
            id              TEXT PRIMARY KEY,
            employee_id     TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
            name            TEXT NOT NULL,
            relationship    TEXT NOT NULL,
            date_of_birth   TEXT NOT NULL,
            created_at      TEXT DEFAULT (datetime('now'))
        );

        -- login accounts: role is 'admin' or 'employee'
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT UNIQUE NOT NULL,
            password_hash   TEXT NOT NULL,
            role            TEXT NOT NULL CHECK (role IN ('admin', 'employee')),
            employee_id     TEXT REFERENCES employees(id) ON DELETE SET NULL
        );
    """)

    # seed only when tables are empty
    count = db.execute("SELECT COUNT(*) FROM departments").fetchone()[0]
    if count == 0:
        d = {
            'finance': str(uuid.uuid4()),
            'it':      str(uuid.uuid4()),
            'eng':     str(uuid.uuid4()),
            'hr':      str(uuid.uuid4()),
            'mkt':     str(uuid.uuid4()),
            'ops':     str(uuid.uuid4()),
        }
        db.executemany(
            "INSERT INTO departments (id,name,budget) VALUES (?,?,?)",
            [
                (d['finance'], 'Finance',                1200000),
                (d['it'],      'Information Technology', 1500000),
                (d['eng'],     'Engineering',            1800000),
                (d['hr'],      'Human Resources',         900000),
                (d['mkt'],     'Marketing',               750000),
                (d['ops'],     'Operations',             1100000),
            ]
        )

        e = {k: str(uuid.uuid4()) for k in
             ['e1','e2','e3','e4','e5']}
        db.executemany(
            "INSERT INTO employees (id,first_name,last_name,email,phone,salary,department_id) VALUES (?,?,?,?,?,?,?)",
            [
                (e['e1'],'Yahia',  'Hesham',  'Yahia@email.com',  '9875525252', 92000, d['finance']),
                (e['e2'],'Mostafa',  'Mohamed',  'Mostafa@email.com',  '7654321098', 68000, d['mkt']),
                (e['e3'],'Youssef',  'Mamdouh',  'Youssef@email.com',  '6543210987', 55000, d['mkt']),
                (e['e4'],'Alyaa',  'Adel', 'Alyaa@email.com',  '8087468976', 80250, d['eng']),
                (e['e5'],'Habiba',  'ElMallah', 'Habiba@email.com',  '8087455224', 75000, d['it']),
            ]
        )

        today = date.today().isoformat()
        db.executemany(
            "INSERT INTO projects (id,name,budget,status,department_id,start_date,end_date) VALUES (?,?,?,?,?,?,?)",
            [
                (str(uuid.uuid4()), 'Employee Portal Dev',       320000, 'active',    d['it'],      '2024-01-15', None),
                (str(uuid.uuid4()), 'Employee Portal Ops',       180000, 'active',    d['ops'],     '2024-02-01', None),
                (str(uuid.uuid4()), 'Financial Analytics',       450000, 'active',    d['finance'], '2024-01-10', None),
                (str(uuid.uuid4()), 'Financial Systems Upgrade', 620000, 'completed', d['finance'], '2023-06-01', '2024-03-31'),
                (str(uuid.uuid4()), 'CRM Redesign',              290000, 'active',    d['mkt'],     '2024-03-01', None),
                (str(uuid.uuid4()), 'Digital Marketing Campaign',175000, 'active',    d['mkt'],     '2024-02-15', None),
                (str(uuid.uuid4()), 'Infrastructure Overhaul',   780000, 'on_hold',   d['eng'],     '2024-01-20', None),
                (str(uuid.uuid4()), 'HR Onboarding System',      210000, 'active',    d['hr'],      '2024-04-01', None),
                (str(uuid.uuid4()), 'Supply Chain Optimization', 540000, 'active',    d['ops'],     '2024-03-15', None),
            ]
        )

        db.executemany(
            "INSERT INTO dependents (id,employee_id,name,relationship,date_of_birth) VALUES (?,?,?,?,?)",
            [
                (str(uuid.uuid4()), e['e1'], 'Meena Patel',   'Spouse', '1990-05-12'),
                (str(uuid.uuid4()), e['e1'], 'Aryan Patel',   'Child',  '2015-08-22'),
                (str(uuid.uuid4()), e['e2'], 'Sunita Mehta',  'Spouse', '1993-11-30'),
                (str(uuid.uuid4()), e['e4'], 'Ramesh Sharma', 'Parent', '1960-03-15'),
                (str(uuid.uuid4()), e['e5'], 'Pooja Sharma',  'Spouse', '1995-07-08'),
                (str(uuid.uuid4()), e['e3'], 'Lakshmi Nair',  'Spouse', '1988-01-25'),
                (str(uuid.uuid4()), e['e4'], 'Kiran Nair',    'Child',  '2018-09-14'),
                (str(uuid.uuid4()), e['e5'], 'Sita Kumar',    'Parent', '1958-12-01'),
            ]
        )

        # one employee login per seeded employee (username / password)
        db.executemany(
            "INSERT INTO users (username,password_hash,role,employee_id) VALUES (?,?,?,?)",
            [
                ('yahia',   generate_password_hash('yahia123'),   'employee', e['e1']),
                ('mostafa', generate_password_hash('mostafa123'), 'employee', e['e2']),
                ('youssef', generate_password_hash('youssef123'), 'employee', e['e3']),
                ('alyaa',   generate_password_hash('alyaa123'),   'employee', e['e4']),
                ('habiba',  generate_password_hash('habiba123'),  'employee', e['e5']),
            ]
        )

    # always make sure an admin account exists (password comes from .env, Youssef)
    if db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0] == 0:
        admin_password = os.environ.get('ADMIN_PASSWORD', 'admin123')
        db.execute("INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                   ('admin', generate_password_hash(admin_password), 'admin'))
    db.commit()
    db.close()


# ── Hardening switch + auto-lockout ────────────────────────────────────────────
# HARDENING=on  -> after LOCKOUT_THRESHOLD denied access attempts within
#                  LOCKOUT_WINDOW_MINUTES, the client IP and the account are
#                  locked for LOCKOUT_MINUTES (every request is refused).
# HARDENING=off -> no lockout; the app behaves exactly as before.
# Locks live in memory, so restarting the app clears them.

HARDENING          = os.environ.get('HARDENING', 'off').strip().lower() in ('on', '1', 'true', 'yes')
LOCKOUT_THRESHOLD  = int(os.environ.get('LOCKOUT_THRESHOLD', '3'))
LOCKOUT_WINDOW_SEC = float(os.environ.get('LOCKOUT_WINDOW_MINUTES', '5')) * 60
LOCKOUT_SEC        = float(os.environ.get('LOCKOUT_MINUTES', '15')) * 60

# Data-tampering hardening (Youssef): cap how many write requests (POST/PUT/DELETE)
# one account/IP may make per window, so a stolen admin session cannot mass-modify
# or mass-delete records. Only enforced when HARDENING=on.
WRITE_RATE_LIMIT      = int(os.environ.get('WRITE_RATE_LIMIT', '3'))
WRITE_RATE_WINDOW_SEC = float(os.environ.get('WRITE_RATE_WINDOW_MINUTES', '1')) * 60

_lock_guard    = threading.Lock()
_denials       = defaultdict(deque)   # key -> timestamps of recent denied attempts
_locked_until  = {}                   # key -> unix time the lock expires
_write_times   = defaultdict(deque)   # key -> timestamps of recent write requests
# keys look like ('ip', '127.0.0.1') or ('user', 'alyaa')


def client_ip():
    return request.remote_addr or 'unknown'


def _lock_keys(ip, user):
    keys = [('ip', ip)]
    if user and user != 'anonymous':
        keys.append(('user', user))
    return keys


def is_locked(ip, user):
    """True if this IP or this account is currently locked (HARDENING only)."""
    if not HARDENING:
        return False
    now = time.time()
    with _lock_guard:
        for key in _lock_keys(ip, user):
            until = _locked_until.get(key)
            if until and until > now:
                return True
            if until:                       # lock expired -> forget it
                _locked_until.pop(key, None)
    return False


def register_denied_attempt(ip, user):
    """Count one denied attempt; lock the IP/account when the threshold is hit.

    Teammates can call this from other places (e.g. failed logins) if their
    hardening rule should also lead to a lockout.
    """
    if not HARDENING:
        return
    now = time.time()
    with _lock_guard:
        for key in _lock_keys(ip, user):
            q = _denials[key]
            q.append(now)
            while q and now - q[0] > LOCKOUT_WINDOW_SEC:
                q.popleft()
            if len(q) >= LOCKOUT_THRESHOLD and _locked_until.get(key, 0) <= now:
                _locked_until[key] = now + LOCKOUT_SEC
                q.clear()
                logging.warning("ACCOUNT_LOCKED | user=%s | ip=%s | locked=%s:%s | minutes=%g",
                                user, ip, key[0], key[1], LOCKOUT_SEC / 60)


def log_write_denied(reason):
    """Log a blocked write attempt (data-tampering protection, Youssef) and,
    under HARDENING, feed the same lockout counter Alyaa uses."""
    user = session.get('username') or 'anonymous'
    ip = client_ip()
    logging.warning(
        "WRITE_DENIED | user=%s | ip=%s | method=%s | endpoint=%s | reason=%s | result=DENIED",
        user, ip, request.method, request.path, reason
    )
    register_denied_attempt(ip, user)


def over_write_rate_limit(ip, user):
    """HARDENING only: record one write and return True if this IP or account has
    gone over WRITE_RATE_LIMIT writes within WRITE_RATE_WINDOW_SEC."""
    if not HARDENING:
        return False
    now = time.time()
    over = False
    with _lock_guard:
        for key in _lock_keys(ip, user):
            q = _write_times[key]
            q.append(now)
            while q and now - q[0] > WRITE_RATE_WINDOW_SEC:
                q.popleft()
            if len(q) > WRITE_RATE_LIMIT:
                over = True
    return over


def log_unauthorized(reason):
    """Log a denied access attempt (always) and feed the lockout counter."""
    user = session.get('username') or 'anonymous'
    ip = client_ip()
    logging.warning(
        "UNAUTHORIZED_ACCESS | user=%s | ip=%s | method=%s | endpoint=%s | reason=%s | result=DENIED",
        user, ip, request.method, request.path, reason
    )
    register_denied_attempt(ip, user)


def locked_response():
    user = session.get('username')
    if request.endpoint == 'login' and request.method == 'POST':
        user = request.form.get('username', '').strip().lower() or user
    logging.warning("ACCESS_BLOCKED_LOCKED | user=%s | ip=%s | method=%s | endpoint=%s | result=BLOCKED",
                    user or 'anonymous', client_ip(), request.method, request.path)
    msg = 'Too many denied access attempts: this account/IP is temporarily locked'
    if request.endpoint == 'login':
        return render_template('login.html', error=msg), 403
    return jsonify({'error': msg, 'status': 'LOCKED'}), 403


# ── Access control (runs before every request) ─────────────────────────────────

@app.before_request
def check_access():
    # css/js files are always served
    if request.endpoint == 'static':
        return None

    # 0) HARDENING: refuse everything from a locked IP / account.
    #    Exception: a logged-in admin may always reach the account-management
    #    endpoints (list locked accounts / unlock). Otherwise an admin sharing a
    #    locked IP with an attacker could never clear the lock.
    if HARDENING:
        user = session.get('username')
        if request.endpoint == 'login' and request.method == 'POST':
            user = request.form.get('username', '').strip().lower()
        admin_managing = (session.get('role') == 'admin'
                          and request.path.startswith('/api/admin/'))
        if not admin_managing and is_locked(client_ip(), user):
            return locked_response()

    # login page is open to everyone
    if request.endpoint == 'login':
        return None

    # 1) must be logged in
    if 'user_id' not in session:
        if request.path.startswith('/api/'):
            log_unauthorized('not_logged_in')
            return jsonify({'error': 'Please log in first'}), 401
        if request.path.startswith('/admin/'):
            # admin pages (alerts dashboard): refuse + log so detection sees it
            log_unauthorized('not_logged_in')
        return redirect(url_for('login'))

    # any logged-in user may change their own password (not a record write)
    if request.endpoint == 'change_password':
        return None

    # 2) only admins may add / edit / delete (POST, PUT, DELETE)
    #    (data-tampering logging + hardening for writes is Youssef's part)
    if request.path.startswith('/api/') and request.method != 'GET':
        if session.get('role') != 'admin':
            log_write_denied('not_admin')
            return jsonify({'error': 'Admins only: employees have read-only access'}), 403
        # the write cap guards record changes; account/admin endpoints are exempt
        is_record_write = not request.path.startswith('/api/admin/')
        if is_record_write and over_write_rate_limit(client_ip(), session.get('username')):
            log_write_denied('rate_limited')
            return jsonify({'error': 'Too many changes too quickly - temporarily throttled',
                            'status': 'RATE_LIMITED'}), 429
    return None


# ── Data-write audit log (Youssef) ─────────────────────────────────────────────
# Every successful change to a record is logged so detect.py can spot tampering:
#   POST   -> DATA_CREATED      PUT -> DATA_MODIFIED      DELETE -> DATA_DELETED
# A write that was refused above is logged separately as WRITE_DENIED.

WRITE_EVENT = {'POST': 'DATA_CREATED', 'PUT': 'DATA_MODIFIED', 'DELETE': 'DATA_DELETED'}


@app.after_request
def log_data_write(response):
    if request.path.startswith('/api/') and request.method in WRITE_EVENT:
        if 200 <= response.status_code < 300:
            parts = request.path.strip('/').split('/')      # ['api','employees','<id>']
            table = parts[1] if len(parts) > 1 else '?'
            record = parts[2] if len(parts) > 2 else '-'
            logging.info("%s | user=%s | ip=%s | method=%s | endpoint=%s | table=%s | record=%s | result=OK",
                         WRITE_EVENT[request.method], session.get('username') or 'anonymous',
                         client_ip(), request.method, request.path, table, record)
    return response


# ── Login / logout ─────────────────────────────────────────────────────────────

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        user = query("SELECT * FROM users WHERE username=?", (username,), one=True)
        if user and check_password_hash(user['password_hash'], request.form.get('password', '')):
            session.clear()
            session.permanent = True        # start the inactivity timeout
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['role']     = user['role']
            logging.info("LOGIN_SUCCESS | user=%s | ip=%s", username, request.remote_addr)
            return redirect(url_for('index'))
        logging.warning("LOGIN_FAILED | user=%s | ip=%s", username, request.remote_addr)
        # Brute-force mitigation (Youssef): count the failed login toward the lockout.
        # With HARDENING=on, LOCKOUT_THRESHOLD failures from one IP/account within
        # the window auto-locks it, so further login attempts are refused.
        register_denied_attempt(client_ip(), username)
        error = 'Wrong username or password'
    return render_template('login.html', error=error, username=request.form.get('username', ''))


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ── Security alerts dashboard (Alyaa) ──────────────────────────────────────────
# Admin-only page that shows alerts.log (written by detect.py / detect.py --watch).
# Everyone else is refused and logged as UNAUTHORIZED_ACCESS. All values are
# rendered by Jinja with autoescaping, so text from the log cannot inject HTML.

ALERTS_FILE = os.environ.get('ALERTS_FILE', 'alerts.log')
SEVERITIES = ('LOW', 'MEDIUM', 'HIGH')


def read_alerts(path=ALERTS_FILE):
    """alerts.log -> list of dicts, newest first. Skips the header and bad lines."""
    rows = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for raw in f:
                raw = raw.strip()
                if not raw or raw.startswith('#'):
                    continue
                parts = [p.strip() for p in raw.split('|', 5)]
                if len(parts) != 6 or parts[3].upper() not in SEVERITIES:
                    continue
                rows.append({'time': parts[0], 'ip': parts[1], 'user': parts[2],
                             'severity': parts[3].upper(), 'rule': parts[4], 'details': parts[5]})
    except FileNotFoundError:
        pass
    rows.reverse()                                       # equal times: newest line first
    rows.sort(key=lambda r: r['time'], reverse=True)     # stable sort keeps that order
    return rows


@app.route('/admin/alerts')
def admin_alerts():
    if session.get('role') != 'admin':
        log_unauthorized('not_admin')
        return render_template('admin_alerts.html', denied=True), 403
    severity = request.args.get('severity', 'ALL').upper()
    if severity not in SEVERITIES:
        severity = 'ALL'
    alerts = read_alerts()
    counts = {s: sum(a['severity'] == s for a in alerts) for s in SEVERITIES}
    shown = alerts if severity == 'ALL' else [a for a in alerts if a['severity'] == severity]
    return render_template('admin_alerts.html', denied=False, alerts=shown, counts=counts,
                           total=len(alerts), severity=severity, severities=SEVERITIES,
                           user=session.get('username'),
                           updated=time.strftime('%Y-%m-%d %H:%M:%S'))


@app.route('/api/me', methods=['GET'])
def me():
    row = query("""
        SELECT u.username, u.role, e.first_name, e.last_name
        FROM users u LEFT JOIN employees e ON e.id = u.employee_id
        WHERE u.id = ?""", (session['user_id'],), one=True)
    name = f"{row['first_name']} {row['last_name']}" if row['first_name'] else row['username'].title()
    return jsonify({'username': row['username'], 'role': row['role'], 'name': name})


# ── Account: password policy, change password, admin unlock (Youssef) ───────────

def password_policy_error(pw):
    """Return an error string if the password is too weak, else None."""
    pw = pw or ''
    if len(pw) < 8:
        return 'Password must be at least 8 characters'
    if not any(c.isalpha() for c in pw):
        return 'Password must contain a letter'
    if not any(c.isdigit() for c in pw):
        return 'Password must contain a number'
    return None


@app.route('/api/change-password', methods=['POST'])
def change_password():
    d = request.json or {}
    current, new = d.get('current', ''), d.get('new', '')
    user = query("SELECT * FROM users WHERE id=?", (session['user_id'],), one=True)
    if not user or not check_password_hash(user['password_hash'], current):
        logging.warning("PASSWORD_CHANGE_FAILED | user=%s | ip=%s | reason=wrong_current",
                        session.get('username'), client_ip())
        return jsonify({'error': 'Current password is incorrect'}), 400
    err = password_policy_error(new)
    if err:
        return jsonify({'error': err}), 400
    mutate("UPDATE users SET password_hash=? WHERE id=?",
           (generate_password_hash(new), session['user_id']))
    logging.info("PASSWORD_CHANGED | user=%s | ip=%s", session.get('username'), client_ip())
    return jsonify({'ok': True})


@app.route('/api/admin/locked', methods=['GET'])
def admin_locked():
    if session.get('role') != 'admin':
        log_unauthorized('not_admin')
        return jsonify({'error': 'Admins only'}), 403
    now = time.time()
    with _lock_guard:
        items = [{'type': k[0], 'value': k[1], 'minutes_left': round((until - now) / 60, 1)}
                 for k, until in _locked_until.items() if until > now]
    return jsonify(items)


@app.route('/api/admin/unlock', methods=['POST'])
def admin_unlock():
    if session.get('role') != 'admin':
        log_write_denied('not_admin')
        return jsonify({'error': 'Admins only'}), 403
    d = request.json or {}
    key = (d.get('type'), d.get('value'))
    with _lock_guard:
        _locked_until.pop(key, None)
        _denials.pop(key, None)
        _write_times.pop(key, None)
    logging.warning("ACCOUNT_UNLOCKED | by=%s | target=%s:%s | ip=%s",
                    session.get('username'), key[0], key[1], client_ip())
    return jsonify({'ok': True})


# ── Audit log viewer (Youssef) ──────────────────────────────────────────────────
# Admin-only, read-only view of the security events the system records. Parses the
# same security.log that detect.py reads, so admins can see logins, data changes,
# denied writes and lockouts without opening the raw file. HTTP access noise from
# Werkzeug is filtered out; only named security events are returned.
AUDIT_EVENTS = {
    'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT', 'PASSWORD_CHANGED',
    'DATA_CREATED', 'DATA_MODIFIED', 'DATA_DELETED',
    'WRITE_DENIED', 'UNAUTHORIZED', 'RATE_LIMITED',
    'ACCOUNT_LOCKED', 'ACCOUNT_UNLOCKED', 'APP_START',
}


@app.route('/api/admin/audit-log', methods=['GET'])
def admin_audit_log():
    if session.get('role') != 'admin':
        log_unauthorized('not_admin')
        return jsonify({'error': 'Admins only'}), 403

    path = os.environ.get('LOG_FILE', 'security.log')
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []

    entries = []
    for line in lines:
        line = line.rstrip('\n')
        # line format: "TIMESTAMP - LEVEL - MESSAGE"
        parts = line.split(' - ', 2)
        if len(parts) < 3:
            continue
        ts, level, msg = parts[0], parts[1], parts[2]
        event = msg.split(' | ', 1)[0].strip()
        if event not in AUDIT_EVENTS:
            continue  # skip Werkzeug HTTP access lines
        fields = {}
        for seg in msg.split(' | ')[1:]:
            if '=' in seg:
                k, v = seg.split('=', 1)
                fields[k.strip()] = v.strip()
        # build a compact "info" string from the remaining fields
        info_keys = [k for k in ('method', 'table', 'record', 'endpoint',
                                 'reason', 'result', 'locked', 'minutes', 'target', 'by')
                     if k in fields]
        info = ' · '.join(f"{k}={fields[k]}" for k in info_keys)
        entries.append({
            'time':  ts,
            'level': level,
            'event': event,
            'user':  fields.get('user', ''),
            'ip':    fields.get('ip', ''),
            'info':  info,
        })

    entries.reverse()          # newest first
    return jsonify(entries[:300])


# ── Page ───────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


# ── Departments API ────────────────────────────────────────────────────────────

@app.route('/api/departments', methods=['GET'])
def get_departments():
    rows = query("SELECT * FROM departments ORDER BY name")
    return jsonify([row2dict(r) for r in rows])


@app.route('/api/departments', methods=['POST'])
def add_department():
    d = request.json
    if not d.get('name'):
        return jsonify({'error': 'Name is required'}), 400
    nid = str(uuid.uuid4())
    mutate("INSERT INTO departments (id,name,budget) VALUES (?,?,?)",
           (nid, d['name'], float(d.get('budget') or 0)))
    return jsonify({'id': nid}), 201


@app.route('/api/departments/<did>', methods=['PUT'])
def update_department(did):
    d = request.json
    mutate("UPDATE departments SET name=?, budget=? WHERE id=?",
           (d['name'], float(d.get('budget') or 0), did))
    return jsonify({'ok': True})


@app.route('/api/departments/<did>', methods=['DELETE'])
def delete_department(did):
    mutate("DELETE FROM departments WHERE id=?", (did,))
    return jsonify({'ok': True})


# ── Employees API ──────────────────────────────────────────────────────────────

@app.route('/api/employees', methods=['GET'])

def get_employees():
    # Identify the employee linked to the logged-in user
    current_user = query(
        "SELECT employee_id FROM users WHERE id = ?",
        (session['user_id'],),
        one=True
    )

    own_employee_id = current_user['employee_id'] if current_user else None
    is_admin = session.get('role') == 'admin'

    rows = query("""
        SELECT e.*, d.name AS dept_name
        FROM employees e
        LEFT JOIN departments d ON d.id = e.department_id
        ORDER BY e.created_at DESC
    """)

    result = []

    for r in rows:
        rec = row2dict(r)

        rec['department'] = {
            'id': rec['department_id'],
            'name': rec['dept_name']
        } if rec['dept_name'] else None

        del rec['dept_name']

        # Do not expose other employees' private information
        if not is_admin and rec['id'] != own_employee_id:
            rec['salary'] = None
            rec['phone'] = None
            rec['email'] = None

        result.append(rec)

    return jsonify(result)


@app.route('/api/employees/confidential', methods=['GET'])
def get_confidential_employees():

    if session.get('role') != 'admin':
        log_unauthorized('not_admin')
        return jsonify({
            'error': 'Access denied: confidential records',
            'status': 'DENIED'
        }), 403

    return get_employees()


@app.route('/api/employees', methods=['POST'])
def add_employee():
    d = request.json
    if not d.get('first_name') or not d.get('last_name') or not d.get('email'):
        return jsonify({'error': 'First name, last name and email are required'}), 400
    nid = str(uuid.uuid4())
    mutate("""INSERT INTO employees (id,first_name,last_name,email,phone,salary,department_id)
              VALUES (?,?,?,?,?,?,?)""",
           (nid, d['first_name'], d['last_name'], d['email'],
            d.get('phone',''), float(d.get('salary') or 0),
            d.get('department_id') or None))
    return jsonify({'id': nid}), 201


@app.route('/api/employees/<eid>', methods=['PUT'])
def update_employee(eid):
    d = request.json
    mutate("""UPDATE employees SET first_name=?,last_name=?,email=?,phone=?,
              salary=?,department_id=? WHERE id=?""",
           (d['first_name'], d['last_name'], d['email'],
            d.get('phone',''), float(d.get('salary') or 0),
            d.get('department_id') or None, eid))
    return jsonify({'ok': True})


@app.route('/api/employees/<eid>', methods=['DELETE'])
def delete_employee(eid):
    mutate("DELETE FROM employees WHERE id=?", (eid,))
    return jsonify({'ok': True})


# ── Projects API ───────────────────────────────────────────────────────────────

@app.route('/api/projects', methods=['GET'])
def get_projects():
    rows = query("""
        SELECT p.*, d.name AS dept_name
        FROM projects p
        LEFT JOIN departments d ON d.id = p.department_id
        ORDER BY p.created_at DESC
    """)
    result = []
    for r in rows:
        rec = row2dict(r)
        rec['department'] = {'id': rec['department_id'], 'name': rec['dept_name']} if rec['dept_name'] else None
        del rec['dept_name']
        result.append(rec)
    return jsonify(result)


@app.route('/api/projects', methods=['POST'])
def add_project():
    d = request.json
    nid = str(uuid.uuid4())
    mutate("""INSERT INTO projects (id,name,budget,status,department_id,start_date,end_date)
              VALUES (?,?,?,?,?,?,?)""",
           (nid, d['name'], float(d.get('budget') or 0), d.get('status','active'),
            d.get('department_id') or None,
            d.get('start_date') or date.today().isoformat(),
            d.get('end_date') or None))
    return jsonify({'id': nid}), 201


@app.route('/api/projects/<pid>', methods=['PUT'])
def update_project(pid):
    d = request.json
    mutate("""UPDATE projects SET name=?,budget=?,status=?,department_id=?,
              start_date=?,end_date=? WHERE id=?""",
           (d['name'], float(d.get('budget') or 0), d.get('status','active'),
            d.get('department_id') or None,
            d.get('start_date') or date.today().isoformat(),
            d.get('end_date') or None, pid))
    return jsonify({'ok': True})


@app.route('/api/projects/<pid>', methods=['DELETE'])
def delete_project(pid):
    mutate("DELETE FROM projects WHERE id=?", (pid,))
    return jsonify({'ok': True})


# ── Dependents API ─────────────────────────────────────────────────────────────

@app.route('/api/dependents', methods=['GET'])

def get_dependents():
    is_admin = session.get('role') == 'admin'

    if is_admin:
        rows = query("""
            SELECT d.*, e.first_name || ' ' || e.last_name AS emp_name
            FROM dependents d
            LEFT JOIN employees e ON e.id = d.employee_id
            ORDER BY d.created_at DESC
        """)
    else:
        rows = query("""
            SELECT d.*, e.first_name || ' ' || e.last_name AS emp_name
            FROM dependents d
            JOIN employees e ON e.id = d.employee_id
            JOIN users u ON u.employee_id = e.id
            WHERE u.id = ?
            ORDER BY d.created_at DESC
        """, (session['user_id'],))

    result = []

    for r in rows:
        rec = row2dict(r)
        rec['emp_name'] = rec.get('emp_name') or 'Unknown'
        result.append(rec)

    return jsonify(result)


@app.route('/api/dependents/confidential', methods=['GET'])
def get_confidential_dependents():
    if session.get('role') != 'admin':
        log_unauthorized('not_admin')
        return jsonify({
            'error': 'Access denied: confidential dependents',
            'status': 'DENIED'
        }), 403

    return get_dependents()


@app.route('/api/dependents', methods=['POST'])
def add_dependent():
    d = request.json
    if not all([d.get('employee_id'), d.get('name'), d.get('relationship'), d.get('date_of_birth')]):
        return jsonify({'error': 'All fields required'}), 400
    nid = str(uuid.uuid4())
    mutate("INSERT INTO dependents (id,employee_id,name,relationship,date_of_birth) VALUES (?,?,?,?,?)",
           (nid, d['employee_id'], d['name'], d['relationship'], d['date_of_birth']))
    return jsonify({'id': nid}), 201


@app.route('/api/dependents/<did>', methods=['PUT'])
def update_dependent(did):
    d = request.json
    mutate("UPDATE dependents SET employee_id=?,name=?,relationship=?,date_of_birth=? WHERE id=?",
           (d['employee_id'], d['name'], d['relationship'], d['date_of_birth'], did))
    return jsonify({'ok': True})


@app.route('/api/dependents/<did>', methods=['DELETE'])
def delete_dependent(did):
    mutate("DELETE FROM dependents WHERE id=?", (did,))
    return jsonify({'ok': True})


if __name__ == '__main__':
    import os
    os.makedirs('instance', exist_ok=True)
    init_db()
    logging.info("APP_START | hardening=%s | lockout_threshold=%d | lockout_minutes=%g",
                 'on' if HARDENING else 'off', LOCKOUT_THRESHOLD, LOCKOUT_SEC / 60)
    print(f" * HARDENING is {'ON' if HARDENING else 'OFF'}")
    app.run(debug=False)
    