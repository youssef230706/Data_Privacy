# Data Privacy Project: Breach Simulation on an Employee Management System

Course project (Data Privacy, CSCN26H). We take a small Flask **Employee Management System** that holds fake employee data, attack it in three ways, detect the attacks in the logs, harden the app and back up the data.

| Part | Owner | Attack script | Detection rule | Hardening |
|------|-------|---------------|----------------|-----------|
| Unauthorized access | Alyaa | `unauthorized_access.py` | `rule_unauthorized_access` in `detect.py` | auto-lock IP/account (HARDENING) |
| Brute force | Habiba | `brute_force.py` | `rule_brute_force` in `detect.py` | lockout after failed logins (HARDENING) |
| Data tampering | Youssef | `data_tamper.py` | `rule_data_tampering` in `detect.py` | write-rate cap + admin password from `.env` (HARDENING) |

Backup & recovery: `backup.py` (Alyaa), `restore.py` (Youssef), `verify_restore.py` (Habiba). Incident response: `INCIDENT_RUNBOOK.md`.

> Only run the attack scripts against **your own local copy** (`http://127.0.0.1:5000`). All data is fake.

---

## Project structure

```
app.py                  Flask app: login, roles, access control, security logging, HARDENING switch
unauthorized_access.py  Attack: requests protected data without permission      (Alyaa)
brute_force.py          Attack: password guessing                                (Habiba)
data_tamper.py          Attack: modifies / deletes employee records              (Youssef)
normal_traffic.py       Normal employee browsing (baseline: should give 0 alerts)
detect.py               Reads security.log, writes alerts.log (LOW / MEDIUM / HIGH); --watch = live alerts
log_chain.py            HMAC-SHA256 hash chain for security.log -> security.chain   (Alyaa)
verify_logs.py          Proves security.log was not edited / deleted / inserted into (Alyaa)
backup.py               Timestamped DB backup + SHA-256 hash, optional schedule (RPO)
restore.py              Verified restore: hash check, keeps tampered DB as evidence
verify_restore.py       Shows the damage, restores, proves every table matches, times it (RTO)
INCIDENT_RUNBOOK.md     One-page incident runbook (roles, comms plan, RTO / RPO)
test_logs/              Sample logs: normal_only.log (0 alerts), with_attacks.log
.env.example            Template for .env (copy it, then edit)
templates/, static/     Web UI (login page + single-page app)
instance/company.db     SQLite database (auto-created, not committed)
security.log            App/security log (not committed)
alerts.log              Output of detect.py (not committed)
backups/                Output of backup.py (not committed)
```

---

## Setup

Requires Python 3.9+.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt

# create your local settings file
copy .env.example .env        # Windows
cp .env.example .env          # macOS / Linux
```

Then edit `.env` and set `SECRET_KEY` to any long random string.

### Settings (`.env`)

| Variable | Default | Meaning |
|----------|---------|---------|
| `SECRET_KEY` | (required) | Flask session secret |
| `HARDENING` | `off` | `on` = auto-lock after repeated denied access; `off` = original behaviour |
| `LOCKOUT_THRESHOLD` | `3` | denied attempts that trigger a lock |
| `LOCKOUT_WINDOW_MINUTES` | `5` | the attempts must happen within this window |
| `LOCKOUT_MINUTES` | `15` | how long the IP/account stays locked |
| `LOG_FILE` | `security.log` | log the app writes and `detect.py` reads |
| `DB_PATH` | `instance/company.db` | database that `backup.py` copies |
| `BACKUP_DIR` | `backups` | where backups go |
| `BACKUP_INTERVAL_MINUTES` | `15` | scheduled backup interval = our **RPO** |

A variable that is already set in the shell overrides `.env`, which is handy for quick before/after demos.

---

## Running the app

```bash
python app.py
```

Open http://127.0.0.1:5000. The database is created and seeded on first run.

| Username | Password | Role |
|----------|----------|------|
| `admin` | `admin123` | admin (full access, can edit) |
| `alyaa`, `habiba`, `youssef`, `yahia`, `mostafa` | `<name>123` | employee (read-only, no confidential data) |

To reset the data, stop the app, delete `instance/company.db` and start it again.

### Access control

- Not logged in: every `/api/...` request gets **401** and is logged.
- Employees can read but cannot `POST/PUT/DELETE` (**403**).
- `/api/employees/confidential` and `/api/dependents/confidential` are admin-only (**403** for employees).

Every denied access is logged with the client IP:

```
2026-12-03 23:35:45,320 - WARNING - UNAUTHORIZED_ACCESS | user=alyaa | ip=127.0.0.1 | method=GET | endpoint=/api/employees/confidential | reason=not_admin | result=DENIED
```

---

## Attacks

Start the app first (`python app.py`), then run the attack in a second terminal.

### Unauthorized access (Alyaa)

```bash
python unauthorized_access.py              # phase 1 + phase 2
python unauthorized_access.py --phase 1    # only: no login, probe the API directly (401)
python unauthorized_access.py --phase 2    # only: logged in as employee, request admin-only data (403)
```

Options: `--user`, `--password`, `--repeat`, `--delay`.

### Brute force (Habiba)

```bash
python brute_force.py [username]
```

### Data tampering (Youssef)

```bash
python data_tamper.py              # as an employee (should be blocked)
python data_tamper.py --as-admin   # with stolen admin credentials (succeeds)
```

---

## Normal traffic

```bash
python normal_traffic.py             # realistic pauses (1-4 s between clicks)
python normal_traffic.py --fast      # short pauses, quick smoke test only (see note below)
python normal_traffic.py --rounds 5
```

This script simulates employees and the admin logging in correctly and browsing the same pages the web UI loads. Running `detect.py` afterwards must give **0 alerts** (no false positives).

Behaviours: employee browsing, admin viewing, normal logins with 1-2 typos (Habiba) and a normal admin edit (Youssef). New ones are functions added to the `BEHAVIOURS` list.

> Use the realistic speed (no `--fast`) for the "0 alerts" baseline. With `--fast`, several normal admin edits can land inside 60 seconds and trigger the data-tampering rule.

---

## Detection: `detect.py`

```bash
python detect.py                                   # reads security.log, writes alerts.log
python detect.py --since "2026-12-03 10:00:00"     # ignore older log lines
python detect.py --log other.log --out other_alerts.log
```

Each alert is one line in `alerts.log`:

```
time | ip | user | severity | rule | details
2026-12-03 23:35:45 | 127.0.0.1 | alyaa | LOW    | unauthorized_access | denied access to /api/employees/confidential (not_admin)
2026-12-03 23:35:45 | 127.0.0.1 | alyaa | MEDIUM | unauthorized_access | 3 denied attempts within 5 min (latest: /api/employees/confidential)
```

Severity: **LOW < MEDIUM < HIGH**.

| Rule | Condition | Severity |
|------|-----------|----------|
| unauthorized_access | 1 denied access attempt | LOW |
| unauthorized_access | 3 or more denied attempts from the same IP + user within 5 minutes (one MEDIUM per burst) | MEDIUM |
| brute_force | 5 or more failed logins for the same account from the same IP within 60 seconds (one MEDIUM per burst; lockout-blocked attempts also count) | MEDIUM |
| brute_force | a successful login for that account/IP right after such a burst (password guessed) | HIGH |
| data_tampering | any blocked write (`WRITE_DENIED`) | MEDIUM |
| data_tampering | 3 or more modifications/deletions from the same IP + user within 60 seconds | HIGH |

Why 5 for brute force: an honest user mistypes 1-2 times (see `normal_traffic.py`), while `brute_force.py` makes about 10 failures in a second. Tested: `test_logs/normal_only.log` gives 0 alerts, `test_logs/with_attacks.log` gives MEDIUM + HIGH.

To add a rule, write `def rule_xxx(events): return [Alert(...), ...]` and add it to `RULES`. Each event has `.time`, `.name` (e.g. `LOGIN_FAILED`), `.ip`, `.user` and `.fields`.

---

## Hardening switch (before/after)

| | `HARDENING=off` (before) | `HARDENING=on` (after) |
|---|---|---|
| Denied request | refused + logged | refused + logged |
| Repeated denials | attacker can keep trying forever | after 3 denials in 5 min the **IP and account are locked** for 15 min |
| While locked | n/a | every request, including login, gets `403 LOCKED` (`ACCESS_BLOCKED_LOCKED` in the log) |

The lock is logged as `ACCOUNT_LOCKED`. Locks are kept in memory, so restarting the app clears them.

Note: in the local demo all traffic comes from `127.0.0.1`, so a locked IP also blocks normal users until you restart the app.

---

## Backups: `backup.py`

```bash
python backup.py                          # one backup now
python backup.py --schedule               # backup now, then every 15 min (Ctrl+C to stop)
python backup.py --schedule --interval 5  # custom interval in minutes
```

Each backup creates `backups/company_YYYYMMDD_HHMMSS.db` plus a `.sha256` file in `sha256sum` format. Check a backup with:

```bash
cd backups && sha256sum -c company_20261203_233621.db.sha256
```

The copy uses SQLite's online backup API, so it is safe while the app is running. The schedule interval is our **RPO** (at most 15 minutes of data can be lost). Change it with `BACKUP_INTERVAL_MINUTES` in `.env` or `--interval`.

---

## Demo: unauthorized access (before/after)

```bash
# BEFORE (no hardening)
set HARDENING=off & python app.py           # terminal 1 (Windows cmd; PowerShell: $env:HARDENING="off"; python app.py)
python normal_traffic.py                    # terminal 2 (realistic speed)
python detect.py                            #   -> 0 alerts
python unauthorized_access.py               #   -> 11 DENIED, attacker never stopped
python detect.py                            #   -> LOW + MEDIUM alerts

# AFTER (hardening) - stop the app (Ctrl+C) and restart it
set HARDENING=on & python app.py
python unauthorized_access.py --phase 2     #   -> 3 DENIED, then LOCKED
python detect.py
```

---

## Demo: brute force (before/after)

```bash
# BEFORE (HARDENING=off in .env)
python brute_force.py habiba      # -> PASSWORD CRACKED: habiba123
python detect.py                  # -> MEDIUM (5 failures in 60s) + HIGH (success after failures)

# AFTER (HARDENING=on in .env, restart the app)
python brute_force.py habiba      # -> locked after 3 tries, "Password not found in list"
python detect.py                  # -> MEDIUM "(lockout is already blocking them)"
# restart the app afterwards: the lock also blocks the admin browser (same 127.0.0.1)
```

## Restore and verify (RTO)

```bash
python backup.py                  # clean backup BEFORE the attack
python data_tamper.py --as-admin  # damage the data
python verify_restore.py          # BEFORE table (DAMAGED) -> restore -> AFTER table (OK) -> DATA RECOVERED + time
python verify_restore.py --check-only   # only show the damage, no restore
```

Measured restore + verification: **0.01 s**. Runbook RTO target: **15 minutes** (includes detection, decision and restart). RPO: **15 minutes** (backup interval).

---

## Extra features (Alyaa)

### 1. Real-time alerts: `python detect.py --watch`

```bash
python detect.py --watch            # follow security.log live, print NEW alerts as they happen
python detect.py --watch --all      # also report the alerts already in the log
python detect.py --watch --no-color # plain output (colours are off automatically when piped)
```

- Follows `security.log` like `tail -f` and runs **all** rules (unauthorized access, brute force, data tampering) on every new line. Alerts are colour-coded: LOW = cyan, MEDIUM = yellow, HIGH = red.
- Every new alert is appended to `alerts.log` (same format as `detect.py`), so the dashboard shows it.
- No duplicates: the rules are re-run over all events seen so far, and only alerts not reported before are shown. The result is the same set of alerts as a one-time `python detect.py` run.
- Works if the log is empty, does not exist yet, or is truncated/replaced. Ctrl+C stops it cleanly.
- Optional e-mail for MEDIUM/HIGH alerts (off by default). Set `ALERT_EMAIL_ENABLED=on` and `ALERT_EMAIL_HOST/PORT/USE_TLS/USER/PASSWORD/FROM/TO` in `.env` (see `.env.example`; for Gmail use an App Password). Mail is sent in the background, and a wrong or missing setting only prints a warning.
- `python detect.py` without `--watch` works exactly as before.

### 2. Tamper-proof logs: `security.chain` + `verify_logs.py`

An attacker who gets into the server may edit or delete log lines to hide what they did. `security.log` itself is **not changed**. For every line the app writes, `log_chain.py` adds one entry to `security.chain`:

```
<line_no> <chain_hmac> <line_hmac>
chain_hmac = HMAC-SHA256(LOG_HMAC_KEY, previous chain_hmac + line)    (first entry: previous = 64 zeros)
line_hmac  = HMAC-SHA256(LOG_HMAC_KEY, line)                           (pinpoints the changed line)
```

Without `LOG_HMAC_KEY` nobody can write matching entries. When the app restarts, the chain continues from the last entry. The first time, the lines already in `security.log` are sealed.

```bash
python -c "import secrets; print(secrets.token_hex(32))"   # put this in .env as LOG_HMAC_KEY
python verify_logs.py                                      # -> LOG INTEGRITY OK (N lines), exit code 0
python verify_logs.py --log copy.log --chain security.chain
```

If something changed, it lists `MODIFIED` / `DELETED` / `INSERTED` (and `CHAIN_BROKEN` if `security.chain` itself was edited) with line numbers, prints `LOG TAMPERED!` and exits with code 1.

Notes:
- Lines written to `security.log` by another program (for example the `RESTORE_VERIFIED` line from `verify_restore.py`) are reported as `INSERTED`, because only the app is trusted to write the log. `verify_logs.py` prints the text of each inserted line so you can see whether it is legitimate.
- To reset the logs for a demo, delete `security.log` **and** `security.chain` together. Keep the same `LOG_HMAC_KEY`.
- Limitation: if someone deletes the last lines of **both** files, that cannot be seen from the files alone. Keeping a copy of the last chain hash somewhere else would fix this.

### 3. Alerts dashboard: `/admin/alerts`

Log in as `admin` and click **Security Alerts** in the sidebar (only admins see the link), or open http://127.0.0.1:5000/admin/alerts.

- Shows `alerts.log` as a table (time, IP, user, severity, rule, details), newest first, with a colour per severity.
- Has counts per severity and ALL / LOW / MEDIUM / HIGH filter buttons, and refreshes itself every 10 seconds.
- Every value is HTML-escaped by Jinja, so text in the log cannot inject HTML or scripts.
- An employee gets **403 Access denied**. A logged-out user is sent to the login page. Both are logged as `UNAUTHORIZED_ACCESS` (`endpoint=/admin/alerts`), so `rule_unauthorized_access` detects them.

### Demo (PowerShell)

```powershell
python app.py                                   # terminal 1
python detect.py --watch                        # terminal 2 (leave it open)
python unauthorized_access.py                   # terminal 3 -> LOW/MEDIUM alerts appear live in terminal 2
python brute_force.py habiba                    #            -> MEDIUM + HIGH
python data_tamper.py                           #            -> MEDIUM (blocked writes)
python verify_logs.py                           #            -> LOG INTEGRITY OK
# tamper with a COPY of the log
Copy-Item security.log tampered.log
(Get-Content tampered.log) | ForEach-Object -Begin {$i=0} -Process { $i++; if ($i -eq 20) { $_ + ' EDITED' } elseif ($i -ne 30) { $_ } } | Set-Content tampered.log
python verify_logs.py --log tampered.log --chain security.chain   # -> MODIFIED line 20, DELETED line 30, TAMPERED
# dashboard: browser -> http://127.0.0.1:5000/admin/alerts  (admin / admin123)
```

---

## Database schema

```
departments (id, name, budget, created_at)
employees   (id, first_name, last_name, email UNIQUE, phone, salary, department_id → departments, created_at)
projects    (id, name, budget, status, department_id → departments, start_date, end_date, created_at)
dependents  (id, employee_id → employees, name, relationship, date_of_birth, created_at)
users       (id, username UNIQUE, password_hash, role 'admin'|'employee', employee_id → employees)
```

## API

| Method | Endpoint | Who |
|--------|----------|-----|
| GET | `/api/me` | logged in |
| GET | `/api/employees`, `/api/departments`, `/api/projects`, `/api/dependents` | logged in (employees see limited data) |
| GET | `/api/employees/confidential`, `/api/dependents/confidential` | admin only |
| POST / PUT / DELETE | `/api/<entity>[/<id>]` | admin only |

---

Based on the Employee Management System by Shubham Deshmukh ([ShubDeshmukh2006](https://github.com/ShubDeshmukh2006)).
