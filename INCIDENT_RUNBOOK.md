# Incident Response Runbook — Employee Management System

**Course:** Data Privacy (CSCN26H)
**Scope:** The Employee Management System (Flask app + SQLite) running in our lab with
synthetic data. This runbook covers the three incidents we simulate: **brute force**,
**unauthorized access**, and **data tampering** (modification / deletion of records).

> Draft: Youssef. RTO measured and filled in by Habiba with `verify_restore.py` (Dec 4, 2026).

---

## Key objectives

| Objective | Value | Where it comes from |
|---|---|---|
| **RPO** (max data loss) | **15 minutes** | `backup.py --schedule` backs up every 15 min (`BACKUP_INTERVAL_MINUTES` in `.env`) |
| **RTO** (max time to recover) | **15 minutes** | Measured technical restore + verification with `verify_restore.py`: **0.01 s**. The rest of the 15 min is people time: run `detect.py`, confirm the alert, turn on hardening, pick a clean backup, restore, restart the app |

---

## Roles

| Role | Owner | Responsibility during an incident |
|---|---|---|
| Incident Lead | **Habiba** | Declares the incident, coordinates the team, makes the call to restore |
| Detection & Analysis | **Youssef / Habiba** | Run `detect.py`, read `alerts.log`, confirm severity and scope |
| Containment & Access Control | **Alyaa** | Turn on `HARDENING`, confirm the attacker IP/account is locked |
| Backup & Recovery | **Youssef (restore) / Alyaa (backups)** | Verify a clean backup exists, run `restore.py`, confirm data is back |
| Communications | **Youssef** | Notify the team/supervisor; in a real breach, notify affected people + authority |

---

## Severity levels (from `detect.py` → `alerts.log`)

| Severity | Example alerts |
|---|---|
| **LOW** | a single denied access attempt |
| **MEDIUM** | **5+ failed logins for one account from one IP in 60s** (`brute_force`); 3+ denied access attempts in 5 min; **any blocked write** (`WRITE_DENIED`) |
| **HIGH** | login success right after a brute-force burst; **3+ record changes in 60s** (`data_tampering`) |

Act immediately on **HIGH**. Treat clusters of **MEDIUM** as an attack in progress.

---

## Response steps

### 1. Detect
- Run the detector over the app log:
  ```
  python detect.py
  ```
- Review `alerts.log`: `time | ip | user | severity | rule | details`.
- Note the **attacker IP**, the **account** used, and the **time window**.

### 2. Triage
- Decide what happened from the `rule` column:
  - `brute_force` → someone is guessing passwords.
  - `unauthorized_access` → someone is requesting data they may not see.
  - `data_tampering` → records are being changed/deleted, or writes are being blocked.
- Decide scope: which records/tables appear in the `DATA_MODIFIED` / `DATA_DELETED` log lines.

### 3. Contain
- Turn hardening on and restart the app:
  ```
  # in .env
  HARDENING=on
  python app.py
  ```
  With `HARDENING=on`:
  - an IP/account is **auto-locked** after `LOCKOUT_THRESHOLD` denied attempts, and
  - writes are **capped** at `WRITE_RATE_LIMIT` per minute, so a stolen admin session
    cannot mass-modify or mass-delete the records.
- Confirm the attacker is locked out (`ACCOUNT_LOCKED` / `ACCESS_BLOCKED_LOCKED` in the log).

### 4. Eradicate
- If an account was compromised, change its password (`ADMIN_PASSWORD` in `.env`, then
  re-seed) and confirm no attacker session remains.
- Keep `HARDENING=on`.

### 5. Recover
- Make sure a **clean** backup exists (one taken *before* the tampering time from step 1):
  ```
  python restore.py --list
  ```
- Restore it. `restore.py` verifies the backup's SHA-256, **keeps the tampered database as
  evidence** in `evidence/`, restores, then re-checks the hash:
  ```
  python restore.py
  ```
- Or run the full check, which shows the damage, restores, confirms every table matches the
  backup (`DATA RECOVERED`) and times it:
  ```
  python verify_restore.py
  ```
  Our measured time: **0.01 s**, well inside the 15-minute RTO.
- Restart the app and confirm the data is back.

### 6. Post-incident
- Keep `evidence/`, `security.log` and `alerts.log` for the report.
- Write up: what happened, how it was detected, how long recovery took (RTO) vs. target,
  and how much data could have been lost (RPO).

---

## Communications plan

| When | Who tells whom | Message |
|---|---|---|
| Incident declared | Detection → Incident Lead | Which rule fired, severity, attacker IP/account, time |
| During response | Incident Lead → team | What is contained, what is being restored, current status |
| After recovery | Incident Lead → supervisor | Summary: cause, impact, RTO achieved, data loss (RPO), fixes applied |
| Real breach (beyond lab) | Comms → affected people + data-protection authority | Because personal data is involved, a real incident would require notifying affected individuals and the authority (e.g. within 72 hours under GDPR) |

> In our lab all data is synthetic, so no real notification is needed — but the plan above
> is what a privacy-aware response would do, which is the point of the project.

---

## Quick command reference

| Task | Command |
|---|---|
| Run detection | `python detect.py` |
| Simulate brute force (Habiba) | `python brute_force.py habiba` |
| Simulate unauthorized access (Alyaa) | `python unauthorized_access.py` |
| Simulate data tampering (Youssef) | `python data_tamper.py --as-admin` |
| Normal/benign traffic (baseline) | `python normal_traffic.py` |
| Take a backup now | `python backup.py` |
| Scheduled backups (RPO = 15 min) | `python backup.py --schedule` |
| List backups | `python restore.py --list` |
| Recover from newest backup | `python restore.py` |
| Restore + verify + time it (RTO) | `python verify_restore.py` |
| Show damage only (no restore) | `python verify_restore.py --check-only` |
| Turn on hardening | set `HARDENING=on` in `.env`, restart the app |
