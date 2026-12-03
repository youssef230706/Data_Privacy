"""
backup.py  —  Timestamped database backups with SHA-256 integrity hashes
Course: Data Privacy (CSCN26H)

Each backup creates two files in backups/:
    company_YYYYMMDD_HHMMSS.db          consistent copy of instance/company.db
    company_YYYYMMDD_HHMMSS.db.sha256   "<sha256>  <filename>"  (sha256sum format)

The copy uses SQLite's online backup API, so it is safe while the app is running.

The schedule interval is our RPO (Recovery Point Objective): at most that many
minutes of data can be lost. Default 15 minutes; set BACKUP_INTERVAL_MINUTES in
.env or pass --interval.

Usage:
    python backup.py                       # one backup now
    python backup.py --schedule            # backup now, then every 15 min (Ctrl+C to stop)
    python backup.py --schedule --interval 5
"""
import argparse
import hashlib
import os
import sqlite3
import time
from datetime import datetime

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

DEFAULT_DB = os.environ.get("DB_PATH", "instance/company.db")
DEFAULT_DIR = os.environ.get("BACKUP_DIR", "backups")
DEFAULT_INTERVAL = float(os.environ.get("BACKUP_INTERVAL_MINUTES", "15"))


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_backup(db_path=DEFAULT_DB, backup_dir=DEFAULT_DIR):
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Database not found: {db_path} (run app.py once to create it)")
    os.makedirs(backup_dir, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.splitext(os.path.basename(db_path))[0]
    name = f"{base}_{stamp}.db"
    n = 1
    while os.path.exists(os.path.join(backup_dir, name)):   # never overwrite a backup
        name = f"{base}_{stamp}_{n}.db"
        n += 1
    dest = os.path.join(backup_dir, name)

    src = sqlite3.connect(db_path)
    dst = sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    digest = sha256_of(dest)
    with open(dest + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {name}\n")

    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] backup {dest}  sha256={digest}")
    return dest, digest


def run_schedule(interval_min, db_path, backup_dir):
    print(f"Scheduled backups every {interval_min:g} min (RPO = {interval_min:g} min). Ctrl+C to stop.")
    try:
        while True:
            try:
                make_backup(db_path, backup_dir)
            except Exception as exc:          # keep the scheduler alive on a single failure
                print(f"[!] backup failed: {exc}")
            time.sleep(interval_min * 60)
    except KeyboardInterrupt:
        print("Scheduler stopped.")


def main():
    ap = argparse.ArgumentParser(description="Back up the database with a SHA-256 hash")
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--schedule", action="store_true", help="keep running and back up on an interval")
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                    help=f"minutes between backups (default {DEFAULT_INTERVAL:g}, = RPO)")
    args = ap.parse_args()
    if args.interval <= 0:
        ap.error("--interval must be > 0")

    if args.schedule:
        run_schedule(args.interval, args.db, args.dir)
    else:
        make_backup(args.db, args.dir)


if __name__ == "__main__":
    main()
