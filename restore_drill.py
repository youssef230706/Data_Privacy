"""
restore_drill.py  —  Automated backup-restore drill (Habiba)
Course: Data Privacy (CSCN26H)

A backup is only useful if it actually restores. This drill proves the latest
backup is usable WITHOUT touching the live database:

  1. Pick the newest backup (or --backup <file>).
  2. Check its SHA-256 against the stored .sha256 file.
  3. Copy it to a temporary file and open THAT copy (never instance/company.db).
  4. Run SQLite's own integrity check on the copy.
  5. Count the rows in every table and confirm none is empty.
  6. Print PASS or FAIL and log one line to restore_history.log.

Run it on a schedule so a broken backup is found before an incident, not during
one:

    python restore_drill.py                 # drill the newest backup once
    python restore_drill.py --backup backups/company_20261204_120511.db
    python restore_drill.py --schedule 1440 # repeat every 1440 min (once a day)
"""
import argparse
import logging
import os
import sqlite3
import sys
import tempfile
import time
from datetime import datetime

import restore as rs          # reuse sha256_of, newest_backup, expected_hash

HISTORY_FILE = os.environ.get("RESTORE_HISTORY_FILE", "restore_history.log")
TABLES = ["departments", "employees", "projects", "dependents", "users"]


def drill_once(backup=None, quiet=False):
    """Return True if the backup restores and verifies cleanly."""
    def say(*a):
        if not quiet:
            print(*a)

    backup = backup or rs.newest_backup()
    say("=" * 60)
    say("  BACKUP RESTORE DRILL")
    say("=" * 60)
    if not backup or not os.path.exists(backup):
        say("[!] No backup found. Take one first: python backup.py")
        logging.error("DRILL_FAILED | reason=no_backup")
        return False
    say(f"Backup: {backup}")

    # 1) integrity check against the stored hash
    want = rs.expected_hash(backup)
    got = rs.sha256_of(backup)
    if want is None:
        say("[!] FAIL - no .sha256 file, cannot verify integrity.")
        logging.error("DRILL_FAILED | backup=%s | reason=no_hash", os.path.basename(backup))
        return False
    if got != want:
        say("[!] FAIL - hash does not match the .sha256 file (backup altered or corrupt).")
        logging.error("DRILL_FAILED | backup=%s | reason=hash_mismatch", os.path.basename(backup))
        return False
    say("[+] Integrity check passed (hash matches .sha256).")

    # 2) restore into a throwaway copy - the live DB is never touched
    tmp = tempfile.NamedTemporaryFile(prefix="drill_", suffix=".db", delete=False)
    tmp.close()
    try:
        import shutil
        shutil.copy2(backup, tmp.name)

        con = sqlite3.connect(tmp.name)
        try:
            # 3) SQLite's own integrity check
            result = con.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                say(f"[!] FAIL - SQLite integrity check: {result}")
                logging.error("DRILL_FAILED | backup=%s | reason=integrity_%s",
                              os.path.basename(backup), result)
                return False
            say("[+] SQLite integrity check: ok")

            # 4) every table present and non-empty
            say(f"  {'table':<14}{'rows':>8}")
            all_ok = True
            total = 0
            for t in TABLES:
                try:
                    n = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                except sqlite3.OperationalError:
                    say(f"  {t:<14}{'MISSING':>8}")
                    all_ok = False
                    continue
                total += n
                say(f"  {t:<14}{n:>8}{'   EMPTY!' if n == 0 else ''}")
                if n == 0:
                    all_ok = False
        finally:
            con.close()
    finally:
        os.unlink(tmp.name)                   # always delete the throwaway copy

    say("\n" + "=" * 60)
    if all_ok:
        say(f"  DRILL PASSED - backup is restorable ({total} rows across {len(TABLES)} tables).")
        logging.info("DRILL_PASSED | backup=%s | rows=%d", os.path.basename(backup), total)
    else:
        say("  DRILL FAILED - backup restored but some tables are missing or empty.")
        logging.error("DRILL_FAILED | backup=%s | reason=empty_or_missing_table",
                      os.path.basename(backup))
    say("=" * 60)
    return all_ok


def main():
    ap = argparse.ArgumentParser(description="Test that the latest backup can be restored")
    ap.add_argument("--backup", help="backup .db to drill (default: newest in backups/)")
    ap.add_argument("--schedule", type=int, metavar="MIN",
                    help="repeat the drill every MIN minutes (Ctrl+C to stop)")
    args = ap.parse_args()

    logging.basicConfig(filename=HISTORY_FILE, level=logging.INFO,
                        format="%(asctime)s - %(levelname)s - %(message)s")

    if args.schedule:
        print(f"[i] Running a restore drill every {args.schedule} min. Ctrl+C to stop.")
        try:
            while True:
                ok = drill_once(args.backup)
                print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] next drill in {args.schedule} min\n")
                time.sleep(args.schedule * 60)
        except KeyboardInterrupt:
            print("\n[i] Stopped.")
        return

    sys.exit(0 if drill_once(args.backup) else 1)


if __name__ == "__main__":
    main()
