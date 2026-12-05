"""
verify_restore.py  —  Prove that a restore really recovered the data, and time it (RTO)
Course: Data Privacy (CSCN26H)  (Habiba)

What it does:
  1. BEFORE: compares the current (attacked) database with the backup, table by
     table, and shows the damage: deleted, modified and added records.
  2. Runs the restore from restore.py (hash check, evidence copy, restore) and
     times it.
  3. AFTER: compares again. Every table must match the backup exactly
     -> prints "DATA RECOVERED".
  4. Prints the measured restore time (our RTO measurement for the runbook) and
     logs a RESTORE_VERIFIED / RESTORE_FAILED line to security.log.

Usage:
    python verify_restore.py                    # use the newest backup
    python verify_restore.py --check-only       # only show the damage, do not restore
    python verify_restore.py --backup backups/company_20261204_014500.db
"""
import argparse
import logging
import os
import sqlite3
import sys
import time

import restore as rs      # Youssef's restore.py (same folder)

LOG_FILE = os.environ.get("LOG_FILE", "security.log")
HISTORY_FILE = os.environ.get("RESTORE_HISTORY_FILE", "restore_history.log")
TABLES = ["departments", "employees", "projects", "dependents", "users"]


def read_tables(db_path):
    """{table: {id: row_tuple}} for every table we protect."""
    data = {}
    con = sqlite3.connect(db_path)
    try:
        for t in TABLES:
            try:
                cur = con.execute(f"SELECT * FROM {t}")
            except sqlite3.OperationalError:          # table missing (e.g. empty db)
                data[t] = {}
                continue
            cols = [c[0] for c in cur.description]
            idx = cols.index("id")
            data[t] = {row[idx]: row for row in cur.fetchall()}
    finally:
        con.close()
    return data


def compare(current_db, backup_db):
    """Return {table: (rows_in_backup, rows_now, deleted, modified, added)}."""
    now, ref = read_tables(current_db), read_tables(backup_db)
    result = {}
    for t in TABLES:
        a, b = ref[t], now[t]
        deleted = [k for k in a if k not in b]
        added = [k for k in b if k not in a]
        modified = [k for k in a if k in b and a[k] != b[k]]
        result[t] = (len(a), len(b), deleted, modified, added)
    return result


def print_table(title, result):
    print(f"\n{title}")
    print(f"  {'table':<12}{'backup':>8}{'now':>6}{'deleted':>9}{'modified':>10}{'added':>7}   status")
    ok = True
    for t, (n_ref, n_now, deleted, modified, added) in result.items():
        clean = not (deleted or modified or added)
        ok &= clean
        print(f"  {t:<12}{n_ref:>8}{n_now:>6}{len(deleted):>9}{len(modified):>10}{len(added):>7}"
              f"   {'OK' if clean else 'DAMAGED'}")
    return ok


def main():
    ap = argparse.ArgumentParser(description="Verify a restore and measure the RTO")
    ap.add_argument("--backup", help="backup .db to restore (default: newest in backups/)")
    ap.add_argument("--check-only", action="store_true",
                    help="only compare the current database with the backup")
    args = ap.parse_args()

    # Write our own result to restore_history.log, NOT security.log. security.log
    # is sealed by Alyaa's HMAC chain from inside the app; writing to it from this
    # external script would show up as an INSERTED line in verify_logs.py. Keeping
    # our record separate means the two tools never collide.
    logging.basicConfig(filename=HISTORY_FILE, level=logging.INFO,
                        format="%(asctime)s - %(levelname)s - %(message)s")

    print("=" * 66)
    print("  RESTORE VERIFICATION")
    print("=" * 66)

    backup = args.backup or rs.newest_backup()
    if not backup or not os.path.exists(backup):
        print("[!] No backup found. Take one first: python backup.py")
        sys.exit(1)
    if not os.path.exists(rs.DB_PATH):
        print(f"[!] Database not found: {rs.DB_PATH}")
        sys.exit(1)
    print(f"Backup  : {backup}")
    print(f"Database: {rs.DB_PATH}")

    # 1) damage before restoring
    clean_before = print_table("BEFORE RESTORE (current database vs backup)",
                               compare(rs.DB_PATH, backup))
    if clean_before:
        print("\n[i] The database already matches the backup - nothing was damaged.")
    if args.check_only:
        return

    # 2) restore + time it
    print("\n" + "-" * 66)
    t0 = time.perf_counter()
    ok = rs.restore(backup)
    if not ok:
        logging.error("RESTORE_FAILED | backup=%s | reason=restore_aborted", os.path.basename(backup))
        print("\n[!] RESTORE FAILED - see the messages above.")
        sys.exit(1)

    # 3) check every table again
    print("-" * 66)
    recovered = print_table("AFTER RESTORE (restored database vs backup)",
                            compare(rs.DB_PATH, backup))
    rto = time.perf_counter() - t0

    print("\n" + "=" * 66)
    if recovered:
        print("  DATA RECOVERED - every table matches the backup.")
        logging.info("RESTORE_VERIFIED | backup=%s | seconds=%.2f | result=OK",
                     os.path.basename(backup), rto)
    else:
        print("  DATA NOT FULLY RECOVERED - some tables still differ.")
        logging.error("RESTORE_FAILED | backup=%s | seconds=%.2f | reason=data_mismatch",
                      os.path.basename(backup), rto)
    print(f"  Measured restore + verification time: {rto:.2f} s  (technical part of the RTO)")
    print("  Restart the app (Ctrl+C, then python app.py) to serve the recovered data.")
    print("=" * 66)
    sys.exit(0 if recovered else 1)


if __name__ == "__main__":
    main()
