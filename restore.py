"""
restore.py  —  Recover the database from a verified backup after an incident
Course: Data Privacy (CSCN26H)  (Youssef)

Recovery steps:
  1. Pick the backup to restore (newest in backups/, or --backup FILE).
  2. Verify its SHA-256 against the matching .sha256 file (integrity check).
     A failed check ABORTS the restore - we never restore a corrupted backup.
  3. Preserve the current (possibly tampered) database in evidence/ before
     overwriting it, so the incident can still be investigated afterwards.
  4. Restore the backup over instance/company.db.
  5. Re-hash the restored file and confirm it matches the backup.

The restore time printed at the end is what Habiba's verify_restore.py measures
as the RTO (Recovery Time Objective) for the runbook.

Usage:
    python restore.py                 # restore the newest backup
    python restore.py --list          # list available backups and exit
    python restore.py --backup backups/company_20261204_014500.db
"""
import argparse
import glob
import hashlib
import os
import shutil
import sys
import time
from datetime import datetime

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

DB_PATH      = os.environ.get("DB_PATH", "instance/company.db")
BACKUP_DIR   = os.environ.get("BACKUP_DIR", "backups")
EVIDENCE_DIR = os.environ.get("EVIDENCE_DIR", "evidence")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def list_backups():
    # sorted() on the timestamped names puts the newest last
    return sorted(glob.glob(os.path.join(BACKUP_DIR, "*.db")))


def newest_backup():
    files = list_backups()
    return files[-1] if files else None


def expected_hash(backup_path):
    """Read the stored <sha256> from '<backup>.sha256' (sha256sum format)."""
    hash_path = backup_path + ".sha256"
    if not os.path.exists(hash_path):
        return None
    with open(hash_path, encoding="utf-8") as f:
        return f.read().split()[0].strip().lower()


def preserve_evidence(db_path):
    """Copy the current database to evidence/ before it is overwritten."""
    if not os.path.exists(db_path):
        return None
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(EVIDENCE_DIR, f"tampered_{stamp}.db")
    shutil.copy2(db_path, dest)
    with open(dest + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{sha256_of(dest)}  {os.path.basename(dest)}\n")
    return dest


def restore(backup_path):
    t0 = time.time()

    # 2) integrity check -------------------------------------------------------
    print(f"[*] Backup   : {backup_path}")
    got = sha256_of(backup_path)
    print(f"[*] SHA-256  : {got}")
    want = expected_hash(backup_path)
    if want is None:
        print("[!] No .sha256 file for this backup - cannot verify integrity. Aborting.")
        return False
    if got != want:
        print("[!] INTEGRITY CHECK FAILED - backup hash does not match its .sha256 file.")
        print(f"    expected: {want}")
        print("    The backup is corrupted or was altered; restore aborted.")
        return False
    print("[+] Integrity check passed (hash matches the stored .sha256).")

    # 3) keep the current (tampered) database as evidence ----------------------
    evidence = preserve_evidence(DB_PATH)
    if evidence:
        print(f"[+] Current database preserved as evidence: {evidence}")
    else:
        print("[i] No existing database to preserve.")

    # 4) restore ---------------------------------------------------------------
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    shutil.copy2(backup_path, DB_PATH)

    # 5) verify the restored copy ---------------------------------------------
    restored = sha256_of(DB_PATH)
    elapsed = time.time() - t0
    if restored != want:
        print("[!] Restore verification FAILED - restored file hash does not match the backup.")
        return False
    print(f"[+] Restored {DB_PATH} and verified (hash matches the backup).")
    print(f"[+] Restore completed in {elapsed:.2f} s   (use this as the RTO).")
    print("    Restart the app to use the recovered database.")
    return True


def main():
    ap = argparse.ArgumentParser(description="Restore the database from a verified backup")
    ap.add_argument("--backup", help="backup .db to restore (default: newest in backups/)")
    ap.add_argument("--list", action="store_true", help="list available backups and exit")
    args = ap.parse_args()

    print("=" * 60)
    print("  DATABASE RESTORE / RECOVERY")
    print("=" * 60)

    if args.list:
        files = list_backups()
        if not files:
            print(f"No backups found in {BACKUP_DIR}/  (run: python backup.py)")
        for f in files:
            verified = "ok" if expected_hash(f) == sha256_of(f) else "MISMATCH"
            print(f"  {f}   [{verified}]")
        return

    backup_path = args.backup or newest_backup()
    if not backup_path:
        print(f"[!] No backups found in {BACKUP_DIR}/. Run: python backup.py")
        sys.exit(1)
    if not os.path.exists(backup_path):
        print(f"[!] Backup not found: {backup_path}")
        sys.exit(1)

    ok = restore(backup_path)
    print("=" * 60)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
