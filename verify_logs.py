"""
verify_logs.py  —  Prove that nobody edited, deleted or inserted lines in security.log
Course: Data Privacy (CSCN26H)  (Alyaa)

Recomputes the HMAC-SHA256 hash chain (see log_chain.py) from security.log using
LOG_HMAC_KEY and compares it with security.chain.

    LOG INTEGRITY OK (N lines)                                -> exit code 0
    MODIFIED / DELETED / INSERTED line numbers + TAMPERED     -> exit code 1
    missing key / chain file                                  -> exit code 2

Line numbers:
    MODIFIED line X   X = the line's original number (and where it is now, if it moved)
    DELETED  line X   X = the original number of the line that is gone
    INSERTED line Y   Y = the line's current number in the file (not written by the app)

Usage:
    python verify_logs.py
    python verify_logs.py --log copy_of_security.log --chain security.chain
"""
import argparse
import difflib
import os
import sys

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from log_chain import GENESIS, chain_mac, chain_path_for, get_key, line_mac, read_chain, read_log_lines


def preview(line_bytes, width=110):
    text = line_bytes.decode("utf-8", errors="replace")
    return text if len(text) <= width else text[:width - 3] + "..."


def verify(log_path, chain_path, key):
    """Return (n_lines, findings). findings = [(kind, line_no, note), ...]"""
    lines = read_log_lines(log_path)
    entries = read_chain(chain_path)

    expected = [e[2] for e in entries]                  # line_hmac recorded by the app
    actual = [line_mac(key, l) for l in lines]          # line_hmac of what is in the file now

    findings = []
    sm = difflib.SequenceMatcher(None, expected, actual, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            # the line is unchanged; also check its link to the previous chain entry,
            # which catches entries removed from / reordered in security.chain itself
            for k in range(i2 - i1):
                i, j = i1 + k, j1 + k
                prev = entries[i - 1][1] if i > 0 else GENESIS
                if chain_mac(key, prev, lines[j]) != entries[i][1]:
                    findings.append(("CHAIN_BROKEN", entries[i][0],
                                     "hash chain link broken here: security.chain was edited "
                                     "(an entry before this one was removed or changed)"))
                elif i > 0 and entries[i][0] <= entries[i - 1][0]:
                    findings.append(("CHAIN_BROKEN", entries[i][0], "line numbers in security.chain out of order"))
            continue
        paired = min(i2 - i1, j2 - j1) if op == "replace" else 0
        for k in range(paired):
            orig, now = entries[i1 + k][0], j1 + k + 1
            moved = f"(now line {now}) " if now != orig else ""
            findings.append(("MODIFIED", orig, f"{moved}now reads: {preview(lines[j1 + k])}"))
        for i in range(i1 + paired, i2):
            findings.append(("DELETED", entries[i][0], "line is no longer in the log"))
        for j in range(j1 + paired, j2):
            findings.append(("INSERTED", j + 1, f"not written by the app: {preview(lines[j])}"))

    # a log line that sits beyond the end of the chain is also "inserted"; difflib
    # already reports it above. Sort the report by line number.
    findings.sort(key=lambda f: (f[1], f[0]))
    return len(lines), len(entries), findings


def main():
    ap = argparse.ArgumentParser(description="Verify security.log against its HMAC hash chain")
    ap.add_argument("--log", default=os.environ.get("LOG_FILE", "security.log"))
    ap.add_argument("--chain", help="chain file (default: <log name>.chain)")
    args = ap.parse_args()
    chain_path = args.chain or chain_path_for(args.log)

    print("=" * 66)
    print("  LOG INTEGRITY CHECK (HMAC-SHA256 hash chain)")
    print("=" * 66)

    key = get_key()
    if not key:
        print("[!] LOG_HMAC_KEY is not set in .env - cannot verify. (See .env.example)")
        sys.exit(2)
    if not os.path.exists(args.log):
        print(f"[!] Log file not found: {args.log}")
        sys.exit(2)
    if not os.path.exists(chain_path):
        print(f"[!] Chain file not found: {chain_path}")
        print("    It is created by app.py when LOG_HMAC_KEY is set. Start the app once.")
        sys.exit(2)

    try:
        n_lines, n_entries, findings = verify(args.log, chain_path, key)
    except ValueError as exc:
        print(f"[!] {exc}")
        print("\n  LOG TAMPERED: security.chain itself has been damaged.")
        sys.exit(1)

    print(f"Log   : {args.log}  ({n_lines} lines)")
    print(f"Chain : {chain_path}  ({n_entries} entries)")
    print("-" * 66)

    if not findings:
        print(f"LOG INTEGRITY OK ({n_lines} lines)")
        sys.exit(0)

    for kind, line_no, note in findings:
        print(f"  {kind:<12} line {line_no:<5} {note}")

    by_kind = {}
    for kind, line_no, _ in findings:
        by_kind.setdefault(kind, []).append(line_no)
    print("-" * 66)
    summary = ",  ".join(f"{k}: {', '.join(map(str, v))}" for k, v in by_kind.items())
    print(f"LOG TAMPERED!  {summary}")
    if n_entries and n_lines and len(findings) >= min(n_entries, n_lines):
        print("  (every line differs - check that LOG_HMAC_KEY is the key the app used)")
    sys.exit(1)


if __name__ == "__main__":
    main()
