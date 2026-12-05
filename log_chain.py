"""
log_chain.py  —  Tamper-proof logging: an HMAC-SHA256 hash chain for security.log
Course: Data Privacy (CSCN26H)  (Alyaa)

security.log itself is NOT changed. For every physical line the app writes to
it, one entry is appended to a separate file, security.chain:

    <line_no> <chain_hmac> <line_hmac>

    chain_hmac = HMAC-SHA256(key, previous chain_hmac + line)   (the hash chain)
    line_hmac  = HMAC-SHA256(key, line)                         (lets verify_logs.py
                                                                 pinpoint which line changed)

The key is LOG_HMAC_KEY from .env. Without the key nobody can produce valid
entries, so an attacker who edits, deletes or inserts lines in security.log
cannot fix security.chain to match. verify_logs.py recomputes everything.

The first entry chains from GENESIS (64 zeros). When the app starts it reads the
last entry of security.chain and continues from it, so the chain survives
restarts. If security.chain does not exist yet, the lines already in
security.log are sealed once ("genesis") and the chain continues from there.

Used by app.py:  logging.basicConfig(..., handlers=[ChainedFileHandler(LOG_FILE)])
"""
import hashlib
import hmac
import logging
import os
import sys

GENESIS = "0" * 64
CHAIN_HEADER = "# security.chain - HMAC-SHA256 hash chain for the log (line_no chain_hmac line_hmac). Do not edit.\n"


# ── shared helpers (also used by verify_logs.py) ──────────────────────────────

def get_key():
    """LOG_HMAC_KEY from the environment / .env as bytes, or None if not set."""
    key = os.environ.get("LOG_HMAC_KEY", "").strip()
    return key.encode("utf-8") if key else None


def chain_path_for(log_path):
    """security.log -> security.chain (override with LOG_CHAIN_FILE)."""
    override = os.environ.get("LOG_CHAIN_FILE", "").strip()
    if override:
        return override
    return os.path.splitext(log_path)[0] + ".chain"


def line_mac(key, line_bytes):
    return hmac.new(key, line_bytes, hashlib.sha256).hexdigest()


def chain_mac(key, prev_hex, line_bytes):
    return hmac.new(key, prev_hex.encode("ascii") + line_bytes, hashlib.sha256).hexdigest()


def read_log_lines(path):
    """Physical lines of the log as bytes, without line endings.

    Works on the raw bytes so the result is the same on Windows (\\r\\n) and
    Linux (\\n) and does not depend on the text encoding.
    """
    with open(path, "rb") as f:
        data = f.read()
    if not data:
        return []
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()                       # file ends with a newline (normal case)
    return [l.rstrip(b"\r") for l in lines]


def count_lines(path):
    try:
        with open(path, "rb") as f:
            return f.read().count(b"\n")
    except FileNotFoundError:
        return 0


def read_chain(path):
    """[(line_no, chain_hex, line_hex), ...]. Raises ValueError on a malformed entry."""
    entries = []
    with open(path, encoding="ascii", errors="replace") as f:
        for n, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            parts = raw.split()
            if (len(parts) != 3 or not parts[0].isdigit()
                    or len(parts[1]) != 64 or len(parts[2]) != 64):
                raise ValueError(f"security.chain line {n} is malformed: {raw[:80]!r}")
            entries.append((int(parts[0]), parts[1].lower(), parts[2].lower()))
    return entries


# ── logging handler used by app.py ────────────────────────────────────────────

class ChainedFileHandler(logging.FileHandler):
    """A normal FileHandler (same file, same text, same encoding as
    logging.basicConfig(filename=...)) that also appends one chain entry per
    written line to the .chain file. If LOG_HMAC_KEY is not set it behaves
    exactly like a plain FileHandler and prints a warning."""

    def __init__(self, filename, key=None, chain_file=None, mode="a",
                 encoding=None, errors="backslashreplace"):
        # The 'errors' argument on FileHandler exists only on Python 3.9+.
        # Fall back gracefully on older Python (e.g. 3.7) so the app still runs.
        try:
            super().__init__(filename, mode, encoding=encoding, errors=errors)
        except TypeError:
            super().__init__(filename, mode, encoding=encoding)
        self.key = key if key is not None else get_key()
        self.chain_file = chain_file or chain_path_for(filename)
        self.enabled = bool(self.key)
        if not self.enabled:
            print(" * WARNING: LOG_HMAC_KEY is not set - security.chain is NOT written "
                  "(log integrity cannot be verified)", file=sys.stderr)
            return
        self._load_state()

    # where the chain stands right now
    def _load_state(self):
        self._prev = GENESIS
        last_line = 0
        if os.path.exists(self.chain_file):
            # continue from the last entry (survives app restarts)
            with open(self.chain_file, encoding="ascii", errors="replace") as f:
                for raw in f:
                    parts = raw.split()
                    if len(parts) == 3 and parts[0].isdigit() and len(parts[1]) == 64:
                        last_line, self._prev = int(parts[0]), parts[1]
        self._lines = count_lines(self.baseFilename)
        self._size = os.path.getsize(self.baseFilename) if os.path.exists(self.baseFilename) else 0

        if last_line == 0 and self._lines > 0:
            self._seal_existing()
        elif last_line > self._lines:
            print(f" * WARNING: {self.chain_file} covers {last_line} lines but the log has only "
                  f"{self._lines} - lines were removed. Run: python verify_logs.py", file=sys.stderr)

    def _seal_existing(self):
        """First run with a non-empty log: seal the lines that are already there."""
        rows = []
        for n, line in enumerate(read_log_lines(self.baseFilename), 1):
            self._prev = chain_mac(self.key, self._prev, line)
            rows.append(f"{n} {self._prev} {line_mac(self.key, line)}\n")
        self._append_chain(rows)
        print(f" * security.chain created: sealed {len(rows)} existing log line(s)", file=sys.stderr)

    def _append_chain(self, rows):
        new_file = not os.path.exists(self.chain_file) or os.path.getsize(self.chain_file) == 0
        with open(self.chain_file, "a", encoding="ascii", newline="\n") as f:
            if new_file:
                f.write(CHAIN_HEADER)
            f.writelines(rows)

    def emit(self, record):
        if not self.enabled:
            return super().emit(record)
        try:
            msg = self.format(record)
            if self.stream is None:
                self.stream = self._open()
            self.stream.flush()
            # another program appended lines since our last write? (e.g. a script
            # writing straight into the log) -> recount so our line numbers stay right
            size = os.path.getsize(self.baseFilename)
            if size != self._size:
                self._lines = count_lines(self.baseFilename)

            self.stream.write(msg + self.terminator)
            self.stream.flush()

            enc = self.stream.encoding or "utf-8"
            errs = self.stream.errors or "strict"
            rows = []
            for part in msg.split("\n"):          # one entry per physical line
                line = part.rstrip("\r").encode(enc, errs)
                self._lines += 1
                self._prev = chain_mac(self.key, self._prev, line)
                rows.append(f"{self._lines} {self._prev} {line_mac(self.key, line)}\n")
            self._append_chain(rows)
            self._size = os.path.getsize(self.baseFilename)
        except RecursionError:
            raise
        except Exception:
            self.handleError(record)
