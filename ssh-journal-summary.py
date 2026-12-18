"""Seven-day SSH journal summary. Only fixed labels and aggregate counts leave memory."""
from collections import Counter
from datetime import datetime, timezone
import json
import re
import subprocess
import sys

FIELDS = "MESSAGE,_BOOT_ID,_PID,_COMM,SYSLOG_IDENTIFIER"
CATEGORIES = {
    "accepted_key": "Accepted publickey ",
    "accepted_password": "Accepted password ",
    "rejected_key": "Failed publickey ",
    "rejected_password": "Failed password ",
    "other_failed": "Failed ",
    "invalid_user_message": "Invalid user ",
    "pam_failure": "pam_unix(sshd:auth): authentication failure",
    "connection_closed": ("Connection closed ", "Disconnected from ", "Received disconnect ", "Connection reset "),
}
KEY = re.compile(r"^(Failed|Accepted) publickey for (\S+) from (\S+) port (\d+) ssh2(?:[: ]|$)")


def summarize(lines):
    counts = Counter()
    pending = {}
    for line in lines:
        event = json.loads(line)
        counts["journal_entries"] += 1
        message = event.get("MESSAGE")
        if not isinstance(message, str):
            counts["unreadable_message"] += 1
            continue
        if not any(event.get(field) in ("sshd", "sshd-session") for field in ("_COMM", "SYSLOG_IDENTIFIER")):
            counts["other_unit_entries"] += 1
            continue
        category = next((name for name, prefix in CATEGORIES.items() if message.startswith(prefix)), "other_sshd")
        counts[category] += 1
        if category not in ("accepted_key", "rejected_key"):
            continue
        match = KEY.match(message)
        boot, pid, stamp = (event.get(k) for k in ("_BOOT_ID", "_PID", "__REALTIME_TIMESTAMP"))
        if not match or not all(isinstance(v, str) and v for v in (boot, pid, stamp)) or not stamp.isdecimal():
            counts["unpaired_format"] += 1
            continue
        # Session identifiers are used only in memory and never printed.
        session = (boot, pid, *match.groups()[1:])
        now = int(stamp)
        if category == "rejected_key":
            pending[session] = now
        else:
            prior = pending.pop(session, None)
            if prior is not None and 0 <= now - prior <= 120_000_000:
                counts["accepted_after_rejected_key_120s"] += 1
    return counts


def main():
    end = int(datetime.now(timezone.utc).timestamp())
    start = end - 7 * 86400
    command = ["/usr/bin/journalctl", "-u", "ssh.service", "--since", f"@{start}",
               "--until", f"@{end}", "--no-pager", "--quiet", "-o", "json", "--output-fields=" + FIELDS]
    try:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            counts = summarize(process.stdout)
            if process.wait() != 0:
                raise RuntimeError
    except (OSError, ValueError, RuntimeError, AttributeError, TypeError):
        sys.exit("Journal query or parsing failed. No partial results reported.")
    if not counts["journal_entries"]:
        sys.exit("No readable SSH entries. Check permissions, retention and unit name.")
    for name, value in (("start_utc", start), ("end_utc", end)):
        print(name, datetime.fromtimestamp(value, timezone.utc).isoformat())
    for name in ("journal_entries", *CATEGORIES, "other_sshd", "other_unit_entries", "unreadable_message",
                 "accepted_after_rejected_key_120s", "unpaired_format"):
        print(name, counts[name])


if __name__ == "__main__":
    main()
