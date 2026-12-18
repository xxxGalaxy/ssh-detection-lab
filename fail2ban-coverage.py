"""Read the fixed SSH study window. Emit aggregate counters only."""
import gzip
import ipaddress
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

START = datetime.fromisoformat("2026-12-11T06:01:59+00:00")
END = datetime.fromisoformat("2026-12-18T06:01:59+00:00")
NAME = re.compile(r"fail2ban\.log(?:\.\d+)?(?:\.gz)?")
STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:[,.](\d{1,6}))?\s+(.*)$")
EVENT = re.compile(r"^fail2ban\.(?:actions|filter)\s*\[\d+\]:\s+\w+\s+\[sshd\]\s+(Restore Ban|Ban|Unban|Reban|Found)\s+(\S+)")
ERROR = re.compile(r"^fail2ban\.actions\s*\[\d+\]:\s+ERROR\s+Failed to execute (?:reban|ban|unban) jail 'sshd' ")
LABELS = ("Found", "Ban", "Unban", "Restore Ban", "Reban", "action_errors", "unparsed_ban_address")


def collect(directory, local_zone):
    counts = Counter()
    addresses = Counter()
    files = 0
    first = last = None
    for path in directory.glob("fail2ban.log*"):
        if not NAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            continue
        files += 1
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                match = STAMP.match(line)
                if not match:
                    continue
                clock, fraction, body = match.groups()
                stamp = datetime.fromisoformat(clock + "." + (fraction or "0"))
                stamp = stamp.replace(tzinfo=local_zone).astimezone(timezone.utc)
                first = min(first, stamp) if first else stamp
                last = max(last, stamp) if last else stamp
                if not START <= stamp <= END:
                    continue
                if ERROR.match(body):
                    counts["action_errors"] += 1
                event = EVENT.match(body)
                if not event:
                    continue
                label, address = event.groups()
                counts[label] += 1
                if label == "Ban":
                    try:
                        addresses[ipaddress.ip_address(address)] += 1
                    except ValueError:
                        counts["unparsed_ban_address"] += 1
    if first is None:
        raise ValueError("No recognized timestamps")
    return {
        "log_files": files,
        "first_log_utc": first.isoformat(),
        "last_log_utc": last.isoformat(),
        "start_unbracketed_seconds": max(0.0, (first - START).total_seconds()),
        "end_unbracketed_seconds": max(0.0, (END - last).total_seconds()),
        "log_span_covers_both_edges": int(first <= START and last >= END),
        **{key.lower().replace(" ", "_"): counts[key] for key in LABELS},
        "unique_ban_addresses": len(addresses),
        "addresses_with_multiple_bans": sum(n > 1 for n in addresses.values()),
        "additional_ban_records": sum(n - 1 for n in addresses.values()),
    }


if __name__ == "__main__":
    try:
        with open("/etc/localtime", "rb") as zone_file:
            zone = ZoneInfo.from_file(zone_file)
        summary = collect(Path("/var/log"), zone)
    except (ValueError, OSError, EOFError):
        sys.exit("Could not read the local time zone or Fail2ban logs. No partial counts printed.")
    for label, count in summary.items():
        print(label, count)
