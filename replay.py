"""Replay synthetic SSH log records with Debian's unpacked Fail2ban code."""
import contextlib
import csv
import hashlib
import io
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

DIGEST = "9717b7aeef7b00f0df4c76045cd6dab2755cbe9fc99dbfe3cd114126880ec7f7"
PROFILES = ("sshd", "sshd[publickey=any]")
V4 = "192.0.2.17"
V6 = "2001:db8::17"
PASSWORD = "Failed password for demo from {ip} port 51000 ssh2"
KEY = "Failed publickey for demo from {ip} port 51000 ssh2"
SUCCESS = "Accepted publickey for demo from {ip} port 51000 ssh2"
INVALID = "Invalid user example from {ip} port 51000"


def series(message, count, ip=V4):
    return [(i * 15, ip, message) for i in range(count)]


def paired_sessions(count):
    return [(30 * i + j, V4, msg) for i in range(count)
            for j, msg in enumerate((KEY, SUCCESS))]


def cases(limit):
    below = limit - 1
    threshold = (limit, V4)
    three = (3, V4 if limit == 3 else "")
    mixed = [(15 * i, V4 if i % 2 else V6, PASSWORD) for i in range(2 * below)]
    # The final two fixtures have identical input for both policy snapshots.
    return [
        ("accepted_keys", series(SUCCESS, 6), (0, ""), (0, "")),
        ("session_open", series("pam_unix(sshd:session): session opened for user demo by (uid=0)", 6), (0, ""), (0, "")),
        ("below_limit", series(PASSWORD, below), (below, ""), (below, "")),
        ("at_limit", series(PASSWORD, limit), threshold, threshold),
        ("ipv6_invalid_user", series(INVALID, limit, V6), (limit, V6), (limit, V6)),
        ("mixed_sources", mixed, (len(mixed), ""), (len(mixed), "")),
        ("expired_batch", series(PASSWORD, below) + [(900, V4, PASSWORD)], (limit, ""), (limit, "")),
        ("rejected_keys", series(KEY, limit), (0, ""), threshold),
        ("paired_at_limit", paired_sessions(limit), (0, ""), threshold),
        ("fixed_three_failures", series(PASSWORD, 3), three, three),
        ("fixed_three_pairs", paired_sessions(3), (0, ""), three),
    ]


def replay(config, profile, events, limit):
    from fail2ban.client.fail2banregex import Fail2banRegex, get_opt_parser
    from fail2ban.server.failmanager import FailManagerEmpty
    from fail2ban.server.ticket import FailTicket
    options, _ = get_opt_parser().parse_args(["-c", str(config), "--usedns=no", "--no-check-all"])
    with contextlib.redirect_stdout(io.StringIO()):
        reader = Fail2banRegex(options)
        if not reader.readRegex(profile, "fail"):
            raise RuntimeError("Cannot load " + profile)
    detector = reader._filter
    detector.setFindTime(600)
    detector.setMaxRetry(limit)
    manager = detector.failManager
    tickets = []
    session = 3000
    previous = None
    for offset, source, template in events:
        timestamp = 1700000000 + offset
        manager.cleanup(timestamp)
        # A rejected key followed by an accepted key can belong to the same session.
        if not (template == SUCCESS and previous == (source, KEY)):
            session += 1
        previous = (source, template)
        record = f"lab sshd[{session}]: " + template.format(ip=source)
        for _, ip, when, data in detector.processLine(("", "", record), date=timestamp):
            if str(ip) != source or when != timestamp:
                raise ValueError("Unexpected attribution or event time")
            manager.addFailure(FailTicket(ip, when, data=data))
            try:
                tickets.append(str(manager.toBan().getID()))
            except FailManagerEmpty:
                pass
    return manager.getFailTotal(), ",".join(tickets)


def main(package):
    if hashlib.sha256(package.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit("Unexpected Debian package SHA-256")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["dpkg-deb", "-x", str(package.resolve()), str(root)], check=True)
        sys.path.insert(0, str(root / "usr/lib/python3/dist-packages"))
        config = root / "etc/fail2ban"
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["maxretry", "case", "profile", "records", "counted", "ticket_source", "check"])
        errors = 0
        checks = 0
        for limit in (3, 5):
            for name, events, *expected in cases(limit):
                for profile, target in zip(PROFILES, expected, strict=True):
                    actual = replay(config, profile, events, limit)
                    ok = actual == target
                    checks += 1
                    errors += int(not ok)
                    writer.writerow([limit, name, profile, len(events), *actual, "PASS" if ok else "FAIL"])
        print(f"Python {platform.python_version()}, {checks} checks, {errors} failures", file=sys.stderr)
        return int(errors != 0)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 replay.py /path/to/fail2ban_1.0.2-2_all.deb")
    sys.exit(main(Path(sys.argv[1])))
