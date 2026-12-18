"""Independent-review regression tests for the SSH detection lab.

Synthetic data only. Nothing here reads /var/log, the systemd journal or
/etc/localtime, runs journalctl, or touches any Fail2ban or sshd configuration:
every collector is driven with temporary files, in-memory JSON lines or a
stubbed subprocess.

Two kinds of test live here:

* Behaviour tests pin behaviour the review judged correct.
* Tests whose names end in ``_LIMITATION`` pin *current* behaviour that the
  review judged a defect or a limit on what can be inferred. Each one names the
  finding ID in INDEPENDENT-REVIEW.md. When a recommended fix lands, the
  matching test should fail; update it to the corrected expectation.

Run from the repository root:  python3 -I tests/test_independent_review.py
"""
import contextlib
import gzip
import io
import json
import math
import random
import runpy
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo, available_timezones

ROOT = Path(__file__).resolve().parent.parent
coverage = runpy.run_path(str(ROOT / "fail2ban-coverage.py"))
window = runpy.run_path(str(ROOT / "fail2ban-window.py"))
journal = runpy.run_path(str(ROOT / "ssh-journal-summary.py"))

UTC = timezone.utc
START, END = coverage["START"], coverage["END"]
MS = timedelta(milliseconds=1)
# Documentation-only address ranges (RFC 5737 / RFC 3849).
ADDR_A, ADDR_B, ADDR_V6 = "192.0.2.10", "198.51.100.7", "2001:db8::10"


# --------------------------------------------------------------------------- #
# Fail2ban log helpers
# --------------------------------------------------------------------------- #
def local(utc_moment, zone):
    """Wall-clock time a process in ``zone`` would print for ``utc_moment``."""
    return utc_moment.astimezone(zone).replace(tzinfo=None)


def f2b(when, label="Ban", address=ADDR_A, jail="sshd", suffix=""):
    """One synthetic fail2ban.log record; ``when`` is a naive local datetime."""
    source, level = ("filter", "INFO") if label == "Found" else ("actions", "NOTICE")
    clock = when.strftime("%Y-%m-%d %H:%M:%S") + ",%03d" % (when.microsecond // 1000)
    return f"{clock} fail2ban.{source:<16}[711]: {level:<7} [{jail}] {label} {address}{suffix}\n"


def write_logs(root, files):
    for name, lines in files.items():
        text = "".join(lines)
        if name.endswith(".gz"):
            with gzip.open(root / name, "wt", encoding="utf-8") as stream:
                stream.write(text)
        else:
            (root / name).write_text(text, encoding="utf-8")


@contextlib.contextmanager
def window_bounds(function, bounds):
    """Temporarily move a collector's fixed START/END (for boundary tests)."""
    if bounds is None:
        yield
        return
    names = function.__globals__
    saved = names["START"], names["END"]
    names["START"], names["END"] = bounds
    try:
        yield
    finally:
        names["START"], names["END"] = saved


def collect(files, zone=UTC, bounds=None, script=coverage):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        write_logs(root, files)
        with window_bounds(script["collect"], bounds):
            return script["collect"](root, zone)


# --------------------------------------------------------------------------- #
# Journal helpers
# --------------------------------------------------------------------------- #
T0 = int(START.timestamp()) * 1_000_000 + 3_600_000_000  # one hour into the window, in µs


def entry(message, offset_s=0.0, pid="4242", boot="boot-a", comm="sshd", cursor=None):
    stamp = T0 + round(offset_s * 1_000_000)
    return json.dumps({
        "__CURSOR": cursor or f"s=synthetic;t={stamp};p={pid}",
        "__REALTIME_TIMESTAMP": str(stamp),
        "_BOOT_ID": boot, "_PID": pid, "_COMM": comm, "SYSLOG_IDENTIFIER": comm,
        "MESSAGE": message,
    })


def key(state, user="demo", address=ADDR_A, port=50001):
    return f"{state} publickey for {user} from {address} port {port} ssh2: ED25519 SHA256:synthetic"


summarize = journal["summarize"]
CATEGORY_LABELS = (*journal["CATEGORIES"], "other_sshd", "other_unit_entries", "unreadable_message")
PAIRS = "accepted_after_rejected_key_120s"


def run_journal_main(lines, returncode=0):
    """Run ssh-journal-summary.main() against a stub journalctl and a frozen clock."""
    calls = []

    class FakePopen:
        def __init__(self, command, stdout=None, stderr=None):
            calls.append(list(command))
            self.stdout = iter(line.encode() + b"\n" for line in lines)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def wait(self):
            return returncode

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return END.astimezone(tz)

    names = journal["main"].__globals__
    saved = {name: names[name] for name in ("subprocess", "datetime")}
    names["subprocess"] = SimpleNamespace(Popen=FakePopen, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL)
    names["datetime"] = Frozen
    out, code = io.StringIO(), None
    try:
        with contextlib.redirect_stdout(out):
            journal["main"]()
    except SystemExit as stop:
        code = stop.code
    finally:
        names.update(saved)
    return calls, out.getvalue(), code


# =========================================================================== #
class DuplicateRecords(unittest.TestCase):
    """Duplicate records: rotation overlap, restarts, journal re-reads."""

    def test_same_ban_in_plain_and_gz_rotation_double_counted_LIMITATION(self):
        """R-12: fail2ban.log.1 and fail2ban.log.1.gz can coexist after an
        interrupted rotation; both match NAME and no deduplication occurs."""
        line = f2b(local(START + timedelta(hours=1), UTC))
        files = {"fail2ban.log.1": [line], "fail2ban.log.1.gz": [line], "fail2ban.log": []}
        for script in (coverage, window):
            report = collect(files, script=script)
            self.assertEqual(report["log_files"], 3)
            self.assertEqual(report["ban"], 2)
            self.assertEqual(report["unique_ban_addresses"], 1)
        report = collect(files)
        self.assertEqual(report["addresses_with_multiple_bans"], 1)
        self.assertEqual(report["additional_ban_records"], 1)

    def test_duplicate_line_within_one_file_double_counted_LIMITATION(self):
        """R-12: identical byte-for-byte records are each counted."""
        line = f2b(local(START + timedelta(hours=1), UTC), "Found", suffix=" - 2026-12-11 07:01:59")
        self.assertEqual(collect({"fail2ban.log": [line, line]})["found"], 2)

    def test_found_replayed_after_restart_counted_twice_LIMITATION(self):
        """R-7: after a restart Fail2ban can re-read recent journal entries and
        log Found again for the same event; the collector keys on write time,
        so the re-read record counts a second time."""
        event = " - 2026-12-12 10:00:00"
        first = f2b(datetime(2026, 12, 12, 10, 0, 1), "Found", suffix=event)
        reread = f2b(datetime(2026, 12, 12, 10, 4, 0), "Found", suffix=event)
        self.assertEqual(collect({"fail2ban.log": [first, reread]})["found"], 2)

    def test_ipv6_textual_forms_normalised(self):
        """Behaviour: different spellings of one IPv6 address collapse."""
        when = local(START + timedelta(hours=1), UTC)
        lines = [f2b(when, address="2001:db8:0:0::10"), f2b(when + MS, address="2001:DB8::10")]
        report = collect({"fail2ban.log": lines})
        self.assertEqual((report["ban"], report["unique_ban_addresses"]), (2, 1))

    def test_ipv4_mapped_ipv6_counted_as_distinct_address_LIMITATION(self):
        """R-13: ::ffff:192.0.2.10 and 192.0.2.10 are one host but two addresses."""
        when = local(START + timedelta(hours=1), UTC)
        lines = [f2b(when, address=ADDR_A), f2b(when + MS, address="::ffff:" + ADDR_A)]
        report = collect({"fail2ban.log": lines})
        self.assertEqual(report["unique_ban_addresses"], 2)
        self.assertEqual(report["addresses_with_multiple_bans"], 0)

    def test_duplicate_journal_entry_counted_twice_LIMITATION(self):
        """R-12: the same journal entry (same __CURSOR) delivered twice is
        counted twice; __CURSOR is always emitted but never used."""
        line = entry(f"Invalid user admin from {ADDR_B} port 40000", cursor="s=dup;i=1")
        counts = summarize([line, line])
        self.assertEqual((counts["journal_entries"], counts["invalid_user_message"]), (2, 2))

    def test_duplicate_journal_pair_not_double_counted(self):
        """Behaviour: a duplicated rejection or acceptance does not inflate the
        pair counter, because acceptance pops the pending rejection."""
        failed, accepted = entry(key("Failed")), entry(key("Accepted"), 5)
        counts = summarize([failed, failed, accepted, accepted])
        self.assertEqual(counts[PAIRS], 1)
        self.assertEqual((counts["rejected_key"], counts["accepted_key"]), (2, 2))


# =========================================================================== #
class TimezoneConversion(unittest.TestCase):
    """Local-time Fail2ban stamps versus UTC journal epochs."""

    def test_fixed_offset_zone_window_edges(self):
        """Behaviour: a +09:00 zone stamp equal to START is included and the
        millisecond before it is not; first_log_utc reports exact UTC."""
        tokyo = ZoneInfo("Asia/Tokyo")
        lines = [f2b(local(START - MS, tokyo), address=ADDR_B), f2b(local(START, tokyo))]
        report = collect({"fail2ban.log": lines}, zone=tokyo)
        self.assertEqual(report["ban"], 1)
        self.assertEqual(report["first_log_utc"], (START - MS).isoformat())

    def test_zone_mismatch_moves_records_across_window_LIMITATION(self):
        """R-8: the same file read with a different zone than the one Fail2ban
        logged in moves records in or out of the window. The collector trusts
        /etc/localtime; Fail2ban uses its own process TZ from start-up."""
        lines = [f2b(datetime(2026, 12, 11, 10, 0, 0))]  # naive wall-clock stamp
        self.assertEqual(collect({"fail2ban.log": lines}, zone=UTC)["ban"], 1)            # 10:00Z, inside
        self.assertEqual(collect({"fail2ban.log": lines}, zone=ZoneInfo("Asia/Tokyo"))["ban"], 0)  # 01:00Z, outside

    def test_dst_repeated_hour_maps_both_to_first_occurrence_LIMITATION(self):
        """R-9: in the repeated fall-back hour both 01:30 stamps become 05:30Z
        (fold=0). The second, really 06:30Z, is shifted an hour early and falls
        out of a window that contains it."""
        new_york = ZoneInfo("America/New_York")
        early = datetime(2026, 11, 1, 5, 30, tzinfo=UTC)   # 01:30 EDT
        late = datetime(2026, 11, 1, 6, 30, tzinfo=UTC)    # 01:30 EST
        self.assertEqual(local(early, new_york), local(late, new_york))
        lines = [f2b(local(early, new_york), address=ADDR_B), f2b(local(late, new_york))]
        bounds = (datetime(2026, 11, 1, 6, 0, tzinfo=UTC), datetime(2026, 11, 1, 7, 0, tzinfo=UTC))
        report = collect({"fail2ban.log": lines}, zone=new_york, bounds=bounds)
        self.assertEqual(report["ban"], 0)                       # truth: 1
        self.assertEqual(report["last_log_utc"], early.isoformat())  # truth: late

    def test_dst_nonexistent_local_time_accepted_silently_LIMITATION(self):
        """R-9: a spring-forward gap stamp (02:30 does not exist) is accepted
        without a diagnostic and resolved with the pre-transition offset."""
        lines = [f2b(datetime(2026, 3, 8, 2, 30))]
        report = collect({"fail2ban.log": lines}, zone=ZoneInfo("America/New_York"))
        self.assertEqual(report["first_log_utc"], "2026-03-08T07:30:00+00:00")

    def test_no_iana_zone_changes_offset_during_published_span(self):
        """Bounds R-9's effect on the published figures: with this machine's
        tzdata, no IANA zone changes UTC offset between the first parseable
        record (2026-11-15) and the window end, so DST cannot have moved any
        published count. Re-check if tzdata changes."""
        begin = datetime(2026, 11, 15, 0, 0, tzinfo=UTC)
        moments = [begin + timedelta(minutes=30 * i)
                   for i in range(int((END + timedelta(hours=1) - begin) / timedelta(minutes=30)))]
        changed = []
        for name in sorted(available_timezones()):
            zone = ZoneInfo(name)
            offsets = {moment.astimezone(zone).utcoffset() for moment in moments}
            if len(offsets) > 1:
                changed.append(name)
        self.assertEqual(changed, [])

    def test_fraction_parsing(self):
        """Behaviour (Python >= 3.11): ',5' is half a second; a stamp with no
        fraction parses. On 3.9/3.10 the no-fraction case raises (R-14)."""
        base = START + timedelta(hours=2)
        body = f" fail2ban.actions        [711]: NOTICE  [sshd] Ban {ADDR_A}\n"
        lines = [base.strftime("%Y-%m-%d %H:%M:%S") + ",5" + body,
                 (base + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S") + body]
        report = collect({"fail2ban.log": lines})
        self.assertEqual(report["first_log_utc"], (base + timedelta(milliseconds=500)).isoformat())
        self.assertEqual(report["ban"], 2)

    def test_journal_query_uses_utc_epochs_aligned_with_fail2ban_window(self):
        """Behaviour: with the clock frozen at the published END, the journal
        query spans exactly 604,800 s as UTC epochs and prints the same
        bounds the Fail2ban scripts hard-code. No journalctl is executed."""
        calls, out, code = run_journal_main([entry(key("Accepted"))])
        self.assertIsNone(code)
        command = calls[0]
        since = int(command[command.index("--since") + 1].lstrip("@"))
        until = int(command[command.index("--until") + 1].lstrip("@"))
        self.assertEqual((since, until), (int(START.timestamp()), int(END.timestamp())))
        self.assertIn(f"start_utc {START.isoformat()}\n", out)
        self.assertIn(f"end_utc {END.isoformat()}\n", out)
        for script in (coverage, window):
            self.assertEqual((script["START"], script["END"]), (START, END))

    def test_journal_query_failure_prints_nothing(self):
        """Behaviour: a non-zero journalctl exit yields no partial counts."""
        calls, out, code = run_journal_main([entry(key("Accepted"))], returncode=1)
        self.assertEqual(out, "")
        self.assertIn("No partial results", code)


# =========================================================================== #
class ObservationWindowBoundaries(unittest.TestCase):

    def test_window_is_closed_at_both_ends(self):
        """Behaviour: START and END are both included; ±1 ms is not."""
        lines = [f2b(local(moment, UTC)) for moment in (START - MS, START, END, END + MS)]
        self.assertEqual(collect({"fail2ban.log": lines})["ban"], 2)

    def test_adjacent_windows_double_count_boundary_record_LIMITATION(self):
        """R-10: with closed intervals, a record stamped exactly at END belongs
        to this week and to a following week that starts at END."""
        files = {"fail2ban.log": [f2b(local(END, UTC))]}
        this_week = collect(files)["ban"]
        next_week = collect(files, bounds=(END, END + timedelta(days=7)))["ban"]
        self.assertEqual(this_week + next_week, 2)

    def test_edge_gaps_reproduce_published_573_42_seconds(self):
        """Behaviour: a final record at 05:52:25.580Z yields the published gap."""
        last = datetime(2026, 12, 18, 5, 52, 25, 580000, tzinfo=UTC)
        lines = [f2b(local(START - timedelta(days=26), UTC)), f2b(local(last, UTC))]
        report = collect({"fail2ban.log": lines})
        self.assertEqual(report["end_unbracketed_seconds"], 573.42)
        self.assertEqual(report["start_unbracketed_seconds"], 0.0)
        self.assertEqual(report["log_span_covers_both_edges"], 0)

    def test_edge_flag_ignores_interior_gaps_and_other_jails_LIMITATION(self):
        """R-11: two records from another jail at START and END set the
        coverage flag although nothing at all was logged in between."""
        lines = [f2b(local(START, UTC), jail="recidive"), f2b(local(END, UTC), jail="recidive")]
        report = collect({"fail2ban.log": lines})
        self.assertEqual(report["log_span_covers_both_edges"], 1)
        self.assertEqual((report["ban"], report["found"]), (0, 0))

    def test_found_assigned_by_write_time_not_event_time_LIMITATION(self):
        """R-7: a Found written 2 s after START for an event 10 min before
        START is counted inside the window."""
        before = (START - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        lines = [f2b(local(START + timedelta(seconds=2), UTC), "Found", suffix=f" - {before}")]
        self.assertEqual(collect({"fail2ban.log": lines})["found"], 1)

    def test_pairing_bounds(self):
        """Behaviour: negative deltas, other boots, ports and users never pair."""
        cases = [
            ([entry(key("Accepted"), 0), entry(key("Failed"), 5)], 0),                      # out of order
            ([entry(key("Failed"), 0, boot="a"), entry(key("Accepted"), 5, boot="b")], 0),  # reboot
            ([entry(key("Failed", port=1)), entry(key("Accepted", port=2), 5)], 0),          # other port
            ([entry(key("Failed", user="x")), entry(key("Accepted", user="y"), 5)], 0),      # other user
            ([entry(key("Failed")), entry(key("Accepted"), 120)], 1),                        # inclusive edge
        ]
        for lines, expected in cases:
            self.assertEqual(summarize(lines)[PAIRS], expected)


# =========================================================================== #
class SessionCorrelation(unittest.TestCase):

    def test_several_rejected_keys_then_accept_is_one_pair(self):
        """Behaviour: the counter counts connections, not rejected keys."""
        lines = [entry(key("Failed"), 0), entry(key("Failed"), 1), entry(key("Accepted"), 2)]
        counts = summarize(lines)
        self.assertEqual((counts["rejected_key"], counts[PAIRS]), (2, 1))

    def test_replay_fixture_shape_is_detectable_when_logged(self):
        """Behaviour: the replay's three reject/accept sessions, if logged at
        INFO, would produce three pairs."""
        lines = []
        for i in range(3):
            pid, port = str(5000 + i), 51000 + i
            lines += [entry(key("Failed", port=port), 30 * i, pid=pid),
                      entry(key("Accepted", port=port), 30 * i + 1, pid=pid)]
        self.assertEqual(summarize(lines)[PAIRS], 3)

    def test_cross_connection_rejections_are_invisible_to_pairing_LIMITATION(self):
        """R-17: Fail2ban counts per address across connections. Two rejected
        keys in one connection and an acceptance in the next connection
        30 s later give zero pairs, although publickey=any would count both
        rejections against the address that then logs in."""
        lines = [entry(key("Failed", port=50001), 0, pid="1"), entry(key("Failed", port=50001), 1, pid="1"),
                 entry(key("Accepted", port=50002), 30, pid="2")]
        counts = summarize(lines)
        self.assertEqual((counts["rejected_key"], counts[PAIRS]), (2, 0))

    def test_invalid_user_key_failure_is_unpaired_format(self):
        """Behaviour: 'for invalid user NAME' does not fit KEY and is flagged."""
        message = f"Failed publickey for invalid user oracle from {ADDR_B} port 40000 ssh2: RSA SHA256:x"
        counts = summarize([entry(message)])
        self.assertEqual((counts["rejected_key"], counts["unpaired_format"]), (1, 1))


# =========================================================================== #
class FalsePositiveClassification(unittest.TestCase):

    def test_failure_relevant_messages_land_in_residual_LIMITATION(self):
        """R-5: messages that indicate authentication failure, or that
        Fail2ban modes match, are reported as 'other_sshd', so 'all remaining
        categories combined: 0' does not mean no failure-like messages."""
        messages = [
            f"error: maximum authentication attempts exceeded for demo from {ADDR_A} port 1 ssh2 [preauth]",
            f"Disconnecting authenticating user demo {ADDR_A} port 1: Too many authentication failures [preauth]",
            f"Postponed publickey for demo from {ADDR_A} port 1 ssh2 [preauth]",
            f"error: kex_exchange_identification: Connection closed by remote host",
            f"banner exchange: Connection from {ADDR_B} port 2: invalid format",
            f"Unable to negotiate with {ADDR_B} port 3: no matching host key type found. Their offer: ssh-rsa [preauth]",
            f"pam_unix(sshd:session): session opened for user demo(uid=1000) by (uid=0)",
        ]
        counts = summarize([entry(message, i) for i, message in enumerate(messages)])
        self.assertEqual(counts["other_sshd"], len(messages))
        failure_labels = ("rejected_key", "rejected_password", "other_failed", "pam_failure")
        self.assertEqual(sum(counts[label] for label in failure_labels), 0)

    def test_one_connection_produces_several_category_lines_LIMITATION(self):
        """R-4: one invalid-user connection yields three category entries."""
        messages = [f"Invalid user admin from {ADDR_B} port 40000",
                    f"Received disconnect from {ADDR_B} port 40000:11: Bye Bye [preauth]",
                    f"Disconnected from invalid user admin {ADDR_B} port 40000 [preauth]"]
        counts = summarize([entry(message, i) for i, message in enumerate(messages)])
        self.assertEqual((counts["invalid_user_message"], counts["connection_closed"]), (1, 2))

    def test_category_reconciliation_holds_for_any_input(self):
        """R-3: categories sum to journal_entries for arbitrary input, so the
        published reconciliation is an invariant of the code and cannot detect
        missing or duplicated records. Seeded for reproducibility."""
        rng = random.Random(20261218)
        prefixes = [*(p for v in journal["CATEGORIES"].values() for p in ((v,) if isinstance(v, str) else v)),
                    "error: ", "Server listening ", "", "Accepted keyboard-interactive/pam "]
        lines = []
        for i in range(2000):
            message = rng.choice(prefixes) + rng.choice(["", f"for demo from {ADDR_A} port {i} ssh2", "x"])
            if rng.random() < 0.02:
                message = [104, 105]                                   # non-UTF-8 → JSON array
            lines.append(entry(message, i, pid=str(rng.randint(1, 9)),
                               comm=rng.choice(["sshd", "sshd", "sshd-session", "systemd"])))
        lines += lines[:100]                                           # duplicates
        counts = summarize(lines)
        self.assertEqual(sum(counts[label] for label in CATEGORY_LABELS), counts["journal_entries"])
        self.assertEqual(counts["journal_entries"], 2100)

    def test_ban_message_variants(self):
        """Behaviour: only '[sshd] Ban' feeds unique addresses; restores, other
        jails, 'Increase Ban' and 'already banned' are excluded or separate."""
        when = local(START + timedelta(hours=3), UTC)
        lines = [f2b(when, "Ban", ADDR_A),
                 f2b(when + MS, "Restore Ban", ADDR_B),
                 f2b(when + 2 * MS, "Increase Ban", ADDR_V6),
                 f2b(when + 3 * MS, "Ban", ADDR_B, jail="recidive"),
                 f2b(when + 4 * MS, "Ban", ADDR_B, jail="sshd-ddos"),
                 f2b(when + 5 * MS, "Ban", ADDR_A).replace(f"Ban {ADDR_A}", f"{ADDR_A} already banned")]
        report = collect({"fail2ban.log": lines})
        self.assertEqual((report["ban"], report["restore_ban"], report["unique_ban_addresses"]), (1, 1, 1))


# =========================================================================== #
class RotationAssumptions(unittest.TestCase):

    def test_dateext_and_non_gzip_rotations_silently_excluded_LIMITATION(self):
        """R-12: logrotate 'dateext' names and xz/bz2/zst compression do not
        match NAME; their records vanish without a diagnostic."""
        inside = f2b(local(START + timedelta(days=2), UTC))
        files = {"fail2ban.log": [f2b(local(START + timedelta(days=5), UTC))],
                 "fail2ban.log-20261213": [inside], "fail2ban.log-20261206.gz": [inside],
                 "fail2ban.log.2.xz": [inside], "fail2ban.log.3.bz2": [inside]}
        report = collect(files)
        self.assertEqual((report["log_files"], report["ban"]), (1, 1))

    def test_debian_default_rotation_set_is_read(self):
        """Behaviour: weekly/rotate 4/delaycompress gives five files, all read."""
        files = {"fail2ban.log": [f2b(local(START + timedelta(days=6), UTC))],
                 "fail2ban.log.1": [f2b(local(START + timedelta(days=1), UTC))]}
        for n in (2, 3, 4):
            files[f"fail2ban.log.{n}.gz"] = [f2b(local(START - timedelta(days=7 * n), UTC))]
        report = collect(files)
        self.assertEqual((report["log_files"], report["ban"]), (5, 2))

    def test_truncated_gzip_fails_closed(self):
        """Behaviour: a partially written archive raises EOFError, which main()
        converts into 'no partial counts printed'."""
        buffer = io.BytesIO()
        with gzip.GzipFile(fileobj=buffer, mode="wb") as stream:
            stream.write(f2b(local(START, UTC)).encode() * 200)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fail2ban.log.2.gz").write_bytes(buffer.getvalue()[:40])
            with self.assertRaises(EOFError):
                coverage["collect"](root, UTC)

    def test_symlinks_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_logs(root, {"fail2ban.log": [f2b(local(START + timedelta(hours=1), UTC))]})
            (root / "fail2ban.log.1").symlink_to(root / "fail2ban.log")
            report = coverage["collect"](root, UTC)
        self.assertEqual((report["log_files"], report["ban"]), (1, 1))


# =========================================================================== #
class PublishedStatistics(unittest.TestCase):
    """Re-derive published figures from the committed CSVs."""

    @staticmethod
    def published():
        import csv
        with (ROOT / "fail2ban.csv").open(encoding="utf-8", newline="") as stream:
            return {row["metric"]: row["value"] for row in csv.DictReader(stream)}

    def test_found_volume_consistent_with_threshold(self):
        """Every Ban needs >= maxretry (3) Found records within findtime, so
        Found >= 3 * Ban up to edge effects (a ban just after START may use
        pre-window Found records). The published figures pass without edge
        allowance; at most 1,933 - 714 = 1,219 Found records were not part
        of a ban-triggering sequence."""
        n = self.published()
        found, ban = int(n["found"]), int(n["ban"])
        self.assertGreaterEqual(found, 3 * ban)
        self.assertEqual(found - 3 * ban, 1219)

    def test_end_gap_probability_under_constant_rate(self):
        """R-1: at the window's own sshd event rate (Found+Ban+Unban per
        604,800 s), a 573.42 s silence has probability ~0.10 under a Poisson
        model, so the gap alone is not anomalous. A silence that extends to a
        later collector run time is: 30 min gives ~0.0008."""
        n = self.published()
        rate = (int(n["found"]) + int(n["ban"]) + int(n["unban"])) / 604800
        self.assertAlmostEqual(math.exp(-rate * float(n["end_unbracketed_seconds"])), 0.1018, places=4)
        self.assertLess(math.exp(-rate * 1800), 0.001)


if __name__ == "__main__":
    unittest.main(verbosity=2)
