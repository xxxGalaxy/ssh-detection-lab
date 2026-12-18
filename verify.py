"""Run offline consistency and collector tests. Never read host logs."""
import csv
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
coverage = runpy.run_path(str(ROOT / "fail2ban-coverage.py"))
journal = runpy.run_path(str(ROOT / "ssh-journal-summary.py"))


def read_rows(name):
    with (ROOT / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


class Study(unittest.TestCase):
    def test_journal_accounting(self):
        rows = read_rows("observations.csv")
        counts = {r["metric"]: int(r["count"]) for r in rows}
        self.assertEqual(len(counts), len(rows))
        self.assertEqual(counts["journal_entries"], 8477)
        self.assertEqual(sum(counts[r["metric"]] for r in rows if r["type"] == "category"), 8477)
        self.assertEqual(counts["rejected_key"], 0)
        self.assertEqual(counts["accepted_after_rejected_key_120s"], 0)

    def test_recurrence_and_edges(self):
        rows = read_rows("fail2ban.csv")
        raw = {r["metric"]: r["value"] for r in rows}
        self.assertEqual(len(raw), len(rows))
        first = datetime.fromisoformat(raw.pop("first_log_utc"))
        last = datetime.fromisoformat(raw.pop("last_log_utc"))
        start, end = coverage["START"], coverage["END"]
        self.assertEqual((end - start).total_seconds(), 7 * 86400)
        self.assertEqual(max(0, (first-start).total_seconds()), float(raw.pop("start_unbracketed_seconds")))
        gap = max(0, (end-last).total_seconds())
        self.assertEqual(gap, float(raw.pop("end_unbracketed_seconds")))
        self.assertEqual(gap, 573.42)
        n = {k: int(v) for k, v in raw.items()}
        self.assertEqual(n["log_span_covers_both_edges"], int(first <= start and last >= end))
        self.assertEqual(n["unparsed_ban_address"], 0)
        unique, repeated = n["unique_ban_addresses"], n["addresses_with_multiple_bans"]
        self.assertEqual(n["ban"] - unique, n["additional_ban_records"])
        self.assertEqual((unique - repeated, n["ban"] - (unique - repeated)), (54, 184))
        self.assertEqual(round(100 * repeated / unique, 1), 58.8)
        self.assertEqual(round(100 * n["additional_ban_records"] / n["ban"], 1), 45.0)

    def test_saved_matrix(self):
        rows = read_rows("results.csv")
        self.assertEqual(len(rows), 44)
        self.assertTrue(all(r["check"] == "PASS" for r in rows))
        names = {r["case"] for r in rows}
        self.assertEqual(len(names), 11)
        expected = {(name, limit, filt) for name in names for limit in ("3", "5")
                    for filt in ("sshd", "sshd[publickey=any]")}
        self.assertEqual({(r["case"], r["maxretry"], r["profile"]) for r in rows}, expected)
        tickets = [(r["maxretry"], r["profile"]) for r in rows
                   if r["case"] == "fixed_three_pairs" and r["ticket_source"]]
        self.assertEqual(tickets, [("3", "sshd[publickey=any]")])

    def test_rotation_and_address_normalization(self):
        def record(second, address):
            return (f"2026-12-12 00:00:{second:02d},000 fail2ban.actions [7]: "
                    f"NOTICE [sshd] Ban {address}\n")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with gzip.open(root / "fail2ban.log.1.gz", "wt") as f:
                f.write(record(1, "2001:db8::1"))
            (root / "fail2ban.log").write_text(record(2, "2001:db8:0::1") +
                                               record(3, "192.0.2.1") + record(4, "2001:db8::1"))
            report = coverage["collect"](root, timezone.utc)
        self.assertEqual([report[k] for k in ("log_files", "ban", "unique_ban_addresses",
                          "addresses_with_multiple_bans", "additional_ban_records")], [2, 4, 2, 1, 2])
        self.assertNotIn("2001:db8", str(report))

    def test_session_pairing(self):
        def event(state, micros, pid="1"):
            return json.dumps({"_BOOT_ID": "test", "_PID": pid, "_COMM": "sshd",
                               "__REALTIME_TIMESTAMP": str(micros),
                               "MESSAGE": f"{state} publickey for demo from 192.0.2.1 port 1234 ssh2"})
        for delta, pid, expected in [(120000000, "1", 1), (120000001, "1", 0), (1, "2", 0)]:
            summary = journal["summarize"]([event("Failed", 1), event("Accepted", delta + 1, pid)])
            self.assertEqual(summary["accepted_after_rejected_key_120s"], expected)
            self.assertNotIn("192.0.2.1", str(summary))


if __name__ == "__main__":
    unittest.main(verbosity=2)
