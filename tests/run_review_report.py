"""Run the original and independent-review suites; print a Markdown test report.

Usage, from the repository root:
    python3 -I tests/run_review_report.py > TEST-REPORT.md

Synthetic data only: neither suite reads host logs or runs journalctl. The
report omits wall-clock durations so that two runs on the same commit and
interpreter produce identical bodies apart from the run date.
"""
import hashlib
import io
import platform
import runpy
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITES = (("verify.py", ROOT / "verify.py", ("Study",)),
          ("tests/test_independent_review.py", ROOT / "tests" / "test_independent_review.py",
           ("DuplicateRecords", "TimezoneConversion", "ObservationWindowBoundaries",
            "SessionCorrelation", "FalsePositiveClassification", "RotationAssumptions",
            "PublishedStatistics")))
HASHED = ("fail2ban-coverage.py", "fail2ban-window.py", "ssh-journal-summary.py", "replay.py",
          "verify.py", "fail2ban.csv", "observations.csv", "results.csv",
          "tests/test_independent_review.py", "tests/run_review_report.py")


class Recorder(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []

    def _row(self, test, outcome):
        self.rows.append((type(test).__name__, test._testMethodName, outcome))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._row(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._row(test, "FAIL")

    def addError(self, test, err):
        super().addError(test, err)
        self._row(test, "ERROR")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._row(test, "skip")


def git(*args):
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def main():
    print("# Test report: SSH detection lab independent review\n")
    print(f"- Run date (UTC): {datetime.now(timezone.utc).date().isoformat()}")
    print(f"- Command: `python3 -I tests/run_review_report.py`")
    print(f"- Git commit: `{git('rev-parse', 'HEAD')}`"
          + (" (working tree has uncommitted changes)" if git("status", "--porcelain") else ""))
    print(f"- Python: {platform.python_implementation()} {platform.python_version()}")
    print(f"- OS: {platform.system()} {platform.machine()}")
    try:
        tzdata = Path("/usr/share/zoneinfo/+VERSION").read_text().strip()
    except OSError:
        tzdata = "unknown"
    print(f"- System tzdata: {tzdata}")
    print("- Data: synthetic only (RFC 5737/3849 documentation addresses); no host logs, journal or configuration read\n")

    print("## Input file hashes (SHA-256)\n")
    print("| File | SHA-256 |\n|---|---|")
    for name in HASHED:
        print(f"| `{name}` | `{hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}` |")

    totals = {}
    failures = []
    for label, path, classes in SUITES:
        names = runpy.run_path(str(path))
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(names[c]) for c in classes)
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0, resultclass=Recorder).run(suite)
        print(f"\n## Suite: `{label}`\n")
        print("| Class | Test | Result |\n|---|---|---|")
        for cls, method, outcome in result.rows:
            print(f"| {cls} | `{method}` | {outcome} |")
        totals[label] = (result.testsRun, len(result.failures), len(result.errors), len(result.skipped))
        failures += [(test.id(), trace) for test, trace in result.failures + result.errors]

    print("\n## Summary\n")
    print("| Suite | Run | Failures | Errors | Skipped |\n|---|---:|---:|---:|---:|")
    for label, (run, fail, err, skip) in totals.items():
        print(f"| `{label}` | {run} | {fail} | {err} | {skip} |")
    limitation = sum(1 for _, path, _ in SUITES[1:] for line in path.read_text().splitlines()
                     if line.lstrip().startswith("def test_") and "_LIMITATION(" in line)
    print(f"\n{limitation} passing tests named `*_LIMITATION` pin current behaviour that "
          "INDEPENDENT-REVIEW.md classifies as a defect or inference limit; they are "
          "expected to fail once the corresponding fix lands.")
    if failures:
        print("\n## Failure details\n")
        for name, trace in failures:
            print(f"### {name}\n\n```\n{trace}```\n")
    print("\nNot executed: `replay.py` (needs `dpkg-deb` and the Debian Fail2ban 1.0.2-2 package; "
          "`results.csv` was checked only for internal consistency by `verify.py`).")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
