# SSH detection lab

**Can a client that eventually authenticates trigger a Fail2ban ticket?** Yes, in a controlled replay. We supplied three synthetic sessions from one address, each with a logged key rejection followed by a success. Only the broader filter at the lower threshold produced a ticket. Whether a production SSH server would log those rejections is a separate question. No live false positive was established.

**Operational decision · 18 December 2026** — Keep the current jail unchanged. Check which failures the running filter counts and how much the server logs before broadening the rule.

| Fixed input · three rejection/success pairs | Three failures in 600 s | Five failures in 600 s |
|---|---:|---:|
| Debian stock sshd filter | 0 tickets | 0 tickets |
| sshd with `publickey=any` | 1 ticket | 0 tickets |

The replay continues through the final success even after a ticket is generated. It never enforces a ban. See the [protocol](offline.md) and [full test matrix](results.csv).

## Review and replication · 18 December 2026

The owner used Claude Code to review the [original study](https://github.com/xxxGalaxy/ssh-detection-lab/tree/004ae77629b9054d1dad1e18d3343b17767019f3). The [review](INDEPENDENT-REVIEW.md) records 18 observations and recommendations about measurement and interpretation. Its severity labels describe the potential impact on conclusions. The review used synthetic inputs and published aggregates. It had no access to the server.

| Check | Result | Evidence |
|---|---|---|
| Original checks and new review tests | 5 + 35 passed on macOS and Linux | [Mac report](TEST-REPORT.md) · [Linux replication](REPLICATION.md) |
| Packaged Fail2ban replay | 44 checks passed on Linux, output identical to the stored CSV | [Method](offline.md) · [Results](results.csv) |

**15 tests record known limitations.** A passing `*_LIMITATION` test reproduces the current behavior. For example, the same record in a plain rotation and its gzip copy can appear to be a repeat ban. The field data cannot establish whether that happened. The [review files](https://github.com/xxxGalaxy/ssh-detection-lab/commit/11140915c39d1632c9adf3e5a470a39600f45e82) preserve the original findings. [Replication notes](REPLICATION.md#how-to-interpret-the-review) qualify several inferences. The collectors, field counts and policy remain unchanged.

## Verify locally

From the repository root on Linux with Python 3.12 and system time zone data, run the following checks. On macOS use `shasum -a 256 -c SHA256SUMS` for the manifest.

```sh
sha256sum -c SHA256SUMS
python3 -I tests/run_review_report.py > /tmp/ssh-review-rerun.md
```

The report runner includes `verify.py` and the 35 review tests. It reads synthetic fixtures and published data, and needs no server access. Run the [Debian replay](offline.md#reproduction) separately. Keep generated output separate from the original Mac report.

## Field observations

The server owner ran [the collector](ssh-journal-summary.py) on their own Debian host. The query requested 2026-12-11 06:01:59 through 2026-12-18 06:01:59 UTC. The [aggregate counts](observations.csv) were transcribed from the supplied terminal output. The classifier assigns each of the 8,477 returned entries to one category. This arithmetic check excludes diagnostic counters and cannot detect gaps or duplicate inputs. Journal retention across the requested interval was not verified.

| Journal category | Entries |
|---|---:|
| Closed, disconnected, or reset | 5,845 |
| Invalid username | 1,905 |
| Other sshd messages | 725 |
| Accepted public key | 2 |
| All remaining categories combined | 0 |

The collector queries ssh.service in JSON format and uses message prefixes. It checks for an accepted key within 120 seconds of a rejection under the same boot ID, process ID, user, address and port. Neither a rejected key nor such a pair was recorded by this classifier. Zero matches can reflect logging verbosity or message format. The 725 residual messages need further categorization. An invalid-user entry and a disconnection can refer to one connection. These aggregates cannot identify unique attempts, prove that either login was authorized, or measure detection accuracy.

## Fail2ban event evidence

The owner ran the [initial counter](fail2ban-window.py) and a [follow-up coverage check](fail2ban-coverage.py) against five files including eligible rotations. The overlapping counters agreed. The table uses the follow-up output. The check used the same UTC bounds as the journal query and interpreted file timestamps in the server's local time zone. [Transcribed counters](fail2ban.csv) reflect the available parseable records for the sshd jail.

| Metric | Observed |
|---|---:|
| Found | 1,933 |
| Ban | 238 |
| Unique addresses in Ban events | 131 |
| Addresses appearing in at least two Ban records | 77 of 131 (58.8%) |
| Ban records beyond the first for each address | 107 of 238 (45.0%) |
| Unban | 239 |
| Restore Ban / Reban | 0 / 0 |
| Matched action-error messages / unparsed ban addresses | 0 / 0 |

**How to read the repeat counts.** Exactly 54 addresses appeared once (131 − 77). The remaining 77 account for 184 Ban records (238 − 54). Counting just the records after each address's first gives 107 (184 − 77). The collector normalizes address representations but does not remove overlapping lines across rotated files. These counts describe records. Shared addresses and address changes prevent an inference about individual people.

**Time coverage.** Across all jails, the first parseable timestamp was 2026-11-15 08:00:06.863 UTC and the last was 2026-12-18 05:52:25.580 UTC. This brackets the start and falls **573.42 seconds** short of the requested end. The run time was not recorded. The 9 minutes and 33.42 seconds measure only the distance to the requested endpoint. A quiet interval, missing records and clock interpretation remain possible explanations. Even a fully bracketed interval would not establish continuity. No extrapolation was applied.

Unban events can refer to bans that predate the window. No per-address pairing was available. The zero action-error counter covers a specific message pattern only. No packet-level enforcement was tested.

The journal collector selects ssh.service and categorizes text prefixes. The running jail reported a journal selector of `_SYSTEMD_UNIT=sshd.service + _COMM=sshd`. The two selections and counting methods can differ. A Found record is not a unique connection or ground-truth incident. Neither the 1,905 invalid-user messages nor the 1,933 Found events give a denominator for a detection rate. The separate live snapshot (5,785 cumulative failures, 643 cumulative bans, 4 currently banned) has an unknown start time and is excluded from the interval totals.

## Comparison and next measurement

The owner observed `sshd -T` reporting INFO logging, public-key authentication enabled, password authentication disabled and MaxAuthTries 3. The SSH setting applies to a connection and is distinct from the jail's retry threshold. The owner observed Fail2ban 1.0.2-2 with maxretry 3, findtime 600 seconds and configured bantime 3,600 seconds. The packaged filter file matched by hash. The active jail can also depend on overrides. The [offline protocol](offline.md) and [44 checks](results.csv) use synthetic input and the matching Debian package. Their outputs describe candidate tickets. No host logs were replayed and no firewall action was evaluated.

Privately verify the two accepted logins against the owner's access history. Check rotation overlap, time zone and the effective filter before extrapolating to the entire week. A defensible live false-positive rate would additionally require labeled legitimate sessions and a link to the corresponding actions.

## Reproducibility and privacy

Run the offline checks as described in offline.md. On an authorized host, running `python3 -I ssh-journal-summary.py` with journal read access summarizes a new rolling week. Repeating that command later changes the time interval. Both Fail2ban scripts retain the original fixed UTC bounds. Align both windows before making any new comparison. Historical inputs are excluded. No real addresses, account names or key fingerprints are included. Addresses in the synthetic fixtures are reserved for documentation.

The project owner supplied host configuration observations and executed the field measurement. OpenAI Codex assisted with code and documentation, ran the synthetic comparisons and prepared this analysis. Claude Code produced the follow-up review, its tests and the Mac report. Codex reran the tests and packaged replay on Linux. No independent field audit was performed.

[Debian jail settings](https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html) · [OpenSSH logging](https://manpages.debian.org/bookworm/openssh-server/sshd_config.5.en.html) · [Journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
