# SSH detection lab

**Would counting every rejected public key cause Fail2ban to flag a client that eventually authenticates?** In a controlled replay, three sessions from one source each offered a rejected key and then an accepted one. Only the broader filter at a three-failure threshold produced a candidate ban. The host's seven-day journal summary contained no rejected-key messages, so the replay cannot establish a live false positive.

**Operational decision · 18 December 2026** — Keep the current jail unchanged. Check which failures the running filter counts and how much the server logs before broadening the rule.

| Fixed input · three rejection/success pairs | Three failures in 600 s | Five failures in 600 s |
|---|---:|---:|
| Debian stock sshd filter | 0 tickets | 0 tickets |
| sshd with `publickey=any` | 1 ticket | 0 tickets |

The replay continues through the final success even after a ticket is generated. It never enforces a ban. See the [protocol](offline.md) and [full test matrix](results.csv).

## Verify locally

Run `python3 -I verify.py` from the repository root with Python 3.11 or 3.12. This checks the published arithmetic, the saved comparison matrix and synthetic collector examples. It needs no server access. To exercise the packaged Fail2ban code itself, follow the [replay instructions](offline.md#reproduction). On Linux, `sha256sum -c SHA256SUMS` checks the release files for accidental changes.

## Field observations

The server owner ran [the collector](ssh-journal-summary.py) on their own Debian host. The summary covered 2026-12-11 06:01:59 through 2026-12-18 06:01:59 UTC. The [aggregate counts](observations.csv) were transcribed from the supplied terminal output. All 8,477 entries reconcile across the mutually exclusive categories. Diagnostic counters are excluded from that sum.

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

**Time coverage.** Across all jails, the first parseable timestamp was 2026-11-15 08:00:06.863 UTC and the last was 2026-12-18 05:52:25.580 UTC. This brackets the start and falls **573.42 seconds** short of the requested end. The final 9 minutes and 33.42 seconds could reflect a quiet interval, missing records or clock interpretation. Even a fully bracketed interval would not establish continuity. No extrapolation was applied.

Unban events can refer to bans that predate the window. No per-address pairing was available. The zero action-error counter covers a specific message pattern only. No packet-level enforcement was tested.

The journal collector selects ssh.service and categorizes text prefixes. The running jail reported a journal selector of `_SYSTEMD_UNIT=sshd.service + _COMM=sshd`. The two selections and counting methods can differ. A Found record is not a unique connection or ground-truth incident. Neither the 1,905 invalid-user messages nor the 1,933 Found events give a denominator for a detection rate. The separate live snapshot (5,785 cumulative failures, 643 cumulative bans, 4 currently banned) has an unknown start time and is excluded from the interval totals.

## Comparison and next measurement

The owner observed `sshd -T` reporting INFO logging, public-key authentication enabled, password authentication disabled and MaxAuthTries 3. The SSH setting applies to a connection and is distinct from the jail's retry threshold. The owner observed Fail2ban 1.0.2-2 with maxretry 3, findtime 600 seconds and configured bantime 3,600 seconds. The packaged filter file matched by hash. The active jail can also depend on overrides. The [offline protocol](offline.md) and [44 checks](results.csv) use synthetic input and the matching Debian package. Their outputs describe candidate tickets. No host logs were replayed and no firewall action was evaluated.

Privately verify the two accepted logins against the owner's access history. Check rotation overlap, time zone and the effective filter before extrapolating to the entire week. A defensible live false-positive rate would additionally require labeled legitimate sessions and a link to the corresponding actions.

## Reproducibility and privacy

Run the offline checks as described in offline.md. On an authorized host, running `python3 -I ssh-journal-summary.py` with journal read access summarizes a new rolling week. Repeating that command later changes the time interval. Both Fail2ban scripts retain the original fixed UTC bounds. Align both windows before making any new comparison. Historical inputs are excluded. No real addresses, account names or key fingerprints are included. Addresses in the synthetic fixtures are reserved for documentation.

The project owner supplied host configuration observations and executed the field measurement. OpenAI Codex assisted with code and documentation, ran the synthetic comparisons and prepared this analysis. No independent field audit was performed.

[Debian jail settings](https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html) · [OpenSSH logging](https://manpages.debian.org/bookworm/openssh-server/sshd_config.5.en.html) · [Journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
