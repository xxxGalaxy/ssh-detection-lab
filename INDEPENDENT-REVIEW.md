# Independent defensive engineering review

18 December 2026 · Reviewed commit `004ae77` · Reviewer: Claude (Anthropic), at the owner's request

## Scope and method

This review covers the published findings in `README.md` and `offline.md`, the three collectors (`ssh-journal-summary.py`, `fail2ban-window.py`, `fail2ban-coverage.py`), `replay.py`, `verify.py` and the transcribed CSVs.

The review used **synthetic data only**. It did not access the Debian host, its journal, its Fail2ban logs or any live configuration, and it changed none of them. All field figures are taken as transcribed in `observations.csv` and `fail2ban.csv`.

The release files listed in `SHA256SUMS` are unchanged (`shasum -a 256 -c SHA256SUMS`: all OK). The new work is additive:

| File | Purpose |
|---|---|
| `INDEPENDENT-REVIEW.md` | This document |
| `tests/test_independent_review.py` | 35 synthetic regression tests |
| `tests/run_review_report.py` | Runs `verify.py` and the new suite, then prints a Markdown report |
| `TEST-REPORT.md` | Output of the report generator for this review |

**How the tests are organized.** Tests named `*_LIMITATION` pin the code's *current* behaviour in cases this review classes as a defect or a limit on inference. Each one cites a finding ID below. When a fix lands, the matching test should fail and its expectation should be updated. A mutation check confirmed this works. A scratch copy of `fail2ban-coverage.py` was given line de-duplication and a half-open window. Exactly the four tests that cover those behaviours failed, and all others passed.

## Summary

The project is careful. It makes conservative claims, keeps addresses out of its output, fails closed on parse errors, pins hashes, uses documentation-range fixtures and names most of its own limitations. The arithmetic in the README is correct. I re-derived every ratio and difference, and `verify.py` passes.

**The operational decision stands.** Keeping the current jail unchanged is supported. Nothing found here argues for broadening the filter. The most consequential findings concern **what the evidence can show**, not the counts themselves:

1. **R-15.** At `LogLevel INFO`, OpenSSH is expected to log a connection's *first* failed public-key attempt at VERBOSE. So zero `Failed publickey` lines is the expected result whatever clients do. The replay fixture uses one rejected key per connection, which would therefore produce no INFO lines on this host. The modelled false positive needs at least two rejected keys per connection.
2. **R-1.** The 573.42-second end gap understates the silence. `last_log_utc` covers *every* line in the files, and the collector must have run after 06:01:59 UTC. So Fail2ban wrote nothing from 05:52:25.580 until the unrecorded run time. If that span exceeds about 30 minutes, it is improbable at the observed event rate (p < 0.001).
3. **R-2.** The journal collector never verifies that the journal covers the full seven days.
4. **R-17.** The session-pairing diagnostic works per connection. Fail2ban counts per address across connections, so a zero from the diagnostic cannot rule out the false-positive pattern the replay models.

### Findings index

Severity reflects the effect on the published conclusions, not on the host's security.

| ID | Area | Finding | Severity | Test(s) |
|---|---|---|---|---|
| R-1 | Statistics / coverage | End gap measured to END, not to collector run time | Medium | `PublishedStatistics.test_end_gap_probability_under_constant_rate` |
| R-2 | Coverage | Journal retention, reboots and storage not verified | Medium | — (review only) |
| R-3 | Statistics | "All entries reconcile" holds by construction | Low | `test_category_reconciliation_holds_for_any_input` |
| R-4 | Statistics | Journal lines are not connections | Low | `test_one_connection_produces_several_category_lines_LIMITATION` |
| R-5 | Classification | Failure-relevant messages land in `other_sshd` | Low–Medium | `test_failure_relevant_messages_land_in_residual_LIMITATION` |
| R-6 | Statistics | Recurrence figures are window-censored census values; "two identical runs" tests determinism | Info | `test_found_volume_consistent_with_threshold` |
| R-7 | Timestamps | Found and Ban windowed by write time; re-read after restart double counts | Low | `test_found_assigned_by_write_time_not_event_time_LIMITATION`, `test_found_replayed_after_restart_counted_twice_LIMITATION` |
| R-8 | Timestamps | Collector zone (`/etc/localtime`) may differ from Fail2ban's process zone | Low | `test_zone_mismatch_moves_records_across_window_LIMITATION` |
| R-9 | Timestamps | DST fold and gap resolved silently with `fold=0` | Low (no effect on published span) | `test_dst_*`, `test_no_iana_zone_changes_offset_during_published_span` |
| R-10 | Window | Closed interval: adjacent windows double count a boundary record | Low | `test_adjacent_windows_double_count_boundary_record_LIMITATION` |
| R-11 | Coverage | Edge flag ignores interior gaps and is set by any jail | Low (acknowledged in README) | `test_edge_flag_ignores_interior_gaps_and_other_jails_LIMITATION` |
| R-12 | Rotation / duplicates | No deduplication; `dateext`, xz and bz2 rotations silently skipped | Low–Medium | `DuplicateRecords.*`, `test_dateext_and_non_gzip_rotations_silently_excluded_LIMITATION` |
| R-13 | Addresses | IPv4-mapped IPv6 counted as a separate address | Info | `test_ipv4_mapped_ipv6_counted_as_distinct_address_LIMITATION` |
| R-14 | Portability | Python < 3.11 aborts on 1-, 2- or 4/5-digit fractions or none | Info | `test_fraction_parsing` (errors on 3.9) |
| R-15 | False positives | INFO log level hides the first failed key per connection | **High** (interpretation) | — (review only; verify on a test VM) |
| R-16 | Selection | `-u ssh.service` likely misses post-auth sshd messages | Low–Medium | — (review only) |
| R-17 | Correlation | Pairing works per connection; Fail2ban counts per address | Medium | `test_cross_connection_rejections_are_invisible_to_pairing_LIMITATION` |
| R-18 | Replay design | Fixtures omit realistic false-positive shapes | Medium | — (recommendation) |

---

## 1. Statistical validity of the published findings

### Re-derived figures (all correct)

| Published | Re-derivation | OK |
|---|---|---|
| 8,477 entries | 2 + 1,905 + 5,845 + 725 + 0 (others) | ✓ |
| 77 of 131 = 58.8 % | 0.5878 | ✓ |
| 107 of 238 = 45.0 % | 238 − 131 = 107; 0.4496 | ✓ |
| 54 single-ban addresses, 184 records | 131 − 77; 238 − 54 | ✓ |
| 573.42 s / 9 min 33.42 s | 06:01:59 − 05:52:25.580 | ✓ |
| Window = 7 × 86,400 s | `END − START` | ✓ |
| Found ≥ maxretry × Ban | 1,933 ≥ 3 × 238 = 714 | ✓ |

### R-1 · The end gap is understated (Medium)

`fail2ban-coverage.py` computes `first` and `last` over **all** parseable lines before applying the window filter (lines 38–40). So `last_log_utc = 05:52:25.580` is the newest line in the files when the collector ran, not the newest line before END.

END was hard-coded from the journal summary's output, so the collector necessarily ran after 06:01:59 UTC. The real silence therefore runs from 05:52:25.580 to the run time, and the run time was not recorded.

The rate model uses only this window's sshd events: (1,933 Found + 238 Ban + 239 Unban) / 604,800 s = 0.00398 events/s. Other jails and INFO lines only raise the rate, so this is a lower bound. Under a constant-rate Poisson model:

| Silence | P(no sshd event) |
|---|---:|
| 573 s (as published) | 0.10 |
| 15 min | 0.028 |
| 30 min | 0.0008 |
| 60 min | 6 × 10⁻⁷ |

The published 573-second gap alone is unremarkable, and real attack traffic is burstier than Poisson, which makes gaps more likely still. A silence lasting until a later run is not unremarkable. It would point to Fail2ban having stopped writing, a rotation to a name the collector skips (R-12), or a zone interpretation error (R-8). The README's three explanations are right, but the evidence for them depends on the unknown run time.

**Fix.** Emit `collector_run_utc`. Report the newest record at or before END separately from the newest record overall. Also record each file's mtime and its first and last stamps.

### R-2 · Journal coverage is not verified (Medium)

The Fail2ban collector checks its edges, but `ssh-journal-summary.py` checks only that `journal_entries > 0`. The "seven days" of journal data could be partial with no signal from the collector. Causes include journald vacuuming (`SystemMaxUse`/`MaxRetentionSec`), volatile storage with a reboot, or a journal file rotated out.

**Fix.** Print the minimum and maximum `__REALTIME_TIMESTAMP` returned, the number of distinct `_BOOT_ID`s, and `start/end_unbracketed_seconds` matching the Fail2ban script. On the host, a read-only `journalctl --list-boots` and `journalctl --disk-usage` would settle it.

### R-3 · "All 8,477 entries reconcile" holds by construction (Low)

Every parsed entry increments exactly one category before `continue` or fall-through, and any exception aborts the run. The sum therefore equals `journal_entries` for *any* input, including duplicated or missing records. The test runs 2,100 random entries, 100 of them duplicates, and the sum always reconciles.

The reconciliation confirms that the transcription is internally consistent and that no category was dropped. It says nothing about completeness.

**Fix (wording).** "Categories are mutually exclusive and sum to the total by construction."

### R-4 · Journal lines are not connections (Low)

The README already notes that an invalid-user line and a disconnection can describe one connection. In practice one pre-auth connection typically yields **several** `connection_closed` lines, such as `Received disconnect` followed by `Disconnected from`. A synthetic invalid-user connection gives 1 + 2 lines.

The 5,845 : 1,905 ratio (≈ 3.1) is consistent with that. Neither number estimates connections or attempts.

### R-5 · The residual category hides failure-relevant messages (Low–Medium)

These messages all count as `other_sshd`:

- `error: maximum authentication attempts exceeded … [preauth]`
- `Disconnecting authenticating user … Too many authentication failures`
- `Postponed publickey`
- `kex_exchange_identification`
- `Unable to negotiate`

The table row "All remaining categories combined: 0" is accurate but easy to misread as "no other failures". The first two messages are failure evidence, and they are the classic false-positive source for legitimate users with many agent keys (see R-18).

**Fix.** Add categories for `maximum authentication attempts exceeded`, `Disconnecting authenticating user`, `Postponed`, kex and negotiation errors, and session open/close. Report the residual after that.

### R-6 · Census values, censoring and determinism (Info)

- **Censoring.** The 131 / 77 / 107 recurrence figures count *records in one window*. A ban just before START or just after END is invisible, which pushes "appeared once" upward. The percentages are not comparable across windows of different length, and they are not an estimate of attacker persistence. They are not a random sample either, so confidence intervals are not meaningful without a model of week-to-week variation.
- **Found versus Ban.** Each Ban needs at least 3 Found within 600 s. 1,933 ≥ 714 passes with no edge allowance. At most 1,219 Found records were *not* part of a ban-triggering sequence. That is a sizeable sub-threshold population, but without labels it cannot be split into slow scanners and legitimate failures.
- **Unban 239 versus Ban 238.** With a bantime of 3,600 s, Unbans in the window correspond to Bans in [START − 1 h, END − 1 h]. The difference of +1 is consistent with that. Unban says nothing about enforcement.
- **"44 assertions passed on two identical runs".** The replay is deterministic, so a second run tests determinism, not variability. The headline "1 ticket versus 0 tickets" follows from the fixture having 3 events against thresholds of 3 and 5. The informative content is qualitative and comes from the packaged filter itself:
  - the stock filter ignores `Failed publickey`;
  - `publickey=any` counts it;
  - `Accepted` does not reset the count.

  I suggest stating it that way.

## 2. Timestamp handling and log rotation

| Source | Time base | Window | Assessment |
|---|---|---|---|
| Journal | `__REALTIME_TIMESTAMP` (UTC µs), queried as `@epoch` | `journalctl --since/--until` (both inclusive) | Correct, and verified with a stubbed `journalctl` and a frozen clock. Bounds equal the hard-coded Fail2ban bounds exactly. |
| fail2ban.log | Naive local wall clock, millisecond precision | `START <= stamp <= END` after `replace(tzinfo=/etc/localtime)` | Correct for fixed-offset zones (tested at ±1 ms in +09:00). Weaknesses: R-7 to R-10. |

### R-7 · Write time versus event time; restart re-reads (Low)

Fail2ban writes `Found <ip> - <event time>`. The collector windows on the **line's write time** and ignores the event time. Records near START can describe pre-window events. After a restart, Fail2ban can re-read recent journal entries and log `Found` again for the same event, which the collector counts twice.

For this window, `Restore Ban = 0` with bans active most of the week suggests there was no restart, so the effect on the published numbers is probably nil.

**Fix.** Parse the event-time suffix of `Found` records, window on it, and de-duplicate on (jail, address, event time).

### R-8 · Zone of the reader versus the writer (Low)

The collector converts with `/etc/localtime` as read at run time. Fail2ban stamps with its *own* process zone, fixed when it started. A `TZ=` in the unit, or a zone change since start-up, shifts every record by the offset difference. In the test, the same file read as UTC and as Asia/Tokyo moves a record across the window edge.

The README already lists "clock interpretation".

**Fix.** Record the Fail2ban process's `TZ` and start time alongside the zone used. For future collection, consider `logtarget = SYSTEMD-JOURNAL`, which gives UTC epochs. That is a configuration change and is for the owner to decide.

### R-9 · DST is resolved silently (Low; no effect on the published figures)

`replace(tzinfo=zone)` uses `fold=0`. In a fall-back hour, the second 01:30 maps to the first, one hour early, and a record inside a window can drop out of it. A spring-forward gap time is accepted without any diagnostic.

**Bound.** With tzdata 2026f, **no IANA zone changes its UTC offset between 2026-11-15 and 2026-12-18**. The test checks all 598 zones at 30-minute steps. The published figures cannot have been affected. The defect is latent for future windows.

**Fix.** For each stamp, compare `utcoffset()` under `fold=0` and `fold=1`. Count `ambiguous_or_nonexistent_local_stamps`. Within a file, resolve folds by monotonic ordering or refuse the window.

### R-10 · Closed interval (Low)

Both collectors include START and END. A future week that starts at this END would count a record stamped exactly at END twice. Use the half-open interval `[START, END)`. Apply the same convention to the journal by filtering on `__REALTIME_TIMESTAMP < END` in the collector, not only through `--until`.

### R-11 · The edge flag is not continuity (Low; acknowledged)

`first` and `last` come from any jail and any line. In the test, two `[recidive]` lines at START and END set `log_span_covers_both_edges = 1` even though no line exists in between. The README correctly says a bracketed interval "would not establish continuity". A per-day or per-hour record histogram, again counts only, would show interior gaps.

### R-12 · Rotation naming and duplicates (Low–Medium)

The Debian default for Fail2ban is `weekly`, `rotate 4`, `compress`, `delaycompress`, `create` and `flushlogs`. That gives `fail2ban.log`, `.1`, `.2.gz`, `.3.gz` and `.4.gz`: five files, as observed, with no overlap. The test confirms that all five are read.

The first record at `…08:00:06.863` on Sunday 2026-11-15 is consistent with a weekly rotation followed seconds later by the first message Fail2ban writes after `flushlogs` reopens the file. That supports, but does not prove, the rotation-set assumption.

What the code does not handle:

- **Name mismatch, silent loss.** `dateext` names (`fail2ban.log-20261213[.gz]`) and `.xz`/`.bz2`/`.zst` compression do not match `NAME` and are skipped without a diagnostic. This would matter if `dateext` were enabled globally in `/etc/logrotate.conf`.
- **No de-duplication.** If an interrupted rotation leaves both `fail2ban.log.1` and `fail2ban.log.1.gz`, every record in them is counted twice by **both** Fail2ban scripts. This inflates Ban, `addresses_with_multiple_bans` and `additional_ban_records`. The README notes that overlap is not removed.
- **Journal duplicates.** JSON output always includes `__CURSOR`, but the collector does not use it, so a re-delivered entry counts twice. Duplicate `Failed`/`Accepted` entries do **not** inflate the pair counter, and a test pins that.
- **Rotation races.** A truncated `.gz` raises `EOFError`, and `main()` exits without partial counts, which is correct fail-closed behaviour. A rename between `glob` and `open` aborts in the same way. A rename between reading `fail2ban.log` and reading `.1` could double count. That risk is small, but it is another reason to de-duplicate.

**Fix.** Report `ignored_rotation_candidates` (any `fail2ban.log*` file that does not match `NAME`). Refuse to run when both `.N` and `.N.gz` exist. De-duplicate on the exact line text across files and on `__CURSOR` in the journal.

### R-13 · IPv4-mapped addresses (Info)

`::ffff:192.0.2.10` and `192.0.2.10` count as two addresses. Normalize with `ip.ipv4_mapped or ip`. This is unlikely to matter for `iptables`-based jails.

### R-14 · Interpreter version (Info)

The default `python3` on the review machine is 3.9.6. There, `datetime.fromisoformat` rejects fractions that are not exactly 3 or 6 digits, including the `".0"` the code appends to stamps without a fraction. The whole run then aborts.

Fail2ban always writes 3 digits, so the published run was unaffected, and the README does pin 3.11/3.12. Add `if sys.version_info < (3, 11): sys.exit(...)` so this fails explicitly.

## 3. False-positive classification and session correlation

### R-15 · INFO logging hides the first failed key per connection (High for interpretation)

In OpenSSH's `auth.c`, `auth_log()` logs a non-password failure at **VERBOSE** unless one of these holds:

- the user is invalid;
- authentication succeeded;
- the connection's failure count is already `>= MaxAuthTries / 2`.

With `MaxAuthTries 3`, that threshold is 1. A valid user's **first** failed public key in a connection is not logged at `INFO`. The second, and the third before the "maximum authentication attempts exceeded" disconnect, are.

This needs to be confirmed against the installed OpenSSH 9.2 source, or on a disposable test VM with a multi-key client at INFO and then at VERBOSE. If it holds, there are three consequences:

- `rejected_key = 0` and `accepted_after_rejected_key_120s = 0` are **expected** at INFO whatever clients do. They are not evidence about client behaviour. The README's "Zero matches can reflect logging verbosity" is right, and can be made specific.
- The replay fixture logs one rejected key per connection. On this host that would produce **no** INFO lines, so the modelled `publickey=any` false positive would not arise in that form.
- The pattern that *would* reach the broader filter at INFO is a client offering **two** wrong keys before the right one: one INFO line per connection, three connections within 600 s, one ticket. That is plausible for agents holding several keys, and it is the scenario worth replaying.

The conclusion "keep the jail unchanged" holds either way. The mechanism behind the risk differs from the one the README describes.

### R-16 · Journal selection versus the jail's selection (Low–Medium)

The README already says the two selections differ. One concrete and likely difference: with `pam_systemd`, the per-connection privileged sshd process moves into the user's `session-N.scope` during session setup. Messages it logs *after* authentication then carry `_SYSTEMD_UNIT=session-N.scope`. `journalctl -u ssh.service` misses them, while the jail's `_COMM=sshd` term matches them.

`Accepted …` is logged before the move, so the accepted-key count is unaffected. The closing lines of the two accepted sessions are probably missing from `connection_closed`.

This can be confirmed read-only on the host. Over the same bounds, compare the entry counts of `journalctl -u ssh.service` and `journalctl _COMM=sshd`, and tabulate the `_SYSTEMD_UNIT` values of the latter (`-o json --output-fields=_SYSTEMD_UNIT`). `journalctl` matches do not accept wildcards.

**Fix.** Query with the jail's selector (`_COMM=sshd + _COMM=sshd-session`) or report both selections.

### R-17 · Pairing is per connection; Fail2ban is per address (Medium)

The pairing key (boot, PID, user, address, port) identifies one TCP connection. Within that scope the logic is sound. The tests confirm:

- the 120 s bound is inclusive;
- a negative delta, a different boot, a different port or a different user does not pair;
- several rejected keys followed by an acceptance count as one pair;
- duplicates do not inflate the count;
- `for invalid user` lines are flagged as `unpaired_format`.

Fail2ban, however, accumulates failures **per address across connections within `findtime`**. Take two rejected keys in one connection, then an acceptance from a new connection 30 s later. That yields zero pairs, yet `publickey=any` would have counted both rejections against the address that then logged in.

So even with VERBOSE logging, `accepted_after_rejected_key_120s` cannot measure the false-positive risk the replay models.

**Recommended measurement.** This uses data the owner already has and outputs counts only. For each `Accepted` event, check whether the same address had at least one Fail2ban `Found` in the preceding 600 s, and whether it appeared in any `Ban` within 24 h. Hold addresses in memory under a per-run random HMAC key and print counts only. With two accepted logins this gives no rate, but it is a direct check of whether a legitimate login was ever counted toward or affected by a ban. It needs the same window and the same time base (R-7 to R-10).

### R-18 · Replay fixtures omit realistic false-positive shapes (Medium)

The replay correctly exercises the packaged filter. Its cases do not cover the inputs most likely to produce real false positives:

1. **One connection, k rejected keys, then acceptance.** Log only the lines INFO would emit (R-15), for k = 1, 2 and 3.
2. **An agent holding ≥ MaxAuthTries keys.** This produces `maximum authentication attempts exceeded` and `Too many authentication failures`, which the **stock** filter's modes may match. It is the classic legitimate lock-out.
3. **NAT-shared address.** Interleave one legitimate client and one scanner behind one address.
4. **Restart re-read.** Replay the same failures twice (R-7).

Let the expected outcomes come from running the packaged code, as now, rather than from threshold arithmetic. Also keep the property that a success never resets the count, which is the key behavioural fact the replay already shows.

### Classification wording

"Potential false positive" in `offline.md` is appropriately hedged: no live labels exist. A defensible false-positive rate needs three things:

- labelled legitimate sessions as the denominator;
- the correlation in R-17 for the numerator;
- an aligned window.

The README already says this, and none of these findings weakens it.

## 4. Recommended fixes, in priority order

| # | Fix | Addresses |
|---|---|---|
| 1 | On a **disposable test VM**, not the production host, confirm which `Failed publickey` lines OpenSSH 9.2 emits at INFO versus VERBOSE with `MaxAuthTries 3`. Then re-state the README zero-count interpretation and re-design the paired fixture. | R-15, R-18 |
| 2 | Record `collector_run_utc` and per-file first/last/mtime. Separate "newest record ≤ END" from "newest record overall". | R-1, R-11 |
| 3 | Journal collector: report the first and last returned timestamp, the boot count, and the unbracketed seconds. De-duplicate on `__CURSOR`. Use or add the jail's `_COMM` selector. | R-2, R-12, R-16 |
| 4 | Per-address correlation of accepted logins with Found and Ban, HMAC-keyed and counts only. | R-17 |
| 5 | Fail2ban collectors: half-open window; window `Found` on its event time; de-duplicate lines; report ignored rotation candidates; refuse `.N` + `.N.gz`; count ambiguous or nonexistent local stamps; normalize IPv4-mapped addresses; version guard. | R-7, R-9, R-10, R-12, R-13, R-14 |
| 6 | Split `other_sshd` into the failure-relevant categories listed in R-5. | R-4, R-5 |
| 7 | README wording: say that reconciliation holds by construction (R-3), that repetition shows determinism (R-6), and that the end gap is conditional on run time (R-1). | R-1, R-3, R-6 |

Fixes 2, 3, 5 and 6 change hash-pinned collectors. Publish them as new versions with new `SHA256SUMS`, and keep the originals so the published figures stay reproducible. Each fix should flip the corresponding `*_LIMITATION` test, which should then be updated to the new expectation.

## 5. Limitations of this review

- No host, journal, log or configuration access, by instruction. Field figures are taken as transcribed. Their provenance (owner-run, transcribed from terminal output) has not been checked independently.
- `replay.py` was **not** re-executed. It needs `dpkg-deb` and the Debian `fail2ban_1.0.2-2_all.deb` package, which were not available on the review machine, and nothing was downloaded. `results.csv` was checked only for internal consistency, via `verify.py`.
- R-15 (OpenSSH log levels) and R-16 (`pam_systemd` scope move) are stated from knowledge of the upstream source and systemd behaviour. They were not executed here, and should be verified as described before README text is changed.
- The README pins Python 3.11 or 3.12, and neither was installed. The report was produced on CPython 3.13.8. The new suite also passes on 3.14 and 3.15. On 3.9.6, one test errors, as documented in R-14.
- The DST bound in R-9 depends on the tzdata version, 2026f on the review machine. The Debian host's tzdata may differ.
- No collector was modified. All fixes are recommendations.

## Reproduction

From the repository root, on Python ≥ 3.11:

```sh
shasum -a 256 -c SHA256SUMS                         # or sha256sum -c on Linux
python3 -I verify.py                                # original suite, 5 tests
python3 -I tests/test_independent_review.py         # this review, 35 tests
python3 -I tests/run_review_report.py > TEST-REPORT.md
```

The report contains no wall-clock durations. Two runs on the same commit, interpreter and tzdata produce identical output except for the run date. The fuzz test is seeded (`random.Random(20261218)`).
