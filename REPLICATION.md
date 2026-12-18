# Linux replication and interpretation

18 December 2026 · [Original study](https://github.com/xxxGalaxy/ssh-detection-lab/tree/004ae77629b9054d1dad1e18d3343b17767019f3) · [Review snapshot](https://github.com/xxxGalaxy/ssh-detection-lab/tree/11140915c39d1632c9adf3e5a470a39600f45e82)

The four files supplied by the owner were preserved byte for byte. The [original Mac report](TEST-REPORT.md) lists the baseline commit with uncommitted changes because the tests had just been created. All ten SHA-256 values in that report matched the files used on Linux, including both new Python files.

## Results

| Run | Environment | Outcome |
|---|---|---|
| Owner's Claude Code session | macOS arm64, CPython 3.13.8 | 5 original and 35 review tests passed. The Debian replay was outside this run. |
| Codex replication | Linux x86_64, CPython 3.12.16 | 40 passed, 0 failures, 0 errors, 0 skipped. All 40 test rows matched the Mac report. |
| Separate packaged replay | Linux, Fail2ban 1.0.2-2, dpkg-deb | 44 checks passed across 11 fixtures, two profiles and two thresholds. The output matched `results.csv` byte for byte. |

The Linux report generator printed `unknown` for the system tzdata version because the path it checks was absent. The Linux system file `/usr/share/zoneinfo/tzdata.zi` identified version 2026c. The time zone tests executed. Both Linux report runs were identical. Git metadata, dates and runtime details may differ in subsequent runs.

## How to interpret the review

- **R-1 to R-3, coverage.** The 573.42 seconds measure the distance from the latest parseable timestamp to the requested endpoint. The collection time and journal retention are unknown. The Poisson calculation illustrates a constant-rate model. It cannot establish that logging stopped or quantify the probability of missing data.
- **R-6, event counts.** Subtracting three times the Ban count from the Found count gives 1,219. That arithmetic alone cannot classify those records. The figures do not link individual events, and a ban near the start can depend on earlier records.
- **R-10 and R-12, duplication.** Two inclusive windows can share an endpoint. Rotated files can also overlap. Synthetic examples reproduce both effects. No raw field files were available to estimate their impact here.
- **R-15 and R-16, log visibility.** The review's claim that zero rejections are expected under all client behavior is too broad. [OpenSSH documentation](https://manpages.debian.org/bookworm/openssh-server/sshd_config.5.en.html#MaxAuthTries) describes additional logging after a threshold. The result can depend on account validity, earlier failures and effective settings. The exact installed build and journal selection were not tested. The replay begins with supplied log messages.
- **R-17, correlation.** Session pairing and [Fail2ban's address threshold](https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html#maxretry) answer different questions. Rejections across sessions can escape the pairing check. Shared addresses also prevent attribution to a particular user. A matching address alone would not establish a false positive.

No remediation was applied to the field collectors. Future revisions should retain the original measurement inputs, version any changed counting rules and update the relevant limitation tests alongside each fix.

## Reproduce

Run the commands in the [README](README.md#verify-locally), then follow [the Debian replay protocol](offline.md#reproduction). Compare test names, outcomes and hashes across platforms. The saved Mac report is a historical artifact.

| File | SHA-256 |
|---|---|
| `fail2ban_1.0.2-2_all.deb` | `9717b7aeef7b00f0df4c76045cd6dab2755cbe9fc99dbfe3cd114126880ec7f7` |
| `results.csv` | `ba3253fefbae45e0a59f8d0ec49941d8fe6494e52429df67de62cf3110892bbd` |

The current manifest includes the revised README and review files. The [original manifest](https://github.com/xxxGalaxy/ssh-detection-lab/blob/004ae77629b9054d1dad1e18d3343b17767019f3/SHA256SUMS) remains available for the baseline.
