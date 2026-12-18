# Offline comparison of SSH detection policies

18 December 2026 · Offline policy comparison

The owner supplied terminal output for the sshd jail. The observed maxretry, findtime and bantime were 3, 600 and 3600 seconds respectively (maxretry is a count). An earlier [inventory](https://github.com/xxxGalaxy/secure-vps-networking-lab/blob/dd7fdd4a54b9415d285d08b643cd4502182aaeef/evidence/observations.md) recorded 5 attempts, 600 seconds and 600 seconds. The two snapshots alone cannot establish when or why they differ.

The observed sshd.conf SHA-256 matched the reference Debian 12 package file (bc1e66be4a49b9e36adca44c3596e382905ddf19159a038f7d4ebeccf24f65ff). A follow-up check showed Debian package 1.0.2-2 and no sshd.local file at the standard path. The effective runtime filter options remain unverified. This report omits all host identifiers.

## Findings

Across 11 synthetic fixtures, two thresholds and two SSH filter options, 44 assertions passed on two identical runs. The following comparisons hold the input constant. Each cell gives the number of candidate tickets.

| Input | Stock at 3 | Stock at 5 | publickey=any at 3 | publickey=any at 5 |
|---|---:|---:|---:|---:|
| Three password failures for one source | 1 | 0 | 1 | 0 |
| Three sessions with one rejected and one accepted key each | 0 | 0 | 1 | 0 |

In the paired fixture the broader profile generates a ticket on the third rejection at the lower threshold. The replay processes the subsequent success without applying an actual ban. This is a potential false positive for a multi-key client under the hypothetical broader profile. The password fixture is a calibration case. The host reported password authentication disabled. Verify the active policy before considering changes.

## Reproduction

Use Python 3.11 or 3.12 and dpkg-deb on Linux. Obtain the [Debian package](https://packages.debian.org/bookworm/all/fail2ban/download) first. The replay verifies its hash before unpacking it in a temporary directory. Run without root.

```sh
curl -fLO https://deb.debian.org/debian/pool/main/f/fail2ban/fail2ban_1.0.2-2_all.deb
python3 -I -W ignore::SyntaxWarning replay.py fail2ban_1.0.2-2_all.deb > rerun.csv
diff -u results.csv rerun.csv
```

Codex prepared and ran the comparison using Python 3.12.16 and Debian Fail2ban 1.0.2-2. The program uses the packaged SSH filter, Filter.processLine and FailManager with a 600-second findtime. It checks counted events and the source of any ticket. Each case starts with independent state. Timestamps are supplied directly and expired state is cleaned before each record. The two fixed cases use identical data at both thresholds. Other boundary cases scale with the threshold. The lab does not send traffic, read real authentication logs, test journal ingestion or apply firewall actions. Ban duration is recorded as evidence only. The live detection rate and actual blocking duration remain unverified.
