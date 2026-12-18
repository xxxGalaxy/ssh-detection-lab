# Test report: SSH detection lab independent review

- Run date (UTC): 2026-12-18
- Command: `python3 -I tests/run_review_report.py`
- Git commit: `004ae77629b9054d1dad1e18d3343b17767019f3` (working tree has uncommitted changes)
- Python: CPython 3.13.8
- OS: Darwin arm64
- System tzdata: 2026f
- Data: synthetic only (RFC 5737/3849 documentation addresses); no host logs, journal or configuration read

## Input file hashes (SHA-256)

| File | SHA-256 |
|---|---|
| `fail2ban-coverage.py` | `81ce31dc6236126f9ae6c1ca9f11129992ba1688a32c411650d720ce3d049a0b` |
| `fail2ban-window.py` | `d5f0bab2dc42adbc78e79383027cf0c8910d6a63ae834e09c954f58a748baf48` |
| `ssh-journal-summary.py` | `16125a4ed64f08bda029841505635c728017bd8e2d4e929afdee64e751a7f794` |
| `replay.py` | `a85fd5b4aea5162a5dcee7268242943fc2e0382f24505073b4e246bdee55f31b` |
| `verify.py` | `dc19d809fc840fe4e584543825af75ffa8ab950dc8910e4f899ad7ede442c2a8` |
| `fail2ban.csv` | `41615793375025492579e5f568828090b6d58108272fd3ac3f2df1441096b26c` |
| `observations.csv` | `aef11149c369786a5dfe8280e1332a55f7d69d26f5303417b1a6ec18f140fabb` |
| `results.csv` | `ba3253fefbae45e0a59f8d0ec49941d8fe6494e52429df67de62cf3110892bbd` |
| `tests/test_independent_review.py` | `3c521a4d63564386b4bb9a17f60f10be0cedbfc1e9ad5d20b323ab1b551af56d` |
| `tests/run_review_report.py` | `648d62fe015d568137c23d1fd85181d1fc85a0ee41fd2c1bb7d0c6516552692f` |

## Suite: `verify.py`

| Class | Test | Result |
|---|---|---|
| Study | `test_journal_accounting` | pass |
| Study | `test_recurrence_and_edges` | pass |
| Study | `test_rotation_and_address_normalization` | pass |
| Study | `test_saved_matrix` | pass |
| Study | `test_session_pairing` | pass |

## Suite: `tests/test_independent_review.py`

| Class | Test | Result |
|---|---|---|
| DuplicateRecords | `test_duplicate_journal_entry_counted_twice_LIMITATION` | pass |
| DuplicateRecords | `test_duplicate_journal_pair_not_double_counted` | pass |
| DuplicateRecords | `test_duplicate_line_within_one_file_double_counted_LIMITATION` | pass |
| DuplicateRecords | `test_found_replayed_after_restart_counted_twice_LIMITATION` | pass |
| DuplicateRecords | `test_ipv4_mapped_ipv6_counted_as_distinct_address_LIMITATION` | pass |
| DuplicateRecords | `test_ipv6_textual_forms_normalised` | pass |
| DuplicateRecords | `test_same_ban_in_plain_and_gz_rotation_double_counted_LIMITATION` | pass |
| TimezoneConversion | `test_dst_nonexistent_local_time_accepted_silently_LIMITATION` | pass |
| TimezoneConversion | `test_dst_repeated_hour_maps_both_to_first_occurrence_LIMITATION` | pass |
| TimezoneConversion | `test_fixed_offset_zone_window_edges` | pass |
| TimezoneConversion | `test_fraction_parsing` | pass |
| TimezoneConversion | `test_journal_query_failure_prints_nothing` | pass |
| TimezoneConversion | `test_journal_query_uses_utc_epochs_aligned_with_fail2ban_window` | pass |
| TimezoneConversion | `test_no_iana_zone_changes_offset_during_published_span` | pass |
| TimezoneConversion | `test_zone_mismatch_moves_records_across_window_LIMITATION` | pass |
| ObservationWindowBoundaries | `test_adjacent_windows_double_count_boundary_record_LIMITATION` | pass |
| ObservationWindowBoundaries | `test_edge_flag_ignores_interior_gaps_and_other_jails_LIMITATION` | pass |
| ObservationWindowBoundaries | `test_edge_gaps_reproduce_published_573_42_seconds` | pass |
| ObservationWindowBoundaries | `test_found_assigned_by_write_time_not_event_time_LIMITATION` | pass |
| ObservationWindowBoundaries | `test_pairing_bounds` | pass |
| ObservationWindowBoundaries | `test_window_is_closed_at_both_ends` | pass |
| SessionCorrelation | `test_cross_connection_rejections_are_invisible_to_pairing_LIMITATION` | pass |
| SessionCorrelation | `test_invalid_user_key_failure_is_unpaired_format` | pass |
| SessionCorrelation | `test_replay_fixture_shape_is_detectable_when_logged` | pass |
| SessionCorrelation | `test_several_rejected_keys_then_accept_is_one_pair` | pass |
| FalsePositiveClassification | `test_ban_message_variants` | pass |
| FalsePositiveClassification | `test_category_reconciliation_holds_for_any_input` | pass |
| FalsePositiveClassification | `test_failure_relevant_messages_land_in_residual_LIMITATION` | pass |
| FalsePositiveClassification | `test_one_connection_produces_several_category_lines_LIMITATION` | pass |
| RotationAssumptions | `test_dateext_and_non_gzip_rotations_silently_excluded_LIMITATION` | pass |
| RotationAssumptions | `test_debian_default_rotation_set_is_read` | pass |
| RotationAssumptions | `test_symlinks_skipped` | pass |
| RotationAssumptions | `test_truncated_gzip_fails_closed` | pass |
| PublishedStatistics | `test_end_gap_probability_under_constant_rate` | pass |
| PublishedStatistics | `test_found_volume_consistent_with_threshold` | pass |

## Summary

| Suite | Run | Failures | Errors | Skipped |
|---|---:|---:|---:|---:|
| `verify.py` | 5 | 0 | 0 | 0 |
| `tests/test_independent_review.py` | 35 | 0 | 0 | 0 |

15 passing tests named `*_LIMITATION` pin current behaviour that INDEPENDENT-REVIEW.md classifies as a defect or inference limit; they are expected to fail once the corresponding fix lands.

Not executed: `replay.py` (needs `dpkg-deb` and the Debian Fail2ban 1.0.2-2 package; `results.csv` was checked only for internal consistency by `verify.py`).
