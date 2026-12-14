# TODO

Failing checks in `tests/test_hec_contract_static.py`, found with
`tools/run_role_static_tests.py` from ludus-roles on 2026-12-03 at tag 2.0.0.

- [x] Fix `test_secret_files_and_directories_have_restricted_modes`.
  Both candidate templates and both active file copies use `no_log: true`
  and mode `0600`.
- [x] Fix `test_restart_notification_follows_fatal_effective_check`.
  Each post-write `btool` command defers failure to `hec-btool-status.yml`
  so raw output stays private. The test checks that each result is checked
  immediately and that a missing or nonzero exit code fails before restart.

The static suite passed on 2026-12-14. No live restart was tested.
