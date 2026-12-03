# TODO

Failing checks in `tests/test_hec_contract_static.py`, found with
`tools/run_role_static_tests.py` from ludus-roles on 2026-12-03 at tag 2.0.0.

- [ ] Fix `test_secret_files_and_directories_have_restricted_modes`.
  The task "Render protected HEC inputs candidate" in `tasks/hec.yml` writes
  the HEC token from `hec-inputs.conf.j2` but does not set `no_log: true`, so
  the token can appear in Ansible output. Add `no_log: true` to that task and
  check the `hec-indexes.conf.j2` writer the same way.
- [ ] Fix `test_restart_notification_follows_fatal_effective_check`.
  The post-write `btool ... --debug` reads in `tasks/hec.yml` set
  `failed_when: false`. The test requires these checks to be able to fail
  before the HEC restart is notified. Either let a failed `btool` read fail the
  play, or, if `hec-btool-status.yml` is the intended fatal gate, change the
  test to accept that design and record why.
