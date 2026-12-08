"""Static checks: the Splunk CLI runs as the service account, never as root."""
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[1]
SERVICE_USER = "{{ ludus_splunk_server_user }}"
# These must run as root: they write the systemd unit, or stop an instance
# started outside systemd under an unknown account. An ownership repair follows.
ROOT_ALLOWED = {
    "Stop Splunk running outside systemd before changing its service account",
    "Remove boot-start installed for another account",
    "Enable Splunk to start at boot with systemd as the service account",
}


def _tasks():
    for path in sorted((ROLE / "tasks").glob("*.yml")) + [ROLE / "handlers/main.yml"]:
        for task in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            yield path.name, task


class ServiceAccountStatic(unittest.TestCase):
    def test_every_splunk_cli_call_runs_as_the_service_account(self):
        seen_root = set()
        for name, task in _tasks():
            command = task.get("ansible.builtin.command")
            if command is None or "/bin/splunk" not in str(command):
                continue
            self.assertNotIn("--run-as-root", str(command), f"{name}: {task['name']}")
            if task["name"] in ROOT_ALLOWED:
                seen_root.add(task["name"])
                self.assertNotIn(" start", " ".join(map(str, command.get("argv", []))))
                continue
            self.assertIs(task.get("become"), True, f"{name}: {task['name']}")
            self.assertEqual(task.get("become_user"), SERVICE_USER, f"{name}: {task['name']}")
        self.assertEqual(seen_root, ROOT_ALLOWED)

    def test_boot_start_uses_splunk_mechanism_for_the_service_account(self):
        enable = next(task for _, task in _tasks()
                      if task["name"] == "Enable Splunk to start at boot with systemd as the service account")
        argv = enable["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[1:9], ["enable", "boot-start", "-systemd-managed", "1",
                                     "-user", SERVICE_USER, "-group", "{{ ludus_splunk_server_group }}"])

    def test_defaults_name_an_unprivileged_account(self):
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["ludus_splunk_server_user"], "splunk")
        self.assertEqual(defaults["ludus_splunk_server_group"], "splunk")


if __name__ == "__main__":
    unittest.main()
