"""Static contracts for Splunk email alert action configuration."""

from pathlib import Path
import unittest

import yaml


ROLE = Path(__file__).resolve().parents[1]
NAME = "ludus_splunk_server_email_allowed_domains"


def _yaml(path):
    return yaml.safe_load(path.read_text(encoding="ascii"))


class AlertActionsStaticContract(unittest.TestCase):
    def test_default_and_spec_agree(self):
        defaults = _yaml(ROLE / "defaults/main.yml")
        spec = _yaml(ROLE / "meta/argument_specs.yml")
        option = spec["argument_specs"]["main"]["options"][NAME]

        self.assertEqual(defaults[NAME], "allow_all")
        self.assertEqual(option["type"], "str")
        self.assertIs(option["required"], False)
        self.assertEqual(option["default"], "allow_all")

    def test_main_imports_alert_actions_before_service_start(self):
        tasks = _yaml(ROLE / "tasks/main.yml")
        import_index = next(
            index
            for index, task in enumerate(tasks)
            if task.get("ansible.builtin.import_tasks") == "alert-actions.yml"
        )
        service_index = next(
            index
            for index, task in enumerate(tasks)
            if task.get("name") == "Ensure Splunk service is running"
        )

        self.assertLess(import_index, service_index)

    def test_type_is_asserted_before_any_write(self):
        tasks = _yaml(ROLE / "tasks/alert-actions.yml")
        first = tasks[0]

        self.assertIn("ansible.builtin.assert", first)
        self.assertIn(
            f"{NAME} is string",
            str(first["ansible.builtin.assert"]["that"]),
        )
        fail_msg = first["ansible.builtin.assert"]["fail_msg"]
        self.assertIn("type_debug", fail_msg)
        self.assertIn(f"{{{{ {NAME} }}}}", fail_msg)

    def test_setting_is_written_to_email_stanza(self):
        tasks = _yaml(ROLE / "tasks/alert-actions.yml")
        ini_tasks = [task for task in tasks if "community.general.ini_file" in task]

        self.assertEqual(len(ini_tasks), 1)
        task = ini_tasks[0]["community.general.ini_file"]
        self.assertEqual(
            task["path"],
            "{{ ludus_splunk_server_home }}/etc/system/local/alert_actions.conf",
        )
        self.assertEqual(task["section"], "email")
        self.assertEqual(task["option"], "allowedDomainList")
        self.assertEqual(
            task["value"], "{{ ludus_splunk_server_email_allowed_domains }}"
        )
        self.assertEqual(task["state"], "present")
        self.assertEqual(task["owner"], "{{ ludus_splunk_server_user }}")
        self.assertEqual(task["group"], "{{ ludus_splunk_server_group }}")
        self.assertEqual(task["mode"], "0600")
        self.assertEqual(ini_tasks[0]["notify"], "Restart Splunk")

    def test_empty_value_writes_nothing(self):
        tasks = _yaml(ROLE / "tasks/alert-actions.yml")
        ini_task = next(task for task in tasks if "community.general.ini_file" in task)

        self.assertIn(
            f"{NAME} | length > 0",
            str(ini_task["when"]),
        )
        self.assertFalse(
            any(
                task.get("ansible.builtin.file", {}).get("state") == "absent"
                or task.get("community.general.ini_file", {}).get("state") == "absent"
                for task in tasks
            )
        )


if __name__ == "__main__":
    unittest.main()
