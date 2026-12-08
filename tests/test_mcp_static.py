"""Static contracts for Splunk MCP encryption key management."""

from pathlib import Path
import unittest

import yaml


ROLE = Path(__file__).resolve().parents[1]
SWITCH = "ludus_splunk_server_mcp_encryption_key_enabled"
MCP_SWITCH = "ludus_splunk_server_mcp_enabled"


def _yaml(path):
    return yaml.safe_load(path.read_text(encoding="ascii"))


def _tasks(path):
    return _yaml(path)


def _iter_tasks(tasks):
    for task in tasks or []:
        if not isinstance(task, dict):
            continue
        yield task
        for section in ("block", "rescue", "always"):
            nested = task.get(section, [])
            if isinstance(nested, list):
                yield from _iter_tasks(nested)


def _assert_no_mcp_delete(tasks, source="<in-memory>"):
    for task in _iter_tasks(tasks):
        for module_name in ("ansible.builtin.uri", "uri"):
            uri = task.get(module_name, {})
            if not isinstance(uri, dict):
                continue
            method = str(uri.get("method", "")).upper()
            if method == "DELETE" and "mcp_token" in uri.get("url", ""):
                raise AssertionError(source)


class McpStaticContract(unittest.TestCase):
    def test_default_and_spec_agree(self):
        defaults = _yaml(ROLE / "defaults/main.yml")
        spec = _yaml(ROLE / "meta/argument_specs.yml")
        option = spec["argument_specs"]["main"]["options"][SWITCH]

        self.assertIs(defaults[SWITCH], True)
        self.assertEqual(option["type"], "bool")
        self.assertIs(option["required"], False)
        self.assertIs(option["default"], True)

    def test_main_imports_mcp_after_hec(self):
        tasks = _tasks(ROLE / "tasks/main.yml")
        imports = {
            task.get("ansible.builtin.import_tasks"): index
            for index, task in enumerate(tasks)
        }

        self.assertGreater(imports["mcp.yml"], imports["hec.yml"])

    def test_switch_type_is_asserted(self):
        first = _tasks(ROLE / "tasks/mcp.yml")[0]

        self.assertIn("ansible.builtin.assert", first)
        assertion = first["ansible.builtin.assert"]
        self.assertIn(f"{SWITCH} is boolean", str(assertion["that"]))
        self.assertIn("type_debug", assertion["fail_msg"])
        self.assertIn(f"{{{{ {SWITCH} }}}}", assertion["fail_msg"])

    def test_request_is_gated_on_switches_and_installed_app(self):
        tasks = _tasks(ROLE / "tasks/mcp.yml")
        stat_task = next(task for task in tasks if "ansible.builtin.stat" in task)
        uri_task = next(task for task in tasks if "ansible.builtin.uri" in task)

        self.assertEqual(
            stat_task["ansible.builtin.stat"]["path"],
            "{{ ludus_splunk_server_home }}/etc/apps/Splunk_MCP_Server",
        )
        self.assertEqual(
            str(stat_task["when"]),
            str([MCP_SWITCH, SWITCH]),
        )
        uri_when = str(uri_task["when"])
        for condition in (
            MCP_SWITCH,
            SWITCH,
            "ludus_splunk_server_mcp_app.stat.exists",
            "not ansible_check_mode",
        ):
            self.assertIn(condition, uri_when)

    def test_handlers_are_flushed_and_port_awaited_before_request(self):
        tasks = _tasks(ROLE / "tasks/mcp.yml")
        flush_index = next(
            index
            for index, task in enumerate(tasks)
            if task.get("ansible.builtin.meta") == "flush_handlers"
        )
        wait_index = next(
            index
            for index, task in enumerate(tasks)
            if "ansible.builtin.wait_for" in task
        )
        uri_index = next(
            index for index, task in enumerate(tasks) if "ansible.builtin.uri" in task
        )
        wait = tasks[wait_index]["ansible.builtin.wait_for"]

        self.assertLess(flush_index, wait_index)
        self.assertLess(wait_index, uri_index)
        self.assertEqual(wait["port"], "{{ ludus_splunk_server_mgmt_port }}")
        self.assertIsInstance(wait["timeout"], int)

    def test_key_is_created_with_post_and_409_is_success(self):
        tasks = _tasks(ROLE / "tasks/mcp.yml")
        uri_tasks = [task for task in tasks if "ansible.builtin.uri" in task]

        self.assertEqual(len(uri_tasks), 1)
        task = uri_tasks[0]
        uri = task["ansible.builtin.uri"]
        self.assertTrue(
            uri["url"].startswith(
                "https://127.0.0.1:{{ ludus_splunk_server_mgmt_port }}"
            )
        )
        self.assertTrue(
            uri["url"].endswith("/services/mcp_token/key-pair?output_mode=json")
        )
        self.assertEqual(uri["method"], "POST")
        self.assertEqual(uri["status_code"], [200, 201, 409])
        self.assertEqual(
            task["until"],
            "ludus_splunk_server_mcp_encryption_key_result.status "
            "in [200, 201, 400, 401, 403, 409]",
        )
        self.assertIn("status in [200, 201]", task["changed_when"])
        self.assertNotIn("409", task["changed_when"])
        self.assertTrue(uri["force_basic_auth"])
        self.assertFalse(uri["validate_certs"])
        self.assertIn("until", task)
        self.assertIsInstance(task["retries"], int)
        self.assertGreater(task["retries"], 0)
        self.assertIsInstance(task["delay"], int)
        self.assertGreater(task["delay"], 0)
        self.assertEqual(task["retries"], 30)
        self.assertEqual(task["delay"], 2)

    def test_role_never_deletes_the_key(self):
        for directory in ("tasks", "handlers"):
            for path in (ROLE / directory).glob("**/*"):
                if path.is_file():
                    text = path.read_text(encoding="ascii")
                    self.assertFalse(
                        "DELETE" in text and "key-pair" in text,
                        path,
                    )

        for directory in ("tasks", "handlers"):
            for path in (ROLE / directory).glob("**/*.yml"):
                _assert_no_mcp_delete(_tasks(path), path)

    def test_no_delete_guard_rejects_nested_and_handler_probes(self):
        nested_probe = [
            {
                "block": [
                    {
                        "ansible.builtin.uri": {
                            "method": "DELETE",
                            "url": "https://127.0.0.1/services/mcp_token/token",
                        }
                    }
                ]
            }
        ]
        handler_probe = [
            {
                "ansible.builtin.uri": {
                    "method": "DELETE",
                    "url": "https://127.0.0.1/services/mcp_token/token",
                }
            }
        ]
        short_form_probe = [
            {
                "uri": {
                    "method": "delete",
                    "url": "https://127.0.0.1/services/mcp_token/token",
                }
            }
        ]

        for probe in (nested_probe, handler_probe, short_form_probe):
            with self.assertRaises(AssertionError):
                _assert_no_mcp_delete(probe)


if __name__ == "__main__":
    unittest.main()
