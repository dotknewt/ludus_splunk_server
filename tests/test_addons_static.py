"""Static contracts for Splunkbase add-on management."""

from pathlib import Path
import re
import unittest

import yaml


ROLE = Path(__file__).resolve().parents[1]
EXPECTED_CATALOG = [
    {
        "name": "Splunk Common Information Model",
        "file": "splunk_CIM_app.tgz",
        "app": "Splunk_SA_CIM",
        "version": "8.8.0",
        "sha256": "5a3ffb7657a15bb065aacd280296cf74511ad8b6311327bcb1db65c0530c7836",
        "switch": "ludus_splunk_server_cim_enabled",
    },
    {
        "name": "Splunk Add-on for Microsoft Windows",
        "file": "splunk-add-on-for-microsoft-windows_1200.spl",
        "app": "Splunk_TA_windows",
        "version": "12.0.0",
        "sha256": "685971810d9e5dfa0db2b9737feb6aaee07957b79fdd3aef62329c7fdcb49723",
        "switch": "ludus_splunk_server_ta_windows_enabled",
    },
    {
        "name": "Splunk Add-on for Sysmon",
        "file": "splunk-add-on-for-sysmon_501.spl",
        "app": "Splunk_TA_microsoft_sysmon",
        "version": "5.0.1",
        "sha256": "e02c0a5801b714f5be4f570348727c3ba60d2b332d6e810d3ea8f5e568c7fe38",
        "switch": "ludus_splunk_server_ta_sysmon_enabled",
    },
    {
        "name": "Splunk MCP Server",
        "file": "splunk-mcp-server_220.tgz",
        "app": "Splunk_MCP_Server",
        "version": "2.2.0",
        "sha256": "520970d7454a84df86dcc90ede1a7eef6fe815001aa561efb8aa63d9d1027888",
        "switch": "ludus_splunk_server_mcp_enabled",
    },
    {
        "name": "PSTree for Splunk",
        "file": "pstree-for-splunk_210.tgz",
        "app": "splunk_pstree_app",
        "version": "2.1.0",
        "sha256": "336419e50e9a947610ed444d64ac1ef0526f8be8ed82c6fe582fd2583ada8a35",
        "switch": "ludus_splunk_server_pstree_enabled",
    },
]
EXPECTED_SOURCE = "smb://192.0.2.3/readonlyshare/SplunkApps/"


def _yaml(path):
    return yaml.safe_load(path.read_text(encoding="ascii"))


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from _strings(key)
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


class AddonsStaticContract(unittest.TestCase):
    def test_catalog_matches_pinned_packages(self):
        variables = _yaml(ROLE / "vars/main.yml")
        self.assertEqual(
            variables["ludus_splunk_server_addons_catalog"], EXPECTED_CATALOG
        )
        for addon in variables["ludus_splunk_server_addons_catalog"]:
            self.assertRegex(addon["sha256"], re.compile(r"^[0-9a-f]{64}$"))

    def test_defaults_enable_catalog_and_set_source_behavior(self):
        defaults = _yaml(ROLE / "defaults/main.yml")
        for addon in EXPECTED_CATALOG:
            self.assertIs(defaults[addon["switch"]], True)
        self.assertEqual(defaults["ludus_splunk_server_addons_dir"], EXPECTED_SOURCE)
        self.assertEqual(defaults["ludus_splunk_server_addons_missing"], "fail")
        self.assertEqual(
            defaults["ludus_splunk_server_default_search_indexes"],
            ["main", "wineventlog", "sysmon"],
        )

    def test_role_contains_no_archives(self):
        archive_suffixes = (".spl", ".tgz", ".tar.gz")
        archives = [
            path
            for path in ROLE.rglob("*")
            if path.is_file() and path.name.endswith(archive_suffixes)
        ]
        self.assertEqual(archives, [])

    def test_main_keeps_license_gate_and_imports_addons(self):
        main = _yaml(ROLE / "tasks/main.yml")
        self.assertTrue(main[0]["name"].lower().find("license") >= 0)
        self.assertIn(
            "addons.yml",
            [task.get("ansible.builtin.import_tasks") for task in main],
        )
        self.assertNotIn(
            "sysmon-" + "event-names.yml",
            [task.get("ansible.builtin.import_tasks") for task in main],
        )

    def test_addon_tasks_validate_fetch_verify_and_unpack(self):
        path = ROLE / "tasks/addons.yml"
        text = path.read_text(encoding="ascii")
        tasks = _yaml(path)
        assert_tasks = [task for task in tasks if "ansible.builtin.assert" in task]
        self.assertTrue(
            any(
                "fail" in str(task)
                and "skip" in str(task)
                and "ludus_splunk_server_addons_missing" in str(task)
                for task in assert_tasks
            )
        )
        unarchives = [
            task["ansible.builtin.unarchive"]
            for task in tasks
            if "ansible.builtin.unarchive" in task
        ]
        self.assertTrue(unarchives)
        self.assertTrue(
            any(
                item.get("remote_src") is True
                and item.get("dest") == "{{ ludus_splunk_server_home }}/etc/apps/"
                and task.get("notify") == "Restart Splunk"
                for task, item in (
                    (task, task["ansible.builtin.unarchive"])
                    for task in tasks
                    if "ansible.builtin.unarchive" in task
                )
            )
        )
        self.assertIn("item.sha256", text)
        self.assertIn("checksum_algorithm: sha256", text)

    def test_addon_task_scalars_do_not_contain_noqa_text(self):
        tasks = _yaml(ROLE / "tasks/addons.yml")
        self.assertFalse(
            any("noqa" in value for value in _strings(tasks)),
            "noqa must be YAML comments, not scalar content",
        )

    def test_smb_fetch_uses_one_command_and_cleans_failed_results(self):
        tasks = _yaml(ROLE / "tasks/addons.yml")
        smb_commands = [
            task
            for task in tasks
            if "smbclient" in str(task.get("ansible.builtin.command", ""))
        ]
        self.assertEqual(len(smb_commands), 1)
        argv = smb_commands[0]["ansible.builtin.command"]["argv"]
        self.assertIsInstance(argv, str)
        self.assertIn("-D", argv)
        self.assertIn("if", argv)

        cleanup = next(
            task for task in tasks if task["name"] == "Remove failed SMB downloads"
        )
        cleanup_when = str(cleanup["when"])
        self.assertIn("item is not skipped", cleanup_when)
        self.assertIn("(item.rc | default(1)) != 0", cleanup_when)

    def test_switch_validation_uses_ansible_variable_lookup(self):
        text = (ROLE / "tasks/addons.yml").read_text(encoding="ascii")
        self.assertNotIn("vars[", text)
        self.assertIn("lookup('ansible.builtin.vars'", text)

    def test_state_lists_reset_before_validation(self):
        tasks = _yaml(ROLE / "tasks/addons.yml")
        self.assertEqual(tasks[0]["name"], "Reset add-on state")
        self.assertEqual(
            tasks[0]["ansible.builtin.set_fact"],
            {
                "ludus_splunk_server_enabled_addons": [],
                "ludus_splunk_server_needed_addons": [],
                "ludus_splunk_server_addon_status": [],
                "ludus_splunk_server_missing_addon_lines": [],
            },
        )
        self.assertTrue(all("ansible.builtin.assert" in task for task in tasks[1:4]))

    def test_stale_needed_cache_is_removed_and_smbclient_needs_work(self):
        tasks = _yaml(ROLE / "tasks/addons.yml")
        names = [task["name"] for task in tasks]
        remove_index = names.index("Remove stale cached add-on archives")
        apt_index = names.index("Install smbclient for the add-on source")
        fetch_index = names.index("Fetch needed add-ons from SMB source")
        self.assertLess(remove_index, apt_index)
        self.assertLess(apt_index, fetch_index)

        remove_task = tasks[remove_index]
        self.assertEqual(remove_task["ansible.builtin.file"]["state"], "absent")
        self.assertIn("item.file", remove_task["ansible.builtin.file"]["path"])
        self.assertIn("item.stat.exists", str(remove_task["when"]))

        apt_when = str(tasks[apt_index]["when"])
        self.assertIn("ludus_splunk_server_needed_addons | length > 0", apt_when)

    def test_unarchive_sets_service_account_ownership_and_readme_declares_collection(
        self,
    ):
        tasks = _yaml(ROLE / "tasks/addons.yml")
        unpack = next(task for task in tasks if "ansible.builtin.unarchive" in task)
        self.assertEqual(
            unpack["ansible.builtin.unarchive"]["owner"],
            "{{ ludus_splunk_server_user }}",
        )
        self.assertEqual(
            unpack["ansible.builtin.unarchive"]["group"],
            "{{ ludus_splunk_server_group }}",
        )

        readme = (ROLE / "README.md").read_text(encoding="ascii")
        self.assertIn("community.general.ini_file", readme)
        self.assertIn("community.general collection", readme)

    def test_removed_event_names_app_is_absent(self):
        removed_app = "ludus_" + "".join(("sysmon", "_event_names"))
        removed_switch = "ludus_splunk_server_" + "".join(
            ("sysmon", "_event_names_enabled")
        )
        removed_path = ROLE / "files/apps" / removed_app
        self.assertFalse(removed_path.exists())
        for path in ROLE.rglob("*"):
            if (
                not path.is_file()
                or path.name == Path(__file__).name
                or "__pycache__" in path.parts
            ):
                continue
            contents = path.read_text(encoding="ascii")
            self.assertNotIn(removed_app, contents, str(path))
            self.assertNotIn(removed_switch, contents, str(path))

    def test_readme_documents_addon_inputs_and_publishing(self):
        readme = (ROLE / "README.md").read_text(encoding="ascii")
        for needle in (
            "ludus_splunk_server_cim_enabled",
            "ludus_splunk_server_ta_windows_enabled",
            "ludus_splunk_server_ta_sysmon_enabled",
            "ludus_splunk_server_mcp_enabled",
            "ludus_splunk_server_pstree_enabled",
            "pstree-for-splunk_210.tgz",
            "ludus_splunk_server_addons_dir",
            "ludus_splunk_server_addons_missing",
            "debian@192.0.2.3:/srv/samba/readonlyshare/SplunkApps/",
        ):
            self.assertIn(needle, readme)


if __name__ == "__main__":
    unittest.main()
