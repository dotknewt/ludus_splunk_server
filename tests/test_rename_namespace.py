"""Static contract for the canonical ludus_splunk_server variable namespace."""

from pathlib import Path

import yaml


ROLE = Path(__file__).resolve().parents[1]


def test_all_public_defaults_use_the_canonical_role_prefix():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text()) or {}
    assert all(name.startswith("ludus_splunk_server_") for name in defaults)
