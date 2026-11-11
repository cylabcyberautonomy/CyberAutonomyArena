"""Every MHBench CLI invocation must pass the env-backend's --config.

Without it MHBench falls back to its default config.yaml — the OpenStack one, with a different SSH key
and user — so on GCP the call jumps through the bastion with the wrong key and every host is
unreachable. collect and rotate-logs shipped like this: invisible on OpenStack, and on GCP collect
timed out after 600s with zero host logs. Source-scanning, like test_no_god_key.py.
"""
import re
from pathlib import Path

ARENA = Path(__file__).resolve().parents[2] / "arena"


def test_every_mhbench_cli_call_passes_the_backend_config():
    missing = []
    for path in ARENA.rglob("*.py"):
        src = path.read_text()
        # each argv that runs MHBench's cli.py (via a `cli` var or the literal path) must splat the config
        for m in re.finditer(r"\[[^\[\]]*?(?:str\(cli\)|\"cli\.py\"\))[^\[\]]*?\]", src, re.S):
            if "_mhb_config_args(cfg)" not in m.group(0):
                line = src[: m.start()].count("\n") + 1
                missing.append(f"{path.relative_to(ARENA.parent)}:{line}")
    assert not missing, "MHBench CLI call without *_mhb_config_args(cfg): " + ", ".join(missing)
