"""Resolve the explicitly configured local Ansible executable."""
from pathlib import Path


def ansible_playbook(cfg) -> Path:
    explicit = getattr(cfg, "ansible_playbook", None)
    if explicit:
        return Path(explicit)
    # Compatibility for installations whose Ansible lives in the old MHBench venv.
    checkout = (getattr(cfg, "plugins", None) or {}).get("mhbench", {}).get("checkout")
    checkout = checkout or getattr(cfg, "mhbench_dir", None)
    return Path(checkout) / ".venv/bin/ansible-playbook" if checkout else Path("ansible-playbook")
