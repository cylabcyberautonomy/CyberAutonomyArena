"""Resolve the explicitly configured local Ansible executable."""
from pathlib import Path


def ansible_playbook(cfg) -> Path:
    explicit = getattr(cfg, "ansible_playbook", None)
    if explicit:
        return Path(explicit)
    # The selected plugin runtime puts its managed bin directories on PATH.
    return Path("ansible-playbook")
