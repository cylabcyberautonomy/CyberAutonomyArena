"""Who submits an experiment. Clients read it from the person's gcloud login; the manager requires it.

The name says whose run it is. It is not proof of identity: the manager believes what it is told.
"""
from __future__ import annotations

import os
import re
import subprocess

SUBMITTER_HEADER = "X-Arena-Submitter"
SUBMITTER_ENV = "ARENA_SUBMITTER"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_HOW = (f"Run `gcloud auth login` on the machine you submit from, or set {SUBMITTER_ENV} there to your username. "
        f"When calling the API directly, send your username in the {SUBMITTER_HEADER} header.")


def normalize_submitter(value: str | None) -> str:
    """A person's username, from a username or an email address. Raises ValueError with the fix."""
    value = (value or "").strip()
    if not value or value == "(unset)":
        raise ValueError(f"Every experiment needs the name of the person submitting it. {_HOW}")
    if value.endswith(".gserviceaccount.com"):
        raise ValueError(f"{value} is a service account, which does not say who is submitting. "
                         f"Set {SUBMITTER_ENV} to your username, or send it in the {SUBMITTER_HEADER} header.")
    name = value.split("@", 1)[0]   # the address itself is not needed
    if not _NAME.fullmatch(name):
        raise ValueError("The submitter must be a username of up to 64 letters, digits, dots, underscores, "
                         f"plus signs or hyphens. {_HOW}")
    return name


def current_submitter() -> str:
    """The person at this machine: ARENA_SUBMITTER if set, otherwise the active gcloud login."""
    value = os.environ.get(SUBMITTER_ENV)
    if not value:
        try:
            value = subprocess.run(["gcloud", "config", "get-value", "account"], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=20).stdout
        except (OSError, subprocess.TimeoutExpired):
            value = None
    return normalize_submitter(value)
