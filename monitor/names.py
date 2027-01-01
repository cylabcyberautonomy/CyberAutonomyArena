"""Submitters that people added afterwards, each for themself, shared by everyone who watches the project.

They are one JSON file in a Cloud Storage bucket: {run id: {"name": ..., "at": ...}}. A name never replaces a
submitter that Arena recorded.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
import urllib.parse

from .gcp import CloudError

STORAGE = "https://storage.googleapis.com/storage/v1/b"
UPLOAD = "https://storage.googleapis.com/upload/storage/v1/b"
FILE = "arena-monitor-names.json"
SAME_START_S = 120   # a run's start is read from the log or from the VPC, which differ by seconds
ATTEMPTS = 5


def is_bucket(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", name))


def _split(run_id):
    network, _, start = run_id.rpartition("@")
    return network, int(start) if start.isdecimal() else 0


def _same(a, b):
    (net_a, start_a), (net_b, start_b) = _split(a), _split(b)
    return net_a == net_b and abs(start_a - start_b) <= SAME_START_S


def apply(runs, saved):
    """Set `added_name` on each run: the name saved for it, unless Arena recorded a submitter."""
    by_network: dict[str, list] = {}
    for run_id, entry in saved.items():
        by_network.setdefault(_split(run_id)[0], []).append((run_id, entry["name"]))
    for run in runs:
        found = [] if run["details"].get("submitted_by") else by_network.get(run["network"], [])
        run["added_name"] = next((name for run_id, name in found if _same(run_id, run["id"])), None)


class Names:
    def __init__(self, client, bucket: str):
        self._client, self.bucket = client, bucket
        self._file = f"{STORAGE}/{bucket}/o/{FILE}"

    def _explain(self, error):
        if error.code == 404:
            return CloudError(f"The bucket {self.bucket} does not exist. Check --names-bucket. To create the bucket, refer to docs/monitor.md.", 404)
        if error.code == 403:
            return CloudError(f"Your Google login has no permission to use the bucket {self.bucket}. Ask the bucket owner for the role "
                              f"Storage Object User (roles/storage.objectUser) on it. {error}", 403)
        return error

    def _no_file_yet(self, error):
        """Whether the read failed only because nobody has added a name. Raises when the bucket itself is missing."""
        if error.code != 404:
            return False
        self._client.call(f"{STORAGE}/{self.bucket}/o", {"maxResults": 1, "fields": "kind"})
        return True

    def _load(self, generation=None):
        params = {"alt": "media", **({"generation": generation} if generation else {})}
        saved = self._client.call(self._file, params)
        if not isinstance(saved, dict) or not all(isinstance(e, dict) and isinstance(e.get("name"), str) for e in saved.values()):
            raise CloudError(f"{FILE} in the bucket {self.bucket} does not have the correct format. Restore or delete the file.")
        return saved

    def read(self) -> dict:
        try:
            try:
                return self._load()
            except CloudError as error:
                if self._no_file_yet(error):
                    return {}
                raise
        except CloudError as error:
            raise self._explain(error) from None
        except ValueError:
            raise CloudError(f"{FILE} in the bucket {self.bucket} is not a JSON file. Restore or delete the file.") from None

    def save(self, run_id: str, name: str, remove: bool = False) -> dict:
        """Add or remove the caller's own `name`. Returns all names. Names that others save meanwhile are kept."""
        for _ in range(ATTEMPTS):
            try:
                try:
                    generation = str(self._client.call(self._file, {"fields": "generation"})["generation"])
                    saved = self._load(generation)
                except CloudError as error:
                    if not self._no_file_yet(error):
                        raise
                    generation, saved = "0", {}   # 0: only if there is still no file
                other = next((e["name"] for k, e in saved.items() if _same(k, run_id) and e["name"] != name), None)
                if other:
                    raise CloudError(f"{other} added a name to this experiment before. Only {other} can remove it.")
                saved = {k: v for k, v in saved.items() if not _same(k, run_id)}
                if not remove:
                    saved[run_id] = {"name": name, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
                query = urllib.parse.urlencode({"uploadType": "media", "name": FILE, "ifGenerationMatch": generation})
                self._client.call(f"{UPLOAD}/{self.bucket}/o?{query}", body=saved, method="POST")
                return saved
            except CloudError as error:
                if error.code != 412:   # 412: someone else saved a name in between
                    raise self._explain(error) from None
            except ValueError:
                raise CloudError(f"{FILE} in the bucket {self.bucket} is not a JSON file. Restore or delete the file.") from None
        raise CloudError("Other users save names at this time. Try again.")
