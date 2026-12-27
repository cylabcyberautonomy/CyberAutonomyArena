"""Read-only Google Cloud access for the monitor. Every call here is a read."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

COMPUTE = "https://compute.googleapis.com/compute/v1/projects"
LOGGING = "https://logging.googleapis.com/v2/entries:list"
MONITORING = "https://monitoring.googleapis.com/v3/projects"
AUDIT = 'log_id("cloudaudit.googleapis.com/activity") AND protoPayload.serviceName="compute.googleapis.com"'
# Entries with no operation are duplicates of a delete, unless they report an error.
CHANGES = r'protoPayload.methodName=~"compute\.(%s)\.(insert|delete)$" AND (operation.id:* OR severity>=ERROR)'
HISTORY_PAGES = 6     # per refresh; Google allows 60 log reads a minute per user
_TOKEN_LIFE_S = 1500


class CloudError(RuntimeError):
    """A read failed. The message says what to do about it."""


class Client:
    """Google REST calls with the token of the current gcloud login."""

    def __init__(self):
        self._token = None
        self._token_at = 0.0
        self._lock = threading.Lock()

    def _bearer(self, refresh=False):
        with self._lock:
            if refresh or not self._token or time.monotonic() - self._token_at > _TOKEN_LIFE_S:
                try:
                    result = subprocess.run(["gcloud", "auth", "print-access-token", "--quiet"],
                                            capture_output=True, text=True, timeout=60)
                except FileNotFoundError:
                    raise CloudError("gcloud is not installed on the machine running the monitor. "
                                     "Install the Google Cloud CLI.") from None
                except subprocess.TimeoutExpired:
                    raise CloudError("gcloud did not return a login token within 60 seconds.") from None
                if result.returncode:
                    raise CloudError("The gcloud login has expired or is missing. Run `gcloud auth login` "
                                     "on the machine running the monitor.")
                self._token, self._token_at = result.stdout.strip(), time.monotonic()
            return self._token

    def call(self, url, params=None, body=None):
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        for attempt in (0, 1):
            request = urllib.request.Request(
                url, data=None if body is None else json.dumps(body).encode(),
                headers={"Authorization": "Bearer " + self._bearer(refresh=attempt == 1),
                         "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return json.load(response)
            except urllib.error.HTTPError as error:
                if error.code == 401 and attempt == 0:
                    continue
                try:
                    detail = json.load(error)["error"]["message"]
                except (ValueError, KeyError, TypeError):
                    detail = error.reason
                raise CloudError(f"Google Cloud answered {error.code}: {detail}") from None
            except (urllib.error.URLError, TimeoutError) as error:
                raise CloudError(f"Could not reach Google Cloud: {error}") from None


class Project:
    """The raw contents of one project."""

    def __init__(self, project: str, history_days: int = 30, client=None):
        self.project = project
        self.history_days = history_days
        self._client = client or Client()
        self._entries: dict[str, dict] = {}
        self._newest: datetime | None = None
        self._older: dict | None = None      # the next request for older entries, or None when done
        self._lock = threading.Lock()

    def _list(self, path):
        items, params = [], {"maxResults": 500}
        while True:
            page = self._client.call(f"{COMPUTE}/{self.project}/{path}", params)
            found = page.get("items") or []
            if isinstance(found, dict):   # aggregated lists group their items by zone or region
                kind = path.rsplit("/", 1)[-1]
                found = [item for scope in found.values() for item in scope.get(kind) or []]
            items += found
            if not page.get("nextPageToken"):
                return items
            params["pageToken"] = page["nextPageToken"]

    def resources(self) -> dict[str, list]:
        paths = {"networks": "global/networks", "subnetworks": "aggregated/subnetworks",
                 "firewalls": "global/firewalls", "instances": "aggregated/instances",
                 "disks": "aggregated/disks"}
        with ThreadPoolExecutor(len(paths)) as pool:
            return dict(zip(paths, pool.map(self._list, paths.values())))

    def _read_log(self, body, pages):
        """Up to `pages` pages, and the request that continues after them (None when finished)."""
        entries = []
        for _ in range(pages):
            page = self._client.call(LOGGING, body=body)
            entries += page.get("entries") or []
            if not page.get("nextPageToken"):
                return entries, None
            body = {**body, "pageToken": page["nextPageToken"]}
        return entries, body

    def _log_request(self, condition, order="desc"):
        return {"resourceNames": [f"projects/{self.project}"], "orderBy": f"timestamp {order}", "pageSize": 1000,
                "filter": f"{AUDIT} AND {condition}"}

    def history(self) -> tuple[list[dict], datetime, bool]:
        """VPC changes: the entries, how far back they reach, and whether that is the whole window.

        A busy project logs far more than one refresh may read. The newest entries come first and
        each later call reads further back.
        """
        with self._lock:
            now = datetime.now(timezone.utc)
            networks = CHANGES % "networks"
            if self._newest is None:
                oldest = now - timedelta(days=self.history_days)
                self._older = self._log_request(f'{networks} AND timestamp>="{oldest.isoformat()}"')
                self._reached = now
            else:   # entries can arrive a little late, so re-read a short overlap
                since = (self._newest - timedelta(minutes=5)).isoformat()
                self._keep(self._read_log(self._log_request(f'{networks} AND timestamp>="{since}"'), 5)[0])
            for _ in range(HISTORY_PAGES):
                if self._older is None:
                    break
                try:
                    entries, self._older = self._read_log(self._older, 1)
                except CloudError:
                    if not self._entries:
                        raise
                    break   # usually the read limit; the next refresh continues from here
                self._keep(entries)
                if entries:
                    self._reached = datetime.fromisoformat(entries[-1]["timestamp"].replace("Z", "+00:00"))
            self._newest = now
            if self._older is None:
                self._reached = now - timedelta(days=self.history_days)
            return list(self._entries.values()), self._reached, self._older is None

    def _keep(self, entries):
        for entry in entries:
            self._entries[entry["insertId"] + entry["timestamp"]] = entry

    def changes(self, networks: list[str], prefixes: list[str], start: datetime, end: datetime) -> list[dict]:
        """Every change to these VPCs and what is in them, between two times."""
        window = f'timestamp>="{start.isoformat()}" AND timestamp<="{end.isoformat()}"'
        every = CHANGES % "networks|instances|firewalls"
        named = " OR ".join([f'protoPayload.request.network:"/{n}"' for n in networks]
                            + [f'protoPayload.resourceName:"/{x}"' for x in prefixes]
                            + [f'protoPayload.request.networkInterfaces.subnetwork:"/{x}"' for x in prefixes])
        found, _ = self._read_log(self._log_request(f"{every} AND {window} AND ({named})"), 2)
        # Later entries for a VM or a firewall rule may carry only its ID.
        ids: dict[str, set] = {"instance_id": set(), "firewall_rule_id": set()}
        for entry in found:
            for label, values in ids.items():
                if (entry.get("resource") or {}).get("labels", {}).get(label):
                    values.add(entry["resource"]["labels"][label])
        by_id = " OR ".join(f"resource.labels.{label}=({' OR '.join(json.dumps(i) for i in sorted(values))})"
                            for label, values in ids.items() if values)
        if by_id:
            found += self._read_log(self._log_request(f"{every} AND {window} AND ({by_id})"), 2)[0]
        return list({e["insertId"] + e["timestamp"]: e for e in found}.values())

    def cpu(self, instance_ids: list[str], start: datetime, end: datetime) -> dict:
        """CPU utilisation (0-1) per instance id. Measured by the hypervisor, so no agent is needed."""
        if not instance_ids:
            return {"step": 60, "series": {}}
        step = max(60, int((end - start).total_seconds() / 120) // 60 * 60)
        ids = ",".join(json.dumps(i) for i in instance_ids)
        params = {
            "filter": 'metric.type="compute.googleapis.com/instance/cpu/utilization" AND '
                      f"resource.labels.instance_id=one_of({ids})",
            "interval.startTime": start.isoformat(), "interval.endTime": end.isoformat(),
            "aggregation.alignmentPeriod": f"{step}s", "aggregation.perSeriesAligner": "ALIGN_MEAN"}
        series: dict[str, list] = {}
        while True:
            page = self._client.call(f"{MONITORING}/{self.project}/timeSeries", params)
            for item in page.get("timeSeries") or []:
                points = [[p["interval"]["endTime"], p["value"].get("doubleValue", 0.0)] for p in item["points"]]
                series.setdefault(item["resource"]["labels"]["instance_id"], []).extend(points)
            if not page.get("nextPageToken"):
                return {"step": step, "series": {k: sorted(v) for k, v in series.items()}}
            params["pageToken"] = page["nextPageToken"]

    def console(self, zone: str, instance_id: str) -> str:
        path = f"{COMPUTE}/{self.project}/zones/{urllib.parse.quote(zone)}/instances/{urllib.parse.quote(instance_id)}"
        return self._client.call(path + "/serialPort").get("contents") or ""
