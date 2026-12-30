"""Google Cloud access for the monitor. Every call here is a read, except Project.delete()."""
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
CATALOG = "https://cloudbilling.googleapis.com/v1/services/6F81-5844-456A/skus"   # Compute Engine's list prices
USERINFO = "https://openidconnect.googleapis.com/v1/userinfo"
MONITORING = "https://monitoring.googleapis.com/v3/projects"
AUDIT = 'log_id("cloudaudit.googleapis.com/activity") AND protoPayload.serviceName="compute.googleapis.com"'
# Entries with no operation are duplicates of a delete, unless they report an error.
CHANGES = r'protoPayload.methodName=~"compute\.(%s)\.(insert|delete)$" AND (operation.id:* OR severity>=ERROR)'
MACHINE_CHANGES = r'protoPayload.methodName=~"compute\.instances\.(insert|start|stop|delete)$" AND operation.id:*'
MACHINES_TTL_S, MACHINES_EARLIER_DAYS = 300, 30   # a VM may have been started long before the experiments it deploys
HISTORY_PAGES = 6     # per refresh; Google allows 60 log reads a minute per user
IDS_PER_READ = 500    # a log filter may not be longer than 20,000 characters
_TOKEN_LIFE_S = 1500
DELETE_POLL_S, DELETE_LIMIT_S = 2, 900
SIGN_IN_LIMIT_S = 300


class CloudError(RuntimeError):
    """A call failed. The message says what to do about it."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class Client:
    """Google REST calls with the token of the current gcloud login."""

    def __init__(self):
        self._token = None
        self._token_at = 0.0
        self._lock = threading.Lock()
        self._signing_in = None

    def account(self) -> dict:
        """Who is logged in to gcloud now, as Google says."""
        self._bearer(refresh=True)   # the login may have changed since the last token
        return self.call(USERINFO)

    def sign_in(self):
        """Open Google's sign-in page in this machine's browser and wait for it. gcloud then uses that account."""
        if self._signing_in and self._signing_in.poll() is None:
            self._signing_in.terminate()   # its page was left open; only the latest counts
        try:
            self._signing_in = process = subprocess.Popen(["gcloud", "auth", "login", "--brief"], stdin=subprocess.DEVNULL,
                                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            raise CloudError("gcloud is not installed on the machine that runs the monitor. Install the Google Cloud CLI.") from None
        try:
            code = process.wait(timeout=SIGN_IN_LIMIT_S)
        except subprocess.TimeoutExpired:
            process.terminate()
            raise CloudError("The sign-in was not completed in 5 minutes. Try again.") from None
        if code:
            raise CloudError("The sign-in was not completed. Try again, or run `gcloud auth login` in a terminal on this machine.")

    def _bearer(self, refresh=False):
        with self._lock:
            if refresh or not self._token or time.monotonic() - self._token_at > _TOKEN_LIFE_S:
                try:
                    result = subprocess.run(["gcloud", "auth", "print-access-token", "--quiet"],
                                            capture_output=True, text=True, timeout=60)
                except FileNotFoundError:
                    raise CloudError("gcloud is not installed on the machine that runs the monitor. "
                                     "Install the Google Cloud CLI.") from None
                except subprocess.TimeoutExpired:
                    raise CloudError("gcloud did not supply a login token in 60 seconds.") from None
                if result.returncode:
                    raise CloudError("The gcloud login is expired or missing. Run `gcloud auth login` "
                                     "on the machine that runs the monitor.", 401)
                self._token, self._token_at = result.stdout.strip(), time.monotonic()
            return self._token

    def call(self, url, params=None, body=None, quota_project=None, method=None):
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        for attempt in (0, 1):
            request = urllib.request.Request(
                url, data=None if body is None else json.dumps(body).encode(), method=method,
                headers={"Authorization": "Bearer " + self._bearer(refresh=attempt == 1),
                         "Content-Type": "application/json",
                         **({"X-Goog-User-Project": quota_project} if quota_project else {})})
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
                raise CloudError(f"Google Cloud returned error {error.code}: {detail}", error.code) from None
            except (urllib.error.URLError, TimeoutError) as error:
                raise CloudError(f"The monitor could not connect to Google Cloud: {error}") from None


def person(account: dict) -> str:
    """The name of a gcloud login's owner: the part of the address before the @, as Arena records submitters."""
    email = account.get("email")
    if not isinstance(email, str) or account.get("email_verified") is not True:
        raise CloudError("This gcloud login has no verified email address. Sign in with your own Google account.", 401)
    if email.endswith(".gserviceaccount.com"):
        raise CloudError("This gcloud login is a service account. It does not identify a person. Sign in with your own Google account.", 401)
    return email.split("@", 1)[0]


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
        self._types: dict[tuple[str, str], dict] = {}
        self._images: dict[str, int] = {}
        self._machine_log: tuple[float, list] | None = None
        self._catalog: tuple[list, dict] | None = None   # the pages of the price list read so far, and the next request

    def account(self) -> dict:
        return self._client.account()

    def sign_in(self):
        self._client.sign_in()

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
                 "disks": "aggregated/disks", "routers": "aggregated/routers"}
        with ThreadPoolExecutor(len(paths)) as pool:
            return dict(zip(paths, pool.map(self._list, paths.values())))

    def delete(self, path):
        """Delete one resource and wait until it is gone. One that is already gone is fine."""
        try:
            operation = self._client.call(f"{COMPUTE}/{self.project}/{path}", method="DELETE")
            limit = time.monotonic() + DELETE_LIMIT_S
            while operation.get("status") != "DONE":
                if time.monotonic() > limit:
                    raise CloudError("Google Cloud did not complete the deletion in the permitted time.")
                time.sleep(DELETE_POLL_S)
                operation = self._client.call(f"{COMPUTE}/{operation['selfLink'].split('/projects/', 1)[1]}")
        except CloudError as error:
            if error.code == 404:
                return
            raise
        if problems := (operation.get("error") or {}).get("errors"):
            raise CloudError(problems[0].get("message") or problems[0].get("code") or "unknown error")

    def skus(self) -> list[dict]:
        """Google's public Compute Engine prices, in USD. After a limit or a lost connection, the next call continues there."""
        def read(**quota):
            while True:
                items, params = self._catalog or ([], {"currencyCode": "USD", "pageSize": 5000})
                try:
                    page = self._client.call(CATALOG, params, **quota)
                except CloudError as error:
                    if error.code not in (None, 403, 429):   # such as a page token that is no longer valid
                        self._catalog = None
                    raise
                items = items + (page.get("skus") or [])
                if not page.get("nextPageToken"):
                    self._catalog = None
                    return items
                self._catalog = items, {**params, "pageToken": page["nextPageToken"]}
        try:
            return read()
        except CloudError as error:
            if error.code not in (403, 429):
                raise
            # Some logins must name a project that has the API enabled. Others share one limit with every gcloud user.
            try:
                return read(quota_project=self.project)
            except CloudError as own:
                raise (error if error.code == 429 else own) from None

    def machine_sizes(self, wanted) -> dict[tuple[str, str], dict]:
        """vCPUs and memory of each (zone, machine type). One that cannot be read is left out."""
        for zone, name in set(wanted) - self._types.keys():
            try:
                self._types[zone, name] = self._client.call(f"{COMPUTE}/{self.project}/zones/{zone}/machineTypes/{name}")
            except CloudError:
                continue   # the estimate names the type as unpriced; the next refresh tries again
        return self._types

    def image_sizes(self, wanted) -> dict[str, int]:
        """The size in GB of each disk image, by the path that a VM's creation named. A deleted image is left out."""
        for image in {i for i in wanted if i} - self._images.keys():
            try:
                found = self._client.call(f"{COMPUTE.removesuffix('/projects')}/{image[image.index('projects/'):]}")
                self._images[image] = int(found["diskSizeGb"])
            except (CloudError, ValueError, KeyError):
                continue
        return self._images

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

    def machine_changes(self) -> list[dict]:
        """Every creation, start, stop and deletion of an orchestration VM, from before the history begins until now."""
        if self._machine_log is None or time.monotonic() - self._machine_log[0] > MACHINES_TTL_S:
            since = datetime.now(timezone.utc) - timedelta(days=self.history_days + MACHINES_EARLIER_DAYS)
            window = f'{AUDIT} AND timestamp>="{since.isoformat()}" AND {MACHINE_CHANGES}'
            found = self._read_log(self._log_request(
                f'{window} AND (protoPayload.resourceName=~"/instances/([^/]*-)?orch" OR protoPayload.request.labels.value="orchestration")'), 5)[0]
            named = {e["protoPayload"]["resourceName"].rsplit("/", 1)[-1] for e in found}
            rest = sorted(n for n in named if "orch" not in n)   # known by their label, which only the creation shows
            if rest:
                some = "|".join(rest)
                found += self._read_log(self._log_request(f'{window} AND protoPayload.resourceName=~"/instances/({some})$"'), 5)[0]
            self._machine_log = time.monotonic(), list({e["insertId"] + e["timestamp"]: e for e in found}.values())
        return self._machine_log[1]

    def _keep(self, entries):
        for entry in entries:
            self._entries[entry["insertId"] + entry["timestamp"]] = entry

    def changes(self, networks: list[str], prefixes: list[str], start: datetime, end: datetime, pages: int = 2,
                kinds: str = "networks|instances|firewalls", stops: bool = False) -> list[dict]:
        """Every change to these VPCs and what is in them, between two times, from up to `pages` pages per read.

        `stops` adds when their VMs were stopped and started again."""
        window = f'timestamp>="{start.isoformat()}" AND timestamp<="{end.isoformat()}"'
        every = (CHANGES % kinds).replace("(insert|delete)", "(insert|delete|stop|start)") if stops else CHANGES % kinds
        named = " OR ".join([f'protoPayload.request.network:"/{n}"' for n in networks]
                            + [f'protoPayload.resourceName:"/{x}"' for x in prefixes]
                            + [f'protoPayload.request.networkInterfaces.subnetwork:"/{x}"' for x in prefixes])
        found, _ = self._read_log(self._log_request(f"{every} AND {window} AND ({named})"), pages)
        # Later entries for a VM or a firewall rule may carry only its ID.
        ids: dict[str, set] = {"instance_id": set(), "firewall_rule_id": set()}
        for entry in found:
            for label, values in ids.items():
                if (entry.get("resource") or {}).get("labels", {}).get(label):
                    values.add(entry["resource"]["labels"][label])
        for label, values in ids.items():
            wanted = sorted(values)
            for at in range(0, len(wanted), IDS_PER_READ):
                some = " OR ".join(json.dumps(i) for i in wanted[at:at + IDS_PER_READ])
                found += self._read_log(self._log_request(f"{every} AND {window} AND resource.labels.{label}=({some})"), pages)[0]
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
