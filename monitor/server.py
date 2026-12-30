"""Serve the monitor: a local page over one Google Cloud project."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import threading
import time
import urllib.parse

from . import cost, kill, model, names
from .gcp import CloudError, Project, person

STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/app.css": ("app.css", "text/css")}
OVERVIEW_TTL_S = 15
DETAIL_TTL_S = 45
PRICES_TTL_S, PRICES_RETRY_S, PRICES_BUSY_S = 12 * 3600, 300, 60
PRICES_WAIT_S, PRICES_OLD = 5, timedelta(days=7)
MARGIN = timedelta(minutes=2)
REPORT_BATCH, SMALL_BATCH = 40, 5   # ended runs read per call; Google allows 60 log reads a minute per user
REPORT_PAGES = 10


def is_local(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Monitor:
    def __init__(self, project: Project, allow_kill: bool = False, names_bucket: str | None = None,
                 price_file: Path | None = None):
        self.project = project
        self._names = names.Names(project._client, names_bucket) if names_bucket else None
        self._saved_names: dict[str, dict] = {}
        self.allow_kill = allow_kill
        self._kills: dict[str, dict] = {}      # by run id
        self._kill_lock = threading.Lock()
        self._past: dict[str, dict] = {}       # cost of ended runs, by run id
        self._past_lock = threading.Lock()
        self._actors: dict[str, str] = {}      # who created runs that are older than the history, by run id
        self._recalling: threading.Thread | None = None
        self._batch = REPORT_BATCH
        self._overview = None
        self._resources = None
        self._loaded = 0.0
        self._lock = threading.Lock()
        self._had_vms: dict[str, datetime] = {}
        self._details: dict[str, tuple[float, dict]] = {}
        self._price_file = price_file
        self._prices, self._prices_at = cost.load_prices(price_file) if price_file else ({}, None)
        self._prices_error = None
        age = (datetime.now(timezone.utc) - self._prices_at).total_seconds() if self._prices_at else PRICES_TTL_S
        if not any(kind == "ip" for kind, *_ in self._prices):   # saved by a monitor that did not price addresses
            age = PRICES_TTL_S
        self._prices_due = time.monotonic() + max(0.0, PRICES_TTL_S - max(0.0, age))
        self._reading: threading.Thread | None = None

    def _add_costs(self, runs, resources, now):
        """Give each live run its estimated cost. Returns a warning when there are no prices to do it with."""
        if time.monotonic() >= self._prices_due and not (self._reading and self._reading.is_alive()):
            self._reading = threading.Thread(target=self._read_prices, daemon=True)
            self._reading.start()
        if not self._prices:
            self._reading.join(PRICES_WAIT_S)   # usually enough; a slower list does not hold up the page
        sizes = self.project.machine_sizes(cost.machine_types(resources)) if self._prices else {}
        for run in runs:
            run["cost"] = cost.estimate(run["network"], resources, sizes, self._prices, now) if run["live"] and self._prices else None
            if run["live"] and run["vms"]:
                self._past.pop(run["id"], None)   # it has VMs again, so what was read about it is out of date
            elif run["cost"] and run["id"] in self._past:   # its VMs are gone, but the log has them
                run["cost"] = self._past[run["id"]]
        if self._prices:
            if self._prices_error and now - self._prices_at > PRICES_OLD:
                return f"Costs use the Google prices of {self._prices_at:%B %d, %Y}. The monitor could not read newer prices. {self._prices_error}"
            return None
        if not self._prices_error:
            return "Costs are not available yet. The monitor still reads the Google price list."
        return f"Costs are not available. The monitor could not read the Google price list. It will try again automatically. {self._prices_error}"

    def _read_prices(self):
        retry = PRICES_RETRY_S
        try:
            prices = cost.price_list(self.project.skus())
            if prices:
                now = datetime.now(timezone.utc)
                if self._price_file:
                    try:
                        cost.save_prices(self._price_file, prices, now)
                    except OSError as error:
                        print(f"The prices could not be saved for the next start: {error}", flush=True)
                if prices.keys() != self._prices.keys():   # something has a price now that had none
                    self._past.clear()
                self._prices, self._prices_at, self._prices_error = prices, now, None
            else:
                self._prices_error = "The list contains no price that the monitor can use."
        except CloudError as error:   # prices read earlier stay in use
            self._prices_error = str(error)
            retry = PRICES_BUSY_S if error.code == 429 else PRICES_RETRY_S   # a limit per minute
        except Exception as error:   # an unexpected list must not end the retries without a word
            self._prices_error = f"The format of the list is not correct ({error!r})."
        self._prices_due = time.monotonic() + (retry if self._prices_error else PRICES_TTL_S)

    def overview(self):
        """The derived view. Shared for a few seconds so open tabs do not multiply cloud calls."""
        with self._lock:
            if self._overview is None or time.monotonic() - self._loaded > OVERVIEW_TTL_S:
                warnings, now = [], datetime.now(timezone.utc)
                entries, reached, complete, recent = [], now, False, []
                try:   # before the resources, so a VPC deleted meanwhile is not taken for a live one
                    entries, reached, complete = self.project.history()
                except CloudError as error:
                    warnings.append(f"Ended experiments and Google accounts are not available. The monitor could not read the audit log. {error}")
                resources = self.project.resources()
                empty = model.empty_networks(resources)
                if empty and entries:
                    try:
                        recent = self.project.changes(empty, [n.removesuffix(model.VPC_SUFFIX) for n in empty],
                                                      now - model.STALLED_AFTER, now)
                    except CloudError as error:
                        warnings.append(f"The state \"Left over\" may be incorrect. The monitor could not read the recent changes. {error}")
                self._resources = resources
                self._had_vms.update((n["name"], now) for n in resources["networks"] if n["name"] not in empty)
                view = model.build(resources, entries, recent, self._had_vms)
                for run in view["runs"]:
                    run["actor"] = run["actor"] or self._actors.get(run["id"])
                machines = []
                if any((r["actor"] or "").endswith(".gserviceaccount.com") and not r["details"].get("submitted_by") for r in view["runs"]):
                    try:
                        machines = self.project.machine_changes()
                    except CloudError as error:
                        warnings.append(f"Some submitters may be missing. The monitor could not read who started the orchestration VMs. {error}")
                model.add_launchers(view["runs"], machines, resources["instances"])
                if problem := self._add_costs(view["runs"], resources, now):
                    warnings.append(problem)
                self._recall([r for r in view["runs"] if r["state"] == "Left over"], {r["range"] for r in view["runs"]}, now)
                if self._names:
                    try:
                        self._saved_names = self._names.read()
                    except CloudError as error:   # names read earlier stay in use
                        warnings.append(f"Some added names may be missing. {error}")
                names.apply(view["runs"], self._saved_names)
                self._overview = {**view, "project": self.project.project,
                                  "warnings": warnings, "history_from": reached, "history_complete": complete,
                                  "read_at": datetime.now(timezone.utc)}
                self._loaded = time.monotonic()
            return {**self._overview, "can_kill": self.allow_kill, "can_name": bool(self._names), "kills": self._kills_now()}

    def run(self, run_id):
        """One run's hosts, events and CPU, read when someone opens it."""
        view = self.overview()
        run = next((r for r in view["runs"] if r["id"] == run_id), None)
        if run is None:
            raise CloudError("The experiment is not in the available history. Refresh the page.")
        loaded, value = self._details.get(run_id, (0.0, None))
        if value and value["live"] == run["live"] and (not run["live"] or time.monotonic() - loaded < DETAIL_TTL_S):
            return value
        now = datetime.now(timezone.utc)
        start, end, warnings, entries = run["start"] or run["end"] - timedelta(days=1), run["end"] or now, [], []
        try:
            entries = self.project.changes([run["network"]], [run["range"]], start - MARGIN,
                                           end + MARGIN if run["end_exact"] else now,
                                           kinds="networks|instances|firewalls|subnetworks")
        except CloudError as error:
            warnings.append(f"The monitor could not read the events. {error}")
        value = model.detail(run, self._resources, entries, {r["range"] for r in view["runs"]})
        cpu = None
        try:
            cpu = {**self.project.cpu([vm["id"] for vm in value["vms"]], start - MARGIN, end), "start": start, "end": end}
        except CloudError as error:
            warnings.append(f"The monitor could not read the CPU data. {error}")
        value.update(cpu=cpu, warnings=warnings, live=run["live"])
        if not warnings:
            self._details[run_id] = (time.monotonic(), value)
        return value

    def _kills_now(self):
        """The kills since the monitor started. `returned`: the VPC exists again, as a new one of the same name."""
        ids = {n["name"]: n.get("id") for n in self._resources["networks"]}
        return [{**k, "returned": k["state"] == "done" and ids.get(k["network"], k["network_id"]) != k["network_id"]}
                for k in list(self._kills.values())]

    def _read_past(self, batch, ranges):
        """Work out from the audit log what these runs cost, for VMs, disks and external IPs that no longer exist."""
        entries = self.project.changes([r["network"] for r in batch], [r["range"] for r in batch],
                                       min(r["start"] for r in batch) - MARGIN, max(r["end"] for r in batch) + MARGIN, REPORT_PAGES, stops=True)
        ops = sorted(model.operations(entries), key=lambda o: o["start"])
        vms = {r["id"]: model.past_vms(r, ops, ranges) for r in batch}
        every = [vm for some in vms.values() for vm in some]
        sizes = self.project.machine_sizes(cost.machine_types({"instances": every}))
        images = self.project.image_sizes((d.get("initializeParams") or {}).get("sourceImage") for vm in every for d in vm["disks"])
        for r in batch:
            mine = vms[r["id"]]
            self._past[r["id"]] = cost.estimate(r["network"], {"instances": mine, "disks": model.past_disks(mine, images)},
                                                sizes, self._prices, r["end"])
            made = next((o for o in ops if o["kind"] == "networks" and o["verb"] == "insert" and o["name"] == r["network"]
                         and not o["error"] and abs(o["start"] - r["start"]) <= MARGIN), None)
            if made and made["actor"]:
                self._actors[r["id"]] = made["actor"]

    def _recall(self, left_over, ranges, now):
        """Read, beside the page, what left-over runs cost before their VMs were deleted. The next refresh shows it."""
        batch = [{**r, "end": now} for r in left_over if r["start"] and r["id"] not in self._past]
        if not batch or not self._prices or (self._recalling and self._recalling.is_alive()):
            return

        def work():
            try:
                with self._past_lock:
                    self._read_past(batch, ranges)
                self._loaded = float("-inf")
            except CloudError as error:   # the next refresh tries again
                print(f"The cost of left-over experiments could not be read yet: {error}", flush=True)
        self._recalling = threading.Thread(target=work, daemon=True)
        self._recalling.start()

    def past_costs(self):
        """What ended runs cost. Each call reads a few more, newest first, and `left` counts the rest."""
        view, problem = self.overview(), None
        with self._past_lock:
            missing = [r for r in view["runs"] if not r["live"] and r["id"] not in self._past] if self._prices else []
            batch, ranges = missing[:self._batch], {r["range"] for r in view["runs"]}
            unknown = {"so_far": None, "per_hour": 0.0, "unpriced": []}
            self._past.update((r["id"], unknown) for r in batch if not r["start"])   # began before the history
            batch = [r for r in batch if r["start"]]
            if batch:
                try:
                    self._read_past(batch, ranges)
                    self._batch = REPORT_BATCH
                except CloudError as error:
                    if error.code == 400 and self._batch > SMALL_BATCH:   # many large runs make the request too long
                        self._batch = SMALL_BATCH
                    else:
                        problem = f"The costs of ended experiments are not complete. The monitor could not read the audit log. {error}"
            return {"costs": dict(self._past), "left": sum(r["id"] not in self._past for r in missing), "problem": problem}

    def me(self):
        """Who is logged in to gcloud on this machine. `problem` says why that cannot be used and a sign-in would help."""
        self._need_names()
        try:
            account = self.project.account()
            return {"name": person(account), "email": account["email"], "problem": None}
        except CloudError as error:
            if error.code != 401:
                raise
            return {"name": None, "email": None, "problem": str(error)}

    def sign_in(self):
        self._need_names()
        self.project.sign_in()
        return self.me()

    def _need_names(self):
        if not self._names:
            raise CloudError("This monitor has no storage for names. Start it with --names-bucket.")

    def name(self, run_id, name):
        """Put the person logged in to gcloud on a run for which Arena recorded nobody. An empty name removes theirs.

        `name` is what the page showed. It is only compared: nobody can add another person."""
        self._need_names()
        run = next((r for r in self.overview()["runs"] if r["id"] == run_id), None)
        if run is None:
            raise CloudError("The experiment is not in the available history. Refresh the page.")
        if run["details"].get("submitted_by"):
            raise CloudError("Arena recorded the submitter of this experiment. You cannot change the name.")
        if not run["start"]:
            raise CloudError("The start time of this experiment is not known yet. You cannot add a name now.")
        mine = person(self.project.account())
        if name and name != mine:
            raise CloudError(f"Your gcloud login is {mine}. You can add only that name. Open Add name again.")
        saved = self._names.save(run_id, mine, remove=not name)
        with self._lock:
            self._saved_names = saved
            names.apply(self._overview["runs"], saved)
        return {"name": name}

    def kill(self, run_id, confirm):
        """Start deleting a live run's VPC and all that is in it. `confirm` must be the experiment's name."""
        if not self.allow_kill:
            raise CloudError("This monitor is read-only. To delete experiments here, start the monitor with --allow-kill.")
        run = next((r for r in self.overview()["runs"] if r["id"] == run_id and r["live"]), None)
        if run is None:
            raise CloudError("The experiment ended. Refresh the page.")
        if confirm != run["experiment"]:
            raise CloudError("The name does not match the experiment.")
        seen = next(n for n in self._resources["networks"] if n["name"] == run["network"])
        with self._kill_lock:
            if (self._kills.get(run_id) or {}).get("state") == "running":
                return self._kills[run_id]
            steps = kill.plan(run["network"], seen.get("id"), self.project.resources())   # as it is now, not as last shown
            job = self._kills[run_id] = {"id": run_id, "network": run["network"], "network_id": seen.get("id"), "experiment": run["experiment"],
                                         "state": "running", "step": steps[0][0], "error": None, "at": datetime.now(timezone.utc)}

        def work():
            try:
                kill.carry_out(steps, self.project.delete, lambda what: job.update(step=what))
                job.update(state="done", at=datetime.now(timezone.utc))
            except Exception as error:   # whatever it was, the page must not go on saying "running"
                job.update(state="failed", error=str(error), at=datetime.now(timezone.utc))
            self._loaded = float("-inf")
            print(f"Kill of {run['experiment']} ({run['network']}): {job['state']} {job['error'] or ''}", flush=True)
        print(f"Killing {run['experiment']} ({run['network']})", flush=True)
        threading.Thread(target=work, daemon=True).start()
        return job

    def console(self, vm_id):
        self.overview()
        vm = next((i for i in self._resources["instances"] if str(i["id"]) == vm_id), None)
        if vm is None:
            raise CloudError("The VM no longer exists. Google Cloud deletes the console output together with the VM.")
        return {"text": self.project.console(model.base(vm["zone"]), vm_id)}


def make_server(monitor: Monitor, host: str, port: int) -> ThreadingHTTPServer:
    # Read once, so an update on disk cannot pair a newer page with this older server.
    pages = {path: (kind, (STATIC / name).read_bytes()) for path, (name, kind) in FILES.items()}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _send(self, code, kind, body):
            self.send_response(code)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _answer(self, act):
            try:
                code, value = 200, act()
            except CloudError as error:
                code, value = 502, {"error": str(error)}
            self._send(code, "application/json", json.dumps(value, default=lambda d: d.isoformat()).encode())

        def _own_page(self):
            """Whether the request comes from this page, not from another site open in the same browser."""
            host = self.headers.get("Host") or ""
            return (is_local(urllib.parse.urlsplit("//" + host).hostname or "")   # also refuses a name rebound to this address
                    and self.headers.get("Origin") == f"http://{host}"
                    and self.headers.get("Content-Type") == "application/json")

        def do_POST(self):
            act, fields = {"/api/kill": (monitor.kill, ("id", "confirm")), "/api/name": (monitor.name, ("id", "name")),
                           "/api/me": (monitor.me, ()), "/api/sign-in": (monitor.sign_in, ())}.get(self.path, (None, ()))
            if not act:
                return self._send(404, "text/plain", b"Not found")
            if not self._own_page():
                return self._send(403, "application/json", b'{"error": "Only the monitor page on this machine can send this request."}')
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10000)))
                given = [str(body[field]) for field in fields]
            except (ValueError, KeyError, TypeError):
                return self._send(400, "application/json", b'{"error": "The request is not complete."}')
            self._answer(lambda: act(*given))

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            wanted = (urllib.parse.parse_qs(url.query).get("id") or [""])[0]
            routes = {"/api/overview": monitor.overview, "/api/run": lambda: monitor.run(wanted), "/api/costs": monitor.past_costs,
                      "/api/console": lambda: monitor.console(wanted)}
            if url.path in pages:
                self._send(200, *pages[url.path])
            elif url.path in routes:
                self._answer(routes[url.path])
            else:
                self._send(404, "text/plain", b"Not found")

    return ThreadingHTTPServer((host, port), Handler)
