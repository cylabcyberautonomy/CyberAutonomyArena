"""Serve the monitor: a local page over one Google Cloud project."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
import urllib.parse

from . import model
from .gcp import CloudError, Project

STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/app.css": ("app.css", "text/css")}
OVERVIEW_TTL_S = 15
DETAIL_TTL_S = 45
MARGIN = timedelta(minutes=2)


class Monitor:
    def __init__(self, project: Project):
        self.project = project
        self._overview = None
        self._resources = None
        self._loaded = 0.0
        self._lock = threading.Lock()
        self._had_vms: dict[str, datetime] = {}
        self._details: dict[str, tuple[float, dict]] = {}

    def overview(self):
        """The derived view. Shared for a few seconds so open tabs do not multiply cloud calls."""
        with self._lock:
            if self._overview is None or time.monotonic() - self._loaded > OVERVIEW_TTL_S:
                warnings, now = [], datetime.now(timezone.utc)
                entries, reached, complete, recent = [], now, False, []
                try:   # before the resources, so a VPC deleted meanwhile is not taken for a live one
                    entries, reached, complete = self.project.history()
                except CloudError as error:
                    warnings.append(f"Ended runs and Google accounts are missing. The audit log could not be read: {error}")
                resources = self.project.resources()
                empty = model.empty_networks(resources)
                if empty and entries:
                    try:
                        recent = self.project.changes(empty, [n.removesuffix(model.VPC_SUFFIX) for n in empty],
                                                      now - model.STALLED_AFTER, now)
                    except CloudError as error:
                        warnings.append(f"\"Left over\" may be wrong for runs without VMs. Their recent changes could not be read: {error}")
                self._resources = resources
                self._had_vms.update((n["name"], now) for n in resources["networks"] if n["name"] not in empty)
                self._overview = {**model.build(resources, entries, recent, self._had_vms), "project": self.project.project,
                                  "warnings": warnings, "history_from": reached, "history_complete": complete,
                                  "read_at": datetime.now(timezone.utc)}
                self._loaded = time.monotonic()
            return self._overview

    def run(self, run_id):
        """One run's hosts, events and CPU, read when someone opens it."""
        view = self.overview()
        run = next((r for r in view["runs"] if r["id"] == run_id), None)
        if run is None:
            raise CloudError("That run is no longer in the project's history. Refresh the page.")
        loaded, value = self._details.get(run_id, (0.0, None))
        if value and value["live"] == run["live"] and (not run["live"] or time.monotonic() - loaded < DETAIL_TTL_S):
            return value
        now = datetime.now(timezone.utc)
        start, end, warnings, entries = run["start"] or run["end"] - timedelta(days=1), run["end"] or now, [], []
        try:
            entries = self.project.changes([run["network"]], [run["range"]], start - MARGIN,
                                           end + MARGIN if run["end_exact"] else now)
        except CloudError as error:
            warnings.append(f"Events could not be read: {error}")
        value = model.detail(run, self._resources, entries, {r["range"] for r in view["runs"]})
        cpu = None
        try:
            cpu = {**self.project.cpu([vm["id"] for vm in value["vms"]], start - MARGIN, end), "start": start, "end": end}
        except CloudError as error:
            warnings.append(f"CPU could not be read: {error}")
        value.update(cpu=cpu, warnings=warnings, live=run["live"])
        if not warnings:
            self._details[run_id] = (time.monotonic(), value)
        return value

    def console(self, vm_id):
        self.overview()
        vm = next((i for i in self._resources["instances"] if str(i["id"]) == vm_id), None)
        if vm is None:
            raise CloudError("That VM no longer exists, and Google Cloud discards its console with it.")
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

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            wanted = (urllib.parse.parse_qs(url.query).get("id") or [""])[0]
            routes = {"/api/overview": monitor.overview, "/api/run": lambda: monitor.run(wanted),
                      "/api/console": lambda: monitor.console(wanted)}
            if url.path in pages:
                self._send(200, *pages[url.path])
            elif url.path in routes:
                try:
                    code, value = 200, routes[url.path]()
                except CloudError as error:
                    code, value = 502, {"error": str(error)}
                self._send(code, "application/json",
                           json.dumps(value, default=lambda d: d.isoformat()).encode())
            else:
                self._send(404, "text/plain", b"Not found")

    return ThreadingHTTPServer((host, port), Handler)
