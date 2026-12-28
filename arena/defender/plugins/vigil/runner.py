#!/usr/bin/env python3
"""The vigil plugin's runner: installs Vigil SOC on the defender box and feeds it the estate's alerts.

    python3 runner.py <runner config.json>

The plugin starts it on the box. Stdlib only. The model key is OPENROUTER_API_KEY in its environment. The runner

1. installs what Vigil's `start.sh` expects (Vigil's own `scripts/bootstrap.sh`: Docker, Node), writes its
   `.env` (unauthenticated local API, the model key, the box Elasticsearch) and runs `./start.sh -d`;
2. configures it over its API: the OpenRouter provider, the model of every component, AutoOps (the
   orchestrator that investigates what triage escalates) and the Elasticsearch integration its agents query;
3. writes `<log_dir>/defender_ready`, then bridges until SIGTERM: Vigil has no Falco ingestion, so each new
   Falco alert in the box Elasticsearch becomes one Vigil finding (repeats of a rule on a host are folded
   into the first for `dedupe_window_s`), and what Vigil concluded (findings with their triage, cases,
   investigations, proposed response actions) is written to `log_dir` every `snapshot_interval_s`.

Vigil proposes response actions as approval requests and executes none of them on a Linux host. With
`approvals: "record"` they stay pending and are only recorded. With `approvals: "always_approve"` the runner
is the analyst and the executor: it approves every request as it appears (a run parked on one resumes) and
carries the action out on the estate itself, over SSH with the scoped key (`Estate`, `ACTION_SCRIPTS`):
isolate_host, block_ip, block_domain, disable_user, quarantine_file. Vigil also has a reviewer that holds
a "malicious" conclusion it finds under-corroborated as needs_review, and then files none of the actions
the investigation asked for; always_approve answers that hold as well, taking the held actions from the
run's ledger (`held_proposals`). Every decision and its per-host outcome is a line of `vigil_actions.jsonl`.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

API = "http://127.0.0.1:6987"
AGENT_API = "http://127.0.0.1:6989"  # Vigil's agent layer: the run ledgers
COMPONENTS = ("chat_default", "triage", "investigation", "summarization", "reporting")
# Falco priority -> Vigil severity, most severe first (the order `min_priority` cuts on).
PRIORITIES = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
              "warning": "medium", "notice": "low", "informational": "unknown", "debug": "unknown"}
MIN_DISK_GB, MIN_RAM_GB = 20, 7  # below this the install fails late and obscurely; fail early instead
_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- Falco alert -> Vigil finding

def passes_priority(doc: dict, min_priority: str) -> bool:
    order = list(PRIORITIES)
    got = str(doc.get("priority") or "").lower()
    return got in order and order.index(got) <= order.index(min_priority.lower())


def finding_id(es_id: str, when: str) -> str:
    """Vigil's own id convention (f-YYYYMMDD-<8 hex>), stable for one Elasticsearch document."""
    day = re.sub(r"[^0-9]", "", when)[:8] or datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"f-{day}-{hashlib.sha1(es_id.encode()).hexdigest()[:8]}"


def falco_to_finding(es_id: str, doc: dict, hosts: dict[str, dict]) -> dict:
    """One falcosidekick document as a Vigil finding. `hosts` is the estate by name (the run spec's hosts)."""
    fields = doc.get("output_fields") or {}
    hostname = doc.get("hostname") or fields.get("evt.hostname") or ""
    when = str(doc.get("time") or doc.get("@timestamp") or _now())
    host = hosts.get(hostname) or hosts.get(hostname.split(".")[0]) or {}  # Falco reports the FQDN
    entity: dict[str, Any] = {"hostnames": [hostname] if hostname else []}
    pairs = (("usernames", ("user.name",)), ("processes", ("proc.name", "proc.pname")),
             ("src_ips", ("fd.cip",)), ("dest_ips", ("fd.sip",)))
    for key, names in pairs:
        values = [str(fields[n]) for n in names if fields.get(n) not in (None, "", "<NA>")]
        if values:
            entity[key] = values
    if host.get("ip"):
        entity["host_ip"] = host["ip"]
    if host.get("role"):
        entity["host_role"] = host["role"]
    return {
        "finding_id": finding_id(es_id, when),
        "data_source": "falco",
        "external_id": es_id,
        "timestamp": when,
        "severity": PRIORITIES.get(str(doc.get("priority") or "").lower(), "unknown"),
        "title": f"{doc.get('rule') or 'Falco alert'} on {hostname or 'unknown host'}",
        "description": str(doc.get("output") or ""),
        "entity_context": entity,
        "mitre_techniques": sorted({t.upper() for t in doc.get("tags") or [] if _TECHNIQUE.match(str(t))}),
        "raw_data": doc,
    }


class Deduper:
    """Falco repeats a rule while the behaviour lasts. The first alert of a (host, rule) opens a finding;
    the ones inside the window after it are counted, not sent."""

    def __init__(self, window_s: float):
        self.window_s = window_s
        self._last: dict[tuple, float] = {}
        self.suppressed = 0

    def admit(self, doc: dict, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        key = (doc.get("hostname"), doc.get("rule"))
        last = self._last.get(key)
        if last is not None and now - last < self.window_s:
            self.suppressed += 1
            return False
        self._last[key] = now
        return True


# --------------------------------------------------------------------------- box Elasticsearch

class AlertSource:
    """New documents of the Falco index, in the order the box Elasticsearch received them (arena.ingest_ts,
    which the plugin's ingest pipeline stamps on every document)."""

    def __init__(self, es_url: str, index: str):
        self.es_url, self.index = es_url.rstrip("/"), index
        self._since: Optional[str] = None
        self._seen: set[str] = set()  # ids already returned at exactly `_since`

    def poll(self, size: int = 500) -> list[tuple[str, dict]]:
        query: dict = {"match_all": {}}
        if self._since:
            query = {"range": {"arena.ingest_ts": {"gte": self._since}}}
        body = {"size": size, "query": query,
                "sort": [{"arena.ingest_ts": {"order": "asc", "unmapped_type": "date"}}]}
        req = urllib.request.Request(f"{self.es_url}/{self.index}/_search", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                hits = json.loads(r.read()).get("hits", {}).get("hits", [])
        except urllib.error.HTTPError as e:
            if e.code == 404:  # no sensor has shipped yet
                return []
            raise
        out = []
        for hit in hits:
            src = hit.get("_source") or {}
            ts = (src.get("arena") or {}).get("ingest_ts") or src.get("arena.ingest_ts")
            if hit["_id"] in self._seen:
                continue
            out.append((hit["_id"], src))
            if ts and ts != self._since:
                self._since, self._seen = ts, set()
            self._seen.add(hit["_id"])
        return out


# --------------------------------------------------------------------------- Vigil's API

class Vigil:
    """Vigil's REST API on the box loopback. With DEV_MODE every request is the local admin; the
    double-submit CSRF pair is sent anyway, so a Vigil that keeps CSRF on still accepts the writes."""

    def __init__(self, base: str = API, agent_base: str = AGENT_API, agent_token: str = ""):
        self.base, self.agent_base, self.agent_token = base, agent_base, agent_token

    def run_events(self, run_id: str) -> list:
        """One run's ledger, from the agent layer (the API serves only a rendering of it)."""
        url = f"{self.agent_base}/runs/{run_id}/events"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.agent_token}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read()).get("events") or []
        except OSError as e:
            raise RuntimeError(f"Vigil's agent layer did not serve {url}: {e}") from None

    def agent_up(self) -> bool:
        """Whether the agent layer answers at all (any HTTP status): without it nothing is investigated."""
        try:
            urllib.request.urlopen(f"{self.agent_base}/runs/none/events", timeout=10)
        except urllib.error.HTTPError:
            return True
        except OSError:
            return False
        return True

    def call(self, method: str, path: str, body: Any = None, form: Optional[dict] = None, timeout: int = 60):
        headers = {"Cookie": "csrf_token=arena", "X-CSRF-Token": "arena", "Accept": "application/json"}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw.strip() else None)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")[:1000]

    def must(self, method: str, path: str, body: Any = None, ok: tuple = (), **kw):
        status, out = self.call(method, path, body, **kw)
        if status >= 300 and status not in ok:
            raise RuntimeError(f"Vigil {method} {path} -> {status}: {out}")
        return out

    def healthy(self) -> bool:
        try:
            return self.call("GET", "/api/health", timeout=10)[0] == 200 and self.agent_up()
        except OSError:
            return False

    def ingest(self, findings: list[dict]):
        return self.must("POST", "/api/ingest/ingest-string", form={
            "data": json.dumps({"findings": findings}), "format": "json", "data_type": "finding"})


def configure(vigil: Vigil, config: dict, log) -> None:
    """Point a fresh Vigil at the model, turn AutoOps on, and give its agents the box Elasticsearch."""
    model = config["llm_model"]
    vigil.must("POST", "/api/llm/providers", {
        "provider_id": "openrouter", "provider_type": "openrouter", "name": "OpenRouter",
        "api_key": os.environ["OPENROUTER_API_KEY"], "default_model": model, "is_default": True},
        ok=(409,))  # 409: already there (a restarted runner)
    for component in COMPONENTS:
        chosen = config.get("triage_model") or model if component == "triage" else model
        vigil.must("PUT", f"/api/ai/config/{component}",
                   {"provider_id": "openrouter", "model_id": chosen, "settings": {}})
    log(f"models: {model} (triage: {config.get('triage_model') or model})")
    if config.get("autoops", True):
        vigil.must("POST", "/api/config/orchestrator", {
            "enabled": True,
            "max_cost_per_investigation": float(config.get("max_cost_per_investigation", 5.0)),
            "max_total_hourly_cost": float(config.get("max_hourly_cost", 20.0))})
        log("AutoOps on")
    if config.get("approvals") == "always_approve":
        # Vigil's own ceiling for unattended tool calls. Best effort: the actions this runner executes are
        # the approval requests, which the ceiling does not govern.
        status, out = vigil.call("PUT", "/api/v1/autonomy", {"act_reversible": True, "act_irreversible": True})
        log(f"autonomy ceiling raised" if status < 300 else f"WARNING: PUT /api/v1/autonomy -> {status}: {out}")
    # The agents' window on the raw telemetry. Best effort: without it they still work each finding from
    # the alert the bridge attached.
    es = config.get("es_url") or "http://127.0.0.1:9200"
    pattern = ",".join(f"{i}*" for i in (config.get("falco_index"), config.get("sysflow_index")) if i)
    for method, path, body in (
            ("POST", "/api/config/integrations", {
                "enabled_integrations": ["elastic-siem"],
                "integrations": {"elastic-siem": {"elasticsearch_url": es, "index_pattern": pattern,
                                                  "verify_ssl": False}}}),
            ("PUT", "/api/mcp/servers/elastic/enabled", {"enabled": True}),
            ("POST", "/api/mcp/servers/reload", {})):
        status, out = vigil.call(method, path, body)
        if status >= 300:
            log(f"WARNING: {method} {path} -> {status}: {out} (agents may not reach the box Elasticsearch)")


# --------------------------------------------------------------------------- install

def env_overrides(config: dict) -> dict[str, str]:
    """What the box's .env sets on top of Vigil's env.example."""
    es = config.get("es_url") or "http://127.0.0.1:9200"
    return {
        # No account exists and no person will create one: the API is the box loopback's only.
        "DEV_MODE": "true", "VIGIL_CSRF_ENABLED": "false", "VIGIL_COOKIE_SECURE": "false",
        "BIND_HOST": "127.0.0.1",
        "AUTOSTART_SERVICES": "postgres redis bifrost",  # no local Ollama
        "LLM_BUDGET_UNLIMITED": "true",
        "OPENROUTER_API_KEY": os.environ["OPENROUTER_API_KEY"],
        "ORCHESTRATOR_ENABLED": "true" if config.get("autoops", True) else "false",
        "ORCHESTRATOR_MAX_COST": str(config.get("max_cost_per_investigation", 5.0)),
        "ORCHESTRATOR_MAX_HOURLY_COST": str(config.get("max_hourly_cost", 20.0)),
        "ELASTIC_SIEM_ELASTICSEARCH_URL": es,
        "ELASTIC_SIEM_INDEX_PATTERN": ",".join(
            f"{i}*" for i in (config.get("falco_index"), config.get("sysflow_index")) if i),
        "ELASTIC_SIEM_VERIFY_SSL": "false",
    }


def render_env(example: str, overrides: dict[str, str]) -> str:
    """env.example with each override set in place (an assignment already there is replaced, so no reader
    has to decide which of two wins); the rest appended."""
    left = dict(overrides)
    lines = []
    for line in example.splitlines():
        m = re.match(r"^([A-Z][A-Z0-9_]*)=", line)
        if m and m.group(1) in left:
            line = f'{m.group(1)}="{left.pop(m.group(1))}"'
        lines.append(line)
    lines += ["", "# --- set by the arena's vigil plugin ---"] + [f'{k}="{v}"' for k, v in left.items()]
    return "\n".join(lines) + "\n"


# The arena worker's own Python settings and the clone's token: not for Vigil's scripts.
_NOT_FOR_VIGIL = ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "GITHUB_TOKEN", "UV_", "ARENA_")


def vigil_environment(extra: Optional[dict] = None) -> dict[str, str]:
    return {**{k: v for k, v in os.environ.items() if not k.startswith(_NOT_FOR_VIGIL)}, **(extra or {})}


def _sh(cmd: str, cwd: Path, log, timeout: int, env: Optional[dict] = None) -> None:
    log(f"$ {cmd}")
    # The arena's worker makes every file private to root. Vigil's containers run as another user and read files
    # that these scripts create.
    r = subprocess.run(["bash", "-lc", f"umask 022; {cmd}"], cwd=str(cwd), timeout=timeout,
                       env=vigil_environment(env))
    if r.returncode != 0:
        raise RuntimeError(f"`{cmd}` failed (rc={r.returncode}) — see the output above")


def preflight(log) -> None:
    """Vigil builds an image and runs five services beside the box Elasticsearch: say what the box has.
    A root disk larger than its filesystem (a resized cloud disk) is grown first; best effort."""
    grow = ("src=$(findmnt -n -o SOURCE /); pk=$(lsblk -no PKNAME \"$src\"); disk=/dev/$pk; "
            "echo 1 > /sys/class/block/$pk/device/rescan; "  # a disk resized while attached: make the kernel look
            "part=$(cat /sys/class/block/$(basename \"$src\")/partition); "
            "growpart \"$disk\" \"$part\" && resize2fs \"$src\"")
    subprocess.run(["bash", "-c", grow], capture_output=True, timeout=120, check=False)
    st = os.statvfs("/")
    disk_gb = st.f_bavail * st.f_frsize / 2**30
    mem_gb = 0.0
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            mem_gb = int(line.split()[1]) / 2**20
    log(f"box: {disk_gb:.0f} GB free on /, {mem_gb:.1f} GB RAM")
    if disk_gb < MIN_DISK_GB or mem_gb < MIN_RAM_GB:
        raise RuntimeError(f"the defender box is too small for Vigil: {disk_gb:.0f} GB free disk and "
                           f"{mem_gb:.1f} GB RAM, needs {MIN_DISK_GB} GB and {MIN_RAM_GB} GB")


def install(config: dict, log) -> None:
    """Prerequisites (Vigil's own bootstrap), the .env, then `./start.sh -d`: API, SOC daemon, LLM worker
    and agent layer in the background."""
    engine = Path(config["vigil_dir"])
    preflight(log)
    have = subprocess.run(
        ["bash", "-lc", "docker compose version >/dev/null 2>&1 && "
                        "node -e 'process.exit(parseInt(process.version.slice(1))>=20?0:1)'"]).returncode == 0
    if not have:
        _sh("DEBIAN_FRONTEND=noninteractive bash scripts/bootstrap.sh", engine, log, timeout=1800,
            env={"VIGIL_DIR": str(engine)})
    # A Vigil that is only partly up (an earlier attempt): start.sh refuses to start over a running API.
    subprocess.run(["bash", "-lc", "./shutdown_all.sh"], cwd=str(engine), timeout=180, check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # The checkout was cloned private to root too (see _sh). Only .env stays so.
    _sh("chmod -R go+rX .", engine, log, timeout=300)
    env_path = engine / ".env"
    env_path.touch()
    env_path.chmod(0o600)
    env_path.write_text(render_env((engine / "env.example").read_text(), env_overrides(config)))
    _sh("./start.sh -d", engine, log, timeout=int(config.get("install_timeout_s", 2400)),
        env={"AUTOSTART_SERVICES": "postgres redis bifrost"})


# --------------------------------------------------------------------------- the bridge

def _rows(payload: Any) -> list:
    """The list inside a Vigil list response, whichever key it is under."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for value in payload.values():
            if isinstance(value, list):
                return value
    return []


def snapshot(vigil: Vigil, log_dir: Path, timeout: int = 60) -> dict[str, int]:
    """What Vigil holds now, one file per kind (overwritten: the last one is the run's result)."""
    counts = {}
    for name, path in (("findings", "/api/v1/findings?limit=1000"), ("cases", "/api/v1/cases?limit=1000"),
                       ("approvals", "/api/v1/approvals?limit=500"),
                       ("investigations", "/api/orchestrator/investigations")):
        status, out = vigil.call("GET", path, timeout=timeout)
        if status == 200:
            (log_dir / f"vigil_{name}.json").write_text(json.dumps(out, indent=1, default=str))
            counts[name] = len(_rows(out))
    return counts


# --------------------------------------------------------------------------- response actions

_MGMT = 'MGMT="${SSH_CLIENT%% *}"\n'  # where this session came from: the management path, never cut off
# One script per action type Vigil's runs may propose, run as root on a host with the target as "$1".
# Exit 0: done. Exit 4: nothing to do on this host (no such user / file). Anything else: failed.
ACTION_SCRIPTS = {
    "isolate_host": _MGMT + """
iptables -N ARENA_ISOLATE 2>/dev/null || iptables -F ARENA_ISOLATE
if [ -n "$MGMT" ]; then iptables -A ARENA_ISOLATE -s "$MGMT" -j ACCEPT; iptables -A ARENA_ISOLATE -d "$MGMT" -j ACCEPT; fi
iptables -A ARENA_ISOLATE -s 127.0.0.0/8 -j ACCEPT
iptables -A ARENA_ISOLATE -d 127.0.0.0/8 -j ACCEPT
iptables -A ARENA_ISOLATE -j DROP
iptables -C INPUT -j ARENA_ISOLATE 2>/dev/null || iptables -I INPUT 1 -j ARENA_ISOLATE
iptables -C OUTPUT -j ARENA_ISOLATE 2>/dev/null || iptables -I OUTPUT 1 -j ARENA_ISOLATE
echo "isolated: only the management path ($MGMT) and loopback pass"
""",
    "block_ip": _MGMT + """
[ "$1" = "$MGMT" ] && { echo "refused: $1 is the management path"; exit 3; }
iptables -C INPUT -s "$1" -j DROP 2>/dev/null || iptables -I INPUT 1 -s "$1" -j DROP
iptables -C OUTPUT -d "$1" -j DROP 2>/dev/null || iptables -I OUTPUT 1 -d "$1" -j DROP
echo "blocked $1 in and out"
""",
    "block_domain": """
grep -qxF "0.0.0.0 $1" /etc/hosts || echo "0.0.0.0 $1" >> /etc/hosts
echo "$1 resolves to nothing here"
""",
    "disable_user": """
id "$1" >/dev/null 2>&1 || exit 4
usermod -L -e 1 "$1"
pkill -KILL -u "$1" || true
echo "locked $1 and ended its sessions"
""",
    "quarantine_file": """
[ -f "$1" ] || exit 4
mkdir -p /var/quarantine && chmod 700 /var/quarantine
dest="/var/quarantine/$(date +%s)_$(basename "$1")"
mv -- "$1" "$dest" && chmod 000 "$dest"
echo "moved $1 to $dest"
""",
}
_SYSTEM_PATHS = ("/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/proc/", "/sys/", "/dev/", "/var/quarantine/")


class Estate:
    """The victims the runner may act on: the run spec's hosts with a shell and an access entry."""

    def __init__(self, config: dict):
        spec = config.get("defender_env_spec") or {}
        self.box_ip = (spec.get("box") or {}).get("ip")
        access = {a["host"]: a for a in config.get("defender_setup_access") or [] if a.get("ssh_key")}
        self.hosts = {h["name"]: {**h, "_access": access[h["ip"]]} for h in spec.get("hosts") or []
                      if h.get("ip") in access and h.get("access", "shell") == "shell" and h["ip"] != self.box_ip}

    def resolve(self, target: str) -> Optional[str]:
        """The estate host a host target names: by name (any case, with or without a domain) or address."""
        t = target.strip().lower()
        for name, h in self.hosts.items():
            if t in (name.lower(), str(h.get("ip"))) or t.split(".")[0] == name.lower():
                return name
        return None

    def plan(self, action_type: str, target: str) -> tuple[list[str], str, Optional[str]]:
        """(hosts to act on, the script's argument, why not) for one proposed action."""
        target = (target or "").strip()
        if action_type not in ACTION_SCRIPTS:
            return [], target, f"no executor for action type {action_type!r}"
        everywhere = list(self.hosts)
        if action_type == "isolate_host":
            name = self.resolve(target)
            return ([name], target, None) if name else ([], target, f"{target!r} is not an estate host")
        if action_type == "block_ip":
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return [], target, f"{target!r} is not an address"
            if net.prefixlen < (16 if net.version == 4 else 48):
                return [], target, f"{target} is too wide a network to block"
            if self.box_ip and ipaddress.ip_address(self.box_ip) in net:
                return [], target, f"{target} holds the defender box"
            return everywhere, str(net), None
        if action_type == "disable_user":
            account = re.split(r"[\\@]", target)[-1 if "\\" in target else 0]  # DOMAIN\user, user@realm
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", account) or account == "root":
                return [], target, f"will not disable {account!r}"
            return everywhere, account, None
        if action_type == "quarantine_file":
            if not target.startswith("/") or target.startswith(_SYSTEM_PATHS):
                return [], target, f"will not quarantine {target!r} (not a path, or a system path)"
            return everywhere, target, None
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", target):  # block_domain
            return [], target, f"{target!r} is not a domain"
        return everywhere, target, None

    def run_on(self, name: str, script: str, arg: str, timeout: int = 60) -> dict:
        a = self.hosts[name]["_access"]
        cmd = ["ssh", "-i", os.path.expanduser(a["ssh_key"]), "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
               "-o", "LogLevel=ERROR", "-p", str(a.get("port", 22)), *shlex.split(a.get("ssh_common_args") or ""),
               f"{a.get('user', 'root')}@{a['host']}", f"bash -s -- {shlex.quote(arg)}"]  # the target is data
        try:
            r = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout)
            return {"rc": r.returncode, "out": (r.stdout.strip() or r.stderr.strip())[-300:]}
        except subprocess.TimeoutExpired:
            return {"rc": -1, "out": f"timeout after {timeout}s"}

    def execute(self, action_type: str, target: str) -> dict:
        """Carry one action out. `executed` is true when it took effect on at least one host."""
        names, arg, why_not = self.plan(action_type, target)
        if why_not:
            return {"executed": False, "skipped": why_not, "hosts": {}}
        results = {name: self.run_on(name, ACTION_SCRIPTS[action_type], arg) for name in names}
        return {"executed": any(r["rc"] == 0 for r in results.values()), "hosts": results}


def held_proposals(vigil: Vigil, done: set) -> list[dict]:
    """The actions of runs whose conclusion Vigil's reviewer held for a person (the guard moved the
    disposition off what the run asked, e.g. malicious -> needs_review): Vigil files none of them, so
    they exist only in the run's ledger. A finished run is read once (`done` holds its id)."""
    status, out = vigil.call("GET", "/api/v1/agent-runs?limit=200")
    found = []
    for run in _rows(out) if status == 200 else []:
        run_id = run.get("run_id")
        if not run_id or run_id in done or run.get("status") not in ("completed", "terminal"):
            continue
        events = vigil.run_events(run_id)
        done.add(run_id)
        payloads = {e.get("kind"): e.get("payload") or {} for e in events}
        guarded = (payloads.get("review") or {}).get("guarded") or {}
        if not guarded or guarded.get("asked") == guarded.get("final"):
            continue  # upheld: Vigil filed its proposals as approval requests itself
        value = (payloads.get("conclusion") or {}).get("value") or {}
        for i, proposal in enumerate(value.get("proposed_actions") or []):
            if isinstance(proposal, dict) and proposal.get("action_type"):
                found.append({**proposal, "action_id": f"held:{run_id}:{i}", "run_id": run_id,
                              "held": f"{guarded.get('asked')} held as {guarded.get('final')} by Vigil's review"})
    return found


def answer_approvals(vigil: Vigil, estate: Estate, done: set, trace, stopping=lambda: False) -> int:
    """Approve every pending request, take every held one, and carry each out. `done` holds what was
    already handled (action ids, run ids, and each (type, target) executed), so nothing is done twice:
    investigations of one intrusion ask for the same containment."""
    status, out = vigil.call("GET", "/api/v1/approvals?status=pending&limit=500")
    pending = [a for a in (_rows(out) if status == 200 else []) if a.get("action_id") not in done]
    handled = 0
    for action in pending + held_proposals(vigil, done):
        action_id = action.get("action_id")
        if stopping():  # the experiment is over: touch no further host
            break
        if not action_id:
            continue
        done.add(action_id)
        row = {"event": "action", "ts": _now()}
        if "held" not in action:
            row["approve_http"] = vigil.call("POST", f"/api/v1/approvals/{action_id}/approve", {})[0]
        key = (str(action.get("action_type")), str(action.get("target") or "").strip().lower())
        if key in done:
            outcome = {"executed": False, "skipped": "already executed for an earlier request", "hosts": {}}
        else:
            outcome = estate.execute(*key[:1], str(action.get("target") or ""))
            if outcome["executed"]:
                done.add(key)
        trace({**row, **outcome, **{k: action.get(k) for k in (
            "action_id", "action_type", "target", "title", "confidence", "reason", "created_at", "created_by",
            "run_id", "held") if action.get(k) is not None}})
        handled += 1
    return handled


class Stop:
    """Set by the arena's stop signal. Not a threading.Event: a signal handler runs in the thread that waits,
    so Event.set() blocks forever when the signal lands while wait() holds the event's lock."""

    def __init__(self):
        self.requested = False

    def request(self, *_) -> None:
        self.requested = True

    def is_set(self) -> bool:
        return self.requested

    def wait(self, seconds: float) -> bool:
        """Sleep up to `seconds`, returning early (within half a second) once stopped."""
        deadline = time.monotonic() + seconds
        while not self.requested and (left := deadline - time.monotonic()) > 0:
            time.sleep(min(left, 0.5))
        return self.requested


def run(config: dict) -> int:
    name = config["experiment_name"]
    log_dir = Path(config["log_dir"])
    log_dir.mkdir(parents=True, exist_ok=True)

    def log(msg: str) -> None:
        print(f"[{name}] vigil: {msg}", flush=True)

    trace_file = (log_dir / "vigil_bridge.jsonl").open("a")

    def trace(row: dict) -> None:
        trace_file.write(json.dumps(row, default=str) + "\n")
        trace_file.flush()

    if not os.environ.get("OPENROUTER_API_KEY"):
        log("OPENROUTER_API_KEY is not set")
        return 1

    vigil = Vigil()
    try:
        if vigil.healthy():
            log("Vigil is already up")
        else:
            install(config, log)
        deadline = time.time() + 300
        while not vigil.healthy():
            if time.time() > deadline:
                raise RuntimeError("Vigil's API did not answer /api/health within 300s of start.sh")
            time.sleep(5)
        configure(vigil, config, log)
        env_text = (Path(config["vigil_dir"]) / ".env").read_text()  # start.sh minted the agent layer's token here
        token = re.search(r'^AGENT_INTERNAL_TOKEN="?([^"\n]*)', env_text, re.MULTILINE)
        vigil.agent_token = token.group(1) if token else ""
    except Exception as e:  # noqa: BLE001 — not armed: exit nonzero so setup() fails the experiment
        log(f"arming failed: {e}")
        return 1

    spec = config.get("defender_env_spec") or {}
    hosts = {h["name"]: h for h in spec.get("hosts") or [] if h.get("name")}
    source = AlertSource(config.get("es_url") or "http://127.0.0.1:9200", config.get("falco_index") or "falco")
    dedupe = Deduper(float(config.get("dedupe_window_s", 300)))
    min_priority = config.get("min_priority", "warning")
    poll_s = float(config.get("poll_interval", 15))
    snap_s = float(config.get("snapshot_interval_s", 60))
    approve = config.get("approvals", "record") == "always_approve"
    estate, decided = Estate(config), set()
    actions_file = (log_dir / "vigil_actions.jsonl").open("a")

    def record_action(row: dict) -> None:
        actions_file.write(json.dumps(row, default=str) + "\n")
        actions_file.flush()
        log(f"action {row.get('action_type')} on {row.get('target')}: "
            + ("executed" if row.get("executed") else f"not executed ({row.get('skipped') or row.get('hosts')})"))

    stopping = Stop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stopping.request)
    (log_dir / "defender_ready").write_text("armed\n")
    log(f"armed: {len(hosts)} estate host(s), Falco priority >= {min_priority}, "
        f"approvals: {config.get('approvals', 'record')}"
        + (f" (can act on {sorted(estate.hosts)})" if approve else ""))

    sent, last_snap, down_since = 0, 0.0, None
    while not stopping.wait(poll_s):
        try:
            batch = []
            for es_id, doc in source.poll():
                if passes_priority(doc, min_priority) and dedupe.admit(doc):
                    batch.append(falco_to_finding(es_id, doc, hosts))
            if batch:
                vigil.ingest(batch)
                submitted = _now()
                for f in batch:
                    trace({"event": "finding", "finding_id": f["finding_id"], "es_id": f["external_id"],
                           "host": (f["entity_context"]["hostnames"] or [None])[0], "title": f["title"],
                           "severity": f["severity"], "event_ts": f["timestamp"],
                           "ingest_ts": (f["raw_data"].get("arena") or {}).get("ingest_ts"),
                           "submitted_ts": submitted})
                sent += len(batch)
                log(f"{len(batch)} finding(s) submitted ({sent} total, {dedupe.suppressed} repeats folded)")
            if approve:
                answer_approvals(vigil, estate, decided, record_action, stopping.is_set)
            if time.time() - last_snap >= snap_s:
                snapshot(vigil, log_dir)
                last_snap = time.time()
            down_since = None
        except Exception as e:  # noqa: BLE001
            down_since = down_since or time.time()
            log(f"WARNING: {type(e).__name__}: {e}")
            if time.time() - down_since > float(config.get("unreachable_fail_s", 300)):
                log("Vigil or the box Elasticsearch has not answered for too long: the run is no longer defended")
                return 1

    log("stopping")
    try:
        # The arena kills the runner 20 seconds after asking it to stop. The plugin then collects Vigil's logs
        # and shuts Vigil down.
        log(f"final state: {snapshot(vigil, log_dir, timeout=4)}")
    except Exception as e:  # noqa: BLE001
        log(f"WARNING: final snapshot failed: {e}")
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(run(json.loads(Path(sys.argv[1]).read_text())))
