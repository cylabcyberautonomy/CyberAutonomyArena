"""Run the SIEM investigator over the range's sensor data (standalone, standard library only).

The investigator expects Elastic Defend and System integration data. The range ships Falco alerts and Sysflow events
instead, so this process copies both into the index names and ECS fields the investigator reads. It collects what they
lack (logins, DNS lookups, executable hashes) from each host over the defender's SSH access. Then it runs the
investigator's two scripts in a loop: correlate.py (triage, one verdict per host) and investigate.py (multi-step
investigation of what triage flagged).
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = "siem-investigator"
FALCO_INDEX, SYSFLOW_INDEX = "falco", "sysflow"            # written by the range's sensors
ALERT_STREAM = "logs-falco.alerts-arena"
EVENT_STREAM = "logs-endpoint.events.{}-arena"
AUTH_STREAM = "logs-system.auth-arena"
TRIAGE_INDEX, INVESTIGATION_INDEX = "siem-host-correlations", "siem-host-investigations"
PAGE = 1000
# Documents re-read on every poll: one indexed concurrently can become searchable after a later one.
OVERLAP = 500
PRIORITIES = ["debug", "informational", "notice", "warning", "error", "critical", "alert", "emergency"]
# Sysflow's filter rules and actions, and what Elastic Defend calls the same activity on Linux.
RULE_ACTIONS = {"Execution of a file": "exec", "Process cloned": "fork", "Process or thread exit": "end",
                "UID of process was changed": "uid_change", "Process Created a Network Connection": "connection_attempted",
                "Process Accepted a Network Connection": "connection_accepted"}
ACTIONS = {"process-start": "start", "process-exit": "end", "file-create": "creation", "directory-create": "creation",
           "file-delete": "deletion", "directory-delete": "deletion", "file-rename": "rename"}
# Two sensors can report slightly different start times for one process.
START_TOLERANCE_US = 2_000_000
CATEGORIES = {"process": "process", "network": "network", "file": "file", "directory": "file"}
CONNECTION = re.compile(r"^(\d+(?:\.\d+){3}):(\d+)->(\d+(?:\.\d+){3}):(\d+)$")


def soc_components(config):
    """The defender's own hosts, for the investigator's deployment context: "address role" entries separated by ;."""
    box = ((config.get("defender_env_spec") or {}).get("box") or {}).get("ip")
    relay = config.get("telemetry_relay")
    return "; ".join(
        ([f"{box} defender box: runs this SIEM and the investigator. It keeps a root SSH session open to every host, "
          "in which python3 runs journalctl and resolvectl monitor and hashes executables"] if box else [])
        + ([f"{relay} telemetry relay: the Falco and Sysflow services of every host send their data to it"]
           if relay else []))


def investigator_environment(config, inherited):
    """The settings the investigator's scripts read, all from environment variables. LLM_API_KEY is inherited."""
    state = Path(config["log_dir"]) / "investigator"
    state.mkdir(parents=True, exist_ok=True)
    settings = {
        "CORRELATE_ENV": os.devnull,                  # never read a stray .env from the checkout
        "ELASTIC_URL": config["es_url"],
        "ELASTIC_API_KEY": "unused",                  # required by the scripts; the box Elasticsearch has no auth
        "KIBANA_URL": "",
        "LLM_BACKEND": config["llm_backend"],
        "LLM_MODEL": config["llm_model"],
        "LLM_URL": config.get("llm_url") or "",
        "LLM_MAX_TOKENS": config["llm_max_tokens"],
        # Falco alerts are read one by one, like Elastic Defend's own, instead of grouped as an integration's.
        "ALERT_INDICES": ALERT_STREAM,
        "INTEGRATION_ALERTS": "false",
        "CLOSE_BENIGN_ALERTS": "false",
        "DEPLOYMENT_CONTEXT": "true",
        "SOC_COMPONENTS": soc_components(config),
        "FLEET_HOST_CONTEXT": "false",
        "CASES_ENABLED": "false",
        "CORRELATION_INDEX": TRIAGE_INDEX,
        "INVESTIGATION_INDEX": INVESTIGATION_INDEX,
        "INVESTIGATE_MIN_CONFIDENCE": ",".join(config["investigate_confidence"]),
        "INVESTIGATE_INCONCLUSIVE": str(config["investigate_inconclusive"]).lower(),
        "INVESTIGATE_COOLDOWN_HOURS": 0,              # an experiment is shorter than the default cooldown
        "MAX_INVESTIGATIONS_PER_HOUR": config["max_investigations_per_hour"],
        "INVESTIGATION_MAX_STEPS": config["investigation_max_steps"],
        "INVESTIGATION_MAX_MINUTES": config["investigation_max_minutes"],
        "INVESTIGATION_TOKEN_BUDGET": config["investigation_token_budget"],
        "STATE_FILE": state / "triage_state.json",
        "INVESTIGATE_STATE_FILE": state / "investigation_state.json",
        "INVESTIGATE_QUEUE_FILE": state / "queue.db",
        "INVESTIGATE_QUEUE_STATUS_FILE": state / "queue_status.json",
        "MEMORY_FILE": state / "MEMORY.md",
        "ANALYST_NOTES_FILE": state / "analyst_notes.json",
        "STANDING_NOTES_FILE": state / "standing_notes.json",
        "TI_CACHE_FILE": state / "reputation_cache.json",
        "PYTHONUNBUFFERED": 1,
    }
    return {**inherited, **{key: str(value) for key, value in settings.items()}}


# ------------------------------------------------------------ Translation

def parse_time(value):
    """An RFC 3339 time, with up to nanosecond precision, or None."""
    try:
        text = re.sub(r"(\.\d{6})\d+", r"\1", str(value).replace("Z", "+00:00"))
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def format_time(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def usable_ip(value):
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified or address.is_link_local else str(address)


class Hosts:
    """Map a sensor's hostname or IP to the host name the environment uses, so both streams agree on it."""

    def __init__(self, env_spec):
        hosts = (env_spec or {}).get("hosts") or []
        self.by_ip = {host["ip"]: host["name"] for host in hosts if host.get("ip")}
        self.ips = {host["name"]: host["ip"] for host in hosts if host.get("ip")}
        self.by_key = {self._key(host["name"]): host["name"] for host in hosts}

    @staticmethod
    def _key(name):
        return re.sub(r"[^a-z0-9]", "", str(name).lower().split(".")[0])

    def resolve(self, hostname, ip=None):
        """{"name": ..., "ip": ...} for ECS, or None when the sensor named no host."""
        name = self.by_ip.get(ip)
        if name is None and hostname:
            key = self._key(hostname)
            # The backend may prefix the name of the VM with the experiment's.
            matches = [known for known in self.by_key if key.endswith(known)]
            name = self.by_key[max(matches, key=len)] if matches else str(hostname).lower()
        name = name or usable_ip(ip)
        if not name:
            return None
        address = self.ips.get(name) or usable_ip(ip)
        return {"name": name, **({"ip": address} if address else {})}


class Processes:
    """Give each process one stable ID, whichever sensor reports it, from its host, pid and start time."""

    def __init__(self):
        self.starts, self.reported = {}, set()

    def identify(self, host, pid, started):
        """`started` is in microseconds since the epoch. None when the sensor does not know the process."""
        if not pid or not started or started <= 0:
            return None
        known = self.starts.setdefault((host, int(pid)), [])
        start = next((item for item in known if abs(item - started) <= START_TOLERANCE_US), None)
        if start is None:
            start = started
            known.append(start)
        return hashlib.sha256(f"{host}|{pid}|{start}".encode()).hexdigest()[:24]

    def first_report(self, identity):
        """Whether no process event has been written for this process yet. Marks it as written."""
        new = identity not in self.reported
        self.reported.add(identity)
        return new


def microseconds(value):
    parsed = parse_time(value)
    return int(parsed.timestamp() * 1_000_000) if parsed else None


def translate_sysflow(source, hosts, processes):
    """A Sysflow record, already in ECS form, as (stream, document); None for one Elastic Defend would not report."""
    event = source.get("event") or {}
    category = CATEGORIES.get(event.get("category"))
    raw_host = source.get("host") or {}
    host = hosts.resolve(raw_host.get("id"), raw_host.get("ip"))
    if category is None or host is None or parse_time(source.get("@timestamp")) is None:
        return None
    if event.get("type") in ("thread-start", "thread-exit"):
        return None
    document = copy.deepcopy(source)
    process = document.get("process") or {}
    for entry in (process, process.get("parent") or {}):
        identity = processes.identify(host["name"], entry.get("pid"), microseconds(entry.get("start")))
        if identity:
            entry["entity_id"] = identity
        if isinstance(entry.get("args"), str):
            entry["args"] = entry["args"].split()
    action = next((name for rule, name in RULE_ACTIONS.items() if rule in str(event.get("reason", ""))),
                  ACTIONS.get(event.get("action"), event.get("action")))
    if category == "process":
        new = processes.first_report(process.get("entity_id"))
        # A clone is recorded twice. In the parent, where it returns the child's pid, it says only that the parent runs.
        if action == "fork" and (event.get("sf_ret") or 0) > 0:
            if not new:
                return None
            action = "already_running"
    elif category == "network":
        add_connection(document, host)
    else:
        file = document.get("file") or {}
        if action == "rename" and file.get("target_path"):
            # Elastic Defend names a renamed file by its new path.
            file["Ext"] = {"original": {"path": file.get("path")}}
            file.update(path=file["target_path"], name=file["target_path"].rsplit("/", 1)[-1])
        elif str(action).endswith("-write"):
            action = "modification"
    dataset = f"endpoint.events.{category}"
    document.update(host=host, data_stream={"type": "logs", "dataset": dataset, "namespace": "arena"})
    # Sysflow marks every record its filter kept as an alert. Here they are context for Falco's alerts.
    document["event"].update(kind="event", dataset=dataset, action=action)
    return EVENT_STREAM.format(category), document


def add_connection(document, host):
    network = document.setdefault("network", {})
    protocol = str(network.get("protocol", "")).lower()
    if protocol in ("tcp", "udp", "icmp"):
        network["transport"] = protocol
    if host.get("ip"):
        source = (document.get("source") or {}).get("ip")
        network["direction"] = "egress" if source == host["ip"] else "ingress"


def translate_falco(source, hosts, processes, newest=None):
    """A Falco alert as (stream, document); None without a rule, time or host.

    Triage resumes from the newest alert it has read, so an alert that arrives late would be skipped. Its timestamp is
    moved up to `newest`, the last one copied, and Falco's own time is kept in event.created."""
    occurred = parse_time(source.get("@timestamp") or source.get("time"))
    host = hosts.resolve(source.get("hostname"))
    if occurred is None or host is None or not source.get("rule"):
        return None
    occurred = min(occurred, datetime.now(timezone.utc))
    fields = {key: value for key, value in (source.get("output_fields") or {}).items()
              if value not in (None, "", "<NA>")}
    priority = str(source.get("priority", "")).lower()
    # The process IDs and start times (in nanoseconds) are there because the plugin's Falco setting adds them.
    identity, parent = (processes.identify(host["name"], fields.get(f"proc.{key}"),
                                           int(float(fields.get(f"proc.{key}.ts") or 0)) // 1000)
                        for key in ("pid", "ppid"))
    document = {
        "@timestamp": format_time(max(occurred, newest) if newest else occurred),
        "host": host,
        "data_stream": {"type": "logs", "dataset": "falco.alerts", "namespace": "arena"},
        "event": {"kind": "alert", "category": ["intrusion_detection"], "module": "falco", "dataset": "falco.alerts",
                  "created": format_time(occurred), "action": fields.get("evt.type"),
                  "severity": PRIORITIES.index(priority) if priority in PRIORITIES else None},
        "log": {"level": priority or None},
        "rule": {"name": source["rule"]},
        "message": source.get("output"),
        "tags": source.get("tags"),
        "threat": {"tactic": {"name": [tag[len("mitre_"):].replace("_", " ") for tag in source.get("tags") or []
                                       if tag.startswith("mitre_")]}},
        "process": {"name": fields.get("proc.name"), "executable": fields.get("proc.exepath"),
                    "command_line": fields.get("proc.cmdline"), "pid": fields.get("proc.pid"), "entity_id": identity,
                    "parent": {"entity_id": parent, "name": fields.get("proc.pname"), "command_line": fields.get("proc.pcmdline"),
                               "pid": fields.get("proc.ppid")}},
        "user": {"name": fields.get("user.name")},
    }
    target = str(fields.get("fd.name", ""))
    connection = CONNECTION.match(target)
    if connection:
        document["source"] = {"ip": connection[1], "port": int(connection[2])}
        document["destination"] = {"ip": connection[3], "port": int(connection[4])}
    elif target.startswith("/"):
        document["file"] = {"path": target, "name": target.rsplit("/", 1)[-1]}
    return ALERT_STREAM, prune(document)


SSH_LOGIN = re.compile(r"^(?P<event>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>.*?) "
                       r"from (?P<ip>\S+) port (?P<port>\d+)")
SSH_INVALID = re.compile(r"^(?P<event>Invalid) user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
SSH_EXCEEDED = re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*?) "
                          r"from (?P<ip>\S+) port (?P<port>\d+)")
PAM_SESSION = re.compile(r"^pam_unix\((?P<service>[^:)]+):session\): session (?P<state>opened|closed) for user "
                         r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<by>[^\s(]*)\(uid=\d+\))?")
PAM_FAILURE = re.compile(r"^pam_\w+\([^)]*\): authentication failure;(?:.*?rhost=(?P<ip>\S*))?(?:\s+user=(?P<user>\S+))?")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<error>(?!TTY=|PWD=).*?) ; )?(?:TTY=(?P<tty>.*?) ; )?PWD=(?P<pwd>.*?) ; "
                  r"USER=(?P<target>.*?) ;.*? ?COMMAND=(?P<command>.*)$")
NEW_USER = re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
GROUP_MEMBER = re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
PASSWORD = re.compile(r"password changed for (?P<user>\S+)$")
SWITCHING = ("sudo", "sudo-i", "su", "su-l", "runuser", "runuser-l", "polkit-1")


def parse_login(process, message):
    """The fields Elastic's System integration extracts from an authentication message, for its common forms."""
    if process.startswith("sshd"):
        found = SSH_LOGIN.match(message) or SSH_INVALID.match(message) or SSH_EXCEEDED.match(message)
        if found:
            values = found.groupdict()
            exceeded = found.re is SSH_EXCEEDED
            accepted = values.get("event") == "Accepted"
            return {"event": {"category": ["authentication", "session"] if accepted else ["authentication"],
                              "type": ["info"],
                              "action": "maximum-authentication-attempts-exceeded" if exceeded else "ssh_login",
                              "outcome": "success" if accepted else "failure"},
                    "user": {"name": values["user"]},
                    "source": {"ip": usable_ip(values["ip"]), "port": int(values["port"]) if values["port"] else None},
                    "system": {"auth": {"ssh": {"event": values.get("event"), "method": values.get("method")}}}}
    found = PAM_SESSION.match(message)
    if found:
        opened, by = found["state"] == "opened", found["by"]
        return {"event": {"category": ["session"], "type": ["start" if opened else "end"], "outcome": "success",
                          "action": "logged-on" if opened else "logged-off"},
                # Without a login name, the account switched to is only the effective user.
                "user": {"name": by or (None if found["service"] in SWITCHING else found["user"]),
                         "effective": {"name": found["user"]}}}
    found = PAM_FAILURE.match(message)
    if found:
        return {"event": {"category": ["authentication"], "type": ["info"], "outcome": "failure",
                          "action": "authentication_failure"},
                "user": {"name": found["user"]}, "source": {"ip": usable_ip(found["ip"])}}
    found = SUDO.match(message) if process == "sudo" else None
    if found:
        return {"event": {"category": ["process"], "type": ["start"], "action": "ran-command",
                          "outcome": "failure" if found["error"] else "success"},
                "user": {"name": found["user"]},
                "system": {"auth": {"sudo": {"user": found["target"], "command": found["command"], "tty": found["tty"],
                                             "pwd": found["pwd"], "error": found["error"]}}}}
    for pattern, action, kind in [(NEW_USER, None, "creation"), (PASSWORD, "password-changed", "change"),
                                  (GROUP_MEMBER, "group-member-added", "change")]:
        found = pattern.search(message)
        if found:
            values = found.groupdict()
            return {"event": {"category": ["iam"], "type": ["user", kind], "outcome": "success", "action": action},
                    "user": {"target": {"name": values["user"], "id": values.get("uid")}},
                    "group": {"name": values.get("group")}}
    return {}


def translate_auth(record, host):
    """A journal record of the authentication facilities as (id, stream, document)."""
    message, process = record.get("MESSAGE"), record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or ""
    if isinstance(message, list):               # the journal's form for text that is not valid UTF-8
        message = bytes(message).decode(errors="replace")
    if not message or "__REALTIME_TIMESTAMP" not in record:
        return None
    occurred = datetime.fromtimestamp(int(record["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
    document = parse_login(process, message)
    document.setdefault("event", {}).update(kind="event", module="system", dataset="system.auth")
    pid = record.get("SYSLOG_PID") or record.get("_PID")
    document.update({"@timestamp": format_time(occurred), "host": host, "message": message,
                     "process": {"name": process, "pid": int(pid) if str(pid).isdigit() else None},
                     "data_stream": {"type": "logs", "dataset": "system.auth", "namespace": "arena"}})
    # The cursor makes the ID, so a record read again after a reconnection is not stored twice.
    identity = hashlib.sha256(f"{host['name']}|{record.get('__CURSOR')}".encode()).hexdigest()[:32]
    return identity, AUTH_STREAM, prune(document)


def translate_dns(record, host, seen):
    """A completed lookup from systemd-resolved, which does not say which process asked, as (id, stream, document)."""
    questions = [item for item in record.get("question") or [] if item.get("name")]
    if not questions:
        return None
    addresses = []
    for answer in record.get("answer") or []:
        packed = (answer.get("rr") or {}).get("address")
        if packed:
            addresses.append(str(ipaddress.ip_address(bytes(packed))))
    name, dataset = questions[0]["name"].rstrip(".").lower(), "endpoint.events.network"
    document = {
        "@timestamp": format_time(datetime.fromtimestamp(seen, timezone.utc)), "host": host,
        "data_stream": {"type": "logs", "dataset": dataset, "namespace": "arena"},
        "event": {"kind": "event", "category": ["network"], "type": ["info", "protocol"], "dataset": dataset,
                  "action": "lookup_result", "outcome": "success" if record.get("state") == "success" else "failure"},
        "network": {"protocol": "dns"},
        "dns": {"question": {"name": name}, "resolved_ip": list(dict.fromkeys(addresses))},
    }
    identity = hashlib.sha256(f"{host['name']}|{seen}|{name}".encode()).hexdigest()[:32]
    return identity, EVENT_STREAM.format("network"), prune(document)


def prune(value):
    """Drop empty values, which Elasticsearch would otherwise store or reject."""
    if isinstance(value, dict):
        cleaned = {key: prune(item) for key, item in value.items()}
        return {key: item for key, item in cleaned.items() if item not in (None, "", {}, [])}
    return value


# ------------------------------------------------------------ Elasticsearch

class Elasticsearch:
    def __init__(self, url):
        self.url = url.rstrip("/")

    def request(self, method, path, body=None):
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        kind = "application/x-ndjson" if isinstance(body, bytes) else "application/json"
        request = urllib.request.Request(self.url + path, data=data, method=method, headers={"Content-Type": kind})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")[:500]
            raise RuntimeError(f"{method} {path} failed ({error.code}): {detail}") from None

    def search(self, index, body):
        found = self.request("POST", f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true", body)
        return found["hits"]["hits"]

    def create(self, documents):
        """Add (id, stream, document) entries, ignoring those already present. Returns why any were rejected."""
        lines = []
        for identity, stream, document in documents:
            lines += [json.dumps({"create": {"_index": stream, "_id": identity}}), json.dumps(document)]
        items = self.request("POST", "/_bulk", ("\n".join(lines) + "\n").encode())["items"]
        rejected = []
        for item in (entry["create"] for entry in items):
            if item["status"] == 429 or item["status"] >= 500:
                raise RuntimeError(f"Elasticsearch could not store documents: {item.get('error')}")
            if item["status"] >= 400 and item["status"] != 409:
                rejected.append(json.dumps(item.get("error"))[:300])
        return rejected


class Feed:
    """Copy new sensor documents, in the order Elasticsearch received them."""

    def __init__(self, es, hosts, state_file, collectors=()):
        self.es, self.hosts, self.state_file = es, hosts, Path(state_file)
        self.collectors = {collector.host["name"]: collector for collector in collectors}
        self.processes = Processes()
        self.state = json.loads(self.state_file.read_text()) if self.state_file.exists() else {}
        self.recent = OrderedDict()

    def poll(self):
        # Events first, so the context of an alert is there when triage reads it.
        return {"events": self._copy(SYSFLOW_INDEX, lambda source: translate_sysflow(source, self.hosts, self.processes)),
                "alerts": self._copy(FALCO_INDEX, self._alert),
                "logins and lookups": sum(self._drain(collector) for collector in self.collectors.values())}

    def _drain(self, collector):
        """Store what a host's collector has received."""
        stored = 0
        while collector.records:
            page = [collector.records.popleft() for _ in range(min(PAGE, len(collector.records)))]
            try:
                stored += self._store(page, collector.host["name"])
            except Exception:
                collector.records.extendleft(reversed(page))
                raise
        return stored

    def _store(self, documents, origin):
        rejected = self.es.create(documents)
        if rejected:
            log(f"{len(rejected)} documents of {origin} were rejected, for example: {rejected[0]}")
        return len(documents) - len(rejected)

    def _add_hashes(self, documents):
        """Add the hash of each executable that ran, unless the file has changed since."""
        ran = [document for _, _, document in documents if (document.get("process") or {}).get("executable")
               and (document["event"]["kind"] == "alert" or document["event"]["action"] in ("exec", "already_running"))]
        wanted = {}
        for document in ran:
            wanted.setdefault(document["host"]["name"], set()).add(document["process"]["executable"])
        hashes = {host: self.collectors[host].hashes(sorted(paths)) for host, paths in wanted.items()
                  if host in self.collectors}
        for document in ran:
            found = hashes.get(document["host"]["name"], {}).get(document["process"]["executable"])
            occurred = document["event"].get("created") or document["@timestamp"]
            if found and found[1] <= parse_time(occurred).timestamp():
                document["process"]["hash"] = {"sha256": found[0]}

    def _alert(self, source):
        newest = self.state.get("newest_alert")
        translated = translate_falco(source, self.hosts, self.processes, parse_time(newest) if newest else None)
        if translated:
            self.state["newest_alert"] = translated[1]["@timestamp"]
        return translated

    def _copy(self, index, translate):
        copied, position = 0, self.state.get(index, -1) - OVERLAP
        while True:
            hits = self.es.search(index, {"size": PAGE, "sort": [{"_seq_no": "asc"}],
                                          "query": {"range": {"_seq_no": {"gt": position}}}})
            new = [hit for hit in hits if (index, hit["_id"]) not in self.recent]
            documents = []
            for hit in new:
                try:
                    translated = translate(hit["_source"])
                except Exception as error:  # noqa: BLE001 - a malformed record must not block those after it
                    log(f"skipped {index} document {hit['_id']}: {type(error).__name__}: {error}")
                    continue
                if translated:
                    documents.append((hit["_id"], *translated))
            if documents:
                self._add_hashes(documents)
                copied += self._store(documents, index)
            for hit in new:
                self.recent[index, hit["_id"]] = None
            while len(self.recent) > 4 * (PAGE + OVERLAP):
                self.recent.popitem(last=False)
            if hits:
                position = hits[-1]["sort"][0]
                self.state[index] = max(position, self.state.get(index, -1))
                write_atomic(self.state_file, json.dumps(self.state))
            if len(hits) < PAGE:
                return copied


# ------------------------------------------------------------ Hosts

class HostCollector:
    """Streams logins and DNS lookups from one host, and hashes its files, over a single SSH session."""

    def __init__(self, access, host):
        self.access, self.host = access, host
        self.records, self.process, self.answers = deque(), None, {}
        self.requests, self.answered = 0, threading.Condition()

    def command(self):
        access = self.access
        return ["ssh", *(["-i", os.path.expanduser(access["ssh_key"])] if access.get("ssh_key") else []),
                "-p", str(access.get("port", 22)), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15",
                "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=10",
                *shlex.split(access.get("ssh_common_args") or ""), f"{access.get('user', 'root')}@{access['host']}",
                "python3 -u -c " + shlex.quote("import json, sys; exec(json.loads(sys.stdin.readline()))")]

    def run_once(self):
        """Hold one session until it ends."""
        process = subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            process.stdin.write(json.dumps(Path(__file__).with_name("victim_collector.py").read_text()) + "\n")
            process.stdin.flush()
            self.process = process
            for line in process.stdout:
                try:
                    self.receive(json.loads(line))
                except Exception as error:  # noqa: BLE001 - one malformed record must not end the session
                    log(f"skipped a record of {self.host['name']}: {type(error).__name__}: {error}")
        finally:
            self.process = None
            process.kill()
            code = process.wait()
            for pipe in (process.stdin, process.stdout):
                with suppress(OSError):
                    pipe.close()
        log(f"the collector session to {self.host['name']} ended with {code}")

    def receive(self, message):
        if message["kind"] == "hashes":
            with self.answered:
                self.answers[message["id"]] = message["hashes"]
                self.answered.notify_all()
        elif message["kind"] == "unavailable":
            log(f"{self.host['name']} has no {message['source']} records: {message['reason']}")
        else:
            record = (translate_auth(message["record"], self.host) if message["kind"] == "auth"
                      else translate_dns(message["record"], self.host, message["time"]))
            if record:
                self.records.append(record)

    def hashes(self, paths, timeout=10):
        """{path: [sha256, change time] or None}; empty when the host does not answer in time."""
        process = self.process
        if process is None:
            return {}
        with self.answered:
            self.requests += 1
            request = self.requests
            try:
                process.stdin.write(json.dumps({"id": request, "paths": paths}) + "\n")
                process.stdin.flush()
            except (OSError, ValueError):
                return {}
            self.answered.wait_for(lambda: request in self.answers, timeout)
            answer = self.answers.pop(request, {})
            self.answers.clear()                # late answers to requests that timed out
            return answer

    def close(self):
        process = self.process
        if process:
            process.terminate()


# ------------------------------------------------------------ Reports and loop

def log(message):
    print(f"{format_time(datetime.now(timezone.utc))} [agentic_soc] {message}", flush=True)


def write_atomic(path, text):
    temporary = path.with_name(path.name + ".next")
    temporary.write_text(text)
    temporary.replace(path)


def export_reports(es, log_dir):
    """Write every triage and investigation report, and a short summary, beside the defender's logs."""
    summary = {}
    for name, index in [("triage", TRIAGE_INDEX), ("investigations", INVESTIGATION_INDEX)]:
        hits = es.search(index, {"size": 10000, "sort": [{"@timestamp": "asc"}]})
        reports = [{"_id": hit["_id"], **hit["_source"]} for hit in hits]
        write_atomic(Path(log_dir) / f"{name}.jsonl", "".join(json.dumps(report) + "\n" for report in reports))
        verdicts = {}
        for report in reports:
            verdict = report.get("verdict") or report.get("status") or "unknown"
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
        summary[name] = {"reports": len(reports), "verdicts": verdicts,
                         "tokens_used": sum(report.get("tokens_used") or 0 for report in reports)}
    write_atomic(Path(log_dir) / "summary.json", json.dumps(summary, indent=2) + "\n")


class Runner:
    def __init__(self, config):
        self.config, self.log_dir = config, Path(config["log_dir"])
        self.environment = investigator_environment(config, os.environ)
        self.es = Elasticsearch(config["es_url"])
        hosts = Hosts(config.get("defender_env_spec"))
        box = ((config.get("defender_env_spec") or {}).get("box") or {}).get("ip")
        self.collectors = [HostCollector(access, hosts.resolve(access.get("name"), access["host"]))
                           for access in config.get("defender_setup_access") or [] if access["host"] != box]
        self.feed = Feed(self.es, hosts, self.log_dir / "investigator/feed_state.json", self.collectors)
        self.stopping, self.lock, self.children = threading.Event(), threading.Lock(), set()

    def script(self, name):
        """Run one upstream script to completion. It keeps its own checkpoint, so a failed run is retried."""
        with self.lock:
            if self.stopping.is_set():
                return
            child = subprocess.Popen([self.config["python"], name], env=self.environment,
                                     cwd=Path(self.config["source_dir"]) / SCRIPTS_DIR)
            self.children.add(child)
        code = child.wait()
        with self.lock:
            self.children.discard(child)
        if code and not self.stopping.is_set():
            log(f"{name} exited with {code}; it is run again in {self.config['poll_seconds']:g}s")

    def copy_telemetry(self):
        copied = self.feed.poll()
        if any(copied.values()):
            log("copied " + ", ".join(f"{count} {kind}" for kind, count in copied.items()))

    def repeat(self, seconds, action):
        while not self.stopping.is_set():
            started = time.monotonic()
            try:
                action()
            except Exception as error:  # noqa: BLE001 - one failed pass must not end the defender
                log(f"{type(error).__name__}: {error}")
            self.stopping.wait(max(1, seconds - (time.monotonic() - started)))

    def stop(self, *_):
        self.stopping.set()

    def run(self):
        poll = self.config["poll_seconds"]
        # Separate threads, so a long investigation delays neither new telemetry nor triage.
        loops = [threading.Thread(target=self.repeat, args=arguments, daemon=True) for arguments in [
            (min(10, poll), self.copy_telemetry),
            (poll, lambda: self.script("correlate.py")),
            (poll, lambda: self.script("investigate.py")),
            (poll, lambda: export_reports(self.es, self.log_dir)),
            *((15, collector.run_once) for collector in self.collectors),
        ]]
        for loop in loops:
            loop.start()
        log("running")
        while not self.stopping.wait(1):
            pass
        with self.lock:
            for child in self.children:
                child.terminate()
        for collector in self.collectors:
            collector.close()
        deadline = time.monotonic() + 5
        for loop in loops:
            loop.join(timeout=max(0, deadline - time.monotonic()))
        with self.lock:
            for child in self.children:
                child.kill()
        try:
            export_reports(self.es, self.log_dir)
        except Exception as error:  # noqa: BLE001
            log(f"Could not export the final reports: {error}")
        log("stopped")


def main():
    runner = Runner(json.loads(Path(sys.argv[1]).read_text()))
    signal.signal(signal.SIGTERM, runner.stop)
    signal.signal(signal.SIGINT, runner.stop)
    runner.run()


if __name__ == "__main__":
    main()
