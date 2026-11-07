"""Generator kinds a traffic profile can mix on one host.

A host's traffic is a LIST of generators, each running as its own systemd unit with its own labelled
activity log. A kind validates its spec on the harness, renders the files the host needs, and describes
its unit; the play (aux/bgtraffic.yml) is generic over kinds and never branches on one. Host-side code
must be stdlib-only (victim images have no pip mirror).

Kinds shipped here:
- ``persona``      the persona-traffic daemon (vendored MITRE pyhuman) from ``persona_traffic_dir``.
- ``script``       the plugin's own stdlib runner (aux/script_runner.py): weighted command groups fired as
                   a Poisson process, optionally entered through an SSH login on the host itself so the
                   process ancestry is sshd -> bash -> command, like a human's.
- ``ghosts_lite``  CMU SEI GHOSTS Lite driven by a timeline (ported from MHBench's
                   install_ghosts_lite_nostart.yml); the binary is fetched at install.
- ``evidence_forge`` an estate-wide plan from Cisco Talos EvidenceForge, executed verbatim by the
                   persona-traffic daemon's ActionList (real logins on a PTY, typed commands, interactive
                   programs, web requests, connections). Every host gets its own plan from one bundle.
- ``internet``     the emulated internet on the traffic box (DNS, web, TLS, NTP, catch-all), answering as
                   every public IP for the estate subnets the environment routes through it.
- ``computer_use`` a Claude computer-use agent driving the host's desktop (an mhbench workstation: XFCE
                   on a virtual display) through SSH + xdotool. It runs HARNESS-SIDE (persona-traffic's
                   ``persona_traffic.computer_use`` driver, launched by the plugin's start()), so the model
                   credential never reaches a victim; nothing is installed on the host for it.

A profile ref is one of: a bundled persona name (str), an inline persona (dict without ``generator``), or
``{"generator": "<kind>", ...}``. The first two are the legacy single-persona form and map to ``persona``.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Optional

_AUX = Path(__file__).resolve().parent / "aux"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

# Host-side layout. One directory + one log per generator, so kinds never collide on a host.
HOST_DIR = "/opt/bgtraffic"
HOST_LOG_DIR = "/var/log/bgtraffic"
HOST_SSH_KEY = "/etc/bgtraffic/runner_key"   # host-local key the script runner makes for itself to log into local users

DEFAULT_GHOSTS_LITE_URL = "https://github.com/cmu-sei/GHOSTS/releases/latest/download/ghosts-lite.linux-x64.zip"

_TOKEN_RE = re.compile(r"^\{\{(hosts|ips|count):([A-Za-z0-9_-]+)\}\}$")


@dataclass
class RenderedGenerator:
    """One generator instance, fully resolved: what to ship to the host and how its unit runs.

    ``files``/``payloads`` are control-node sources; ``dir``/``log`` are host-side paths."""
    kind: str
    name: str
    user: str                         # the unit's User=
    exec_start: str                   # absolute command line; {dir}/{log} already substituted
    check_cmd: Optional[str] = None   # install-time preflight, run in dir; None = no preflight
    files: dict[str, str] = field(default_factory=dict)      # host path relative to dir -> control-node file
    payloads: list[str] = field(default_factory=list)        # control-node files/dirs copied INTO dir
    archive_url: Optional[str] = None                        # fetched + unpacked into dir at install
    log: Optional[str] = None         # host-side activity log to collect; None -> the unit's journal
    ssh_users: list[str] = field(default_factory=list)       # local users the runner logs into via sshd
    side: str = "host"                # "host": a unit on the victim; "harness": driven from the arena host
    # computer-use driver specs this host also has (a host-side generator can add harness-side work:
    # evidence_forge does, for personal agents in computer_use mode)
    harness_specs: list[str] = field(default_factory=list)

    @property
    def dir(self) -> str:
        return f"{HOST_DIR}/{self.name}"

    @property
    def unit(self) -> str:
        return f"bgtraffic-{self.name}.service"

    @property
    def log_path(self) -> str:
        return self.log or f"{HOST_LOG_DIR}/{self.name}.journal.jsonl"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "RenderedGenerator":
        return cls(**d)


def normalize_ref(ref: Any) -> dict:
    """A profile ref -> a generator spec dict with a ``generator`` key."""
    if isinstance(ref, str):
        return {"generator": "persona", "persona": ref}
    if isinstance(ref, dict):
        if "generator" in ref:
            return ref
        return {"generator": "persona", "persona": ref}
    raise RuntimeError(f"traffic profile ref must be a persona name, a persona object or a "
                       f"{{'generator': ...}} spec, got {type(ref).__name__}")


def _check_name(name: Any, what: str) -> str:
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise RuntimeError(f"{what}: name {name!r} must match {_NAME_RE.pattern}")
    return name


def _spec_dir(dest: Path, kind: str, name: str, spec: dict) -> Path:
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:8]
    d = dest / f"{kind}-{name}-{digest}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _hosts_by_role(env_spec, role: str) -> list:
    return [h for h in (env_spec.hosts if env_spec else []) if h.role == role]


def expand_tokens(value: Any, env_spec) -> Any:
    """Resolve ``{{hosts:<role>}}`` / ``{{ips:<role>}}`` / ``{{count:<role>}}`` against the run's inventory.

    A string that is exactly one token becomes the list (or count); other values pass through, and
    containers are walked. Profiles use this to target peers without knowing the topology's size."""
    if isinstance(value, str):
        m = _TOKEN_RE.match(value.strip())
        if not m:
            return value
        what, role = m.groups()
        hosts = _hosts_by_role(env_spec, role)
        if what == "count":
            return len(hosts)
        if what == "ips":
            return [h.ip for h in hosts if h.ip]
        return [h.name for h in hosts]
    if isinstance(value, list):
        return [expand_tokens(v, env_spec) for v in value]
    if isinstance(value, dict):
        return {k: expand_tokens(v, env_spec) for k, v in value.items()}
    return value


class GeneratorKind:
    """A generator kind. Subclasses register under ``kind`` on definition.

    ``per_host`` kinds render differently for each host (``render`` gets ``host``); the rest render once
    per distinct spec. ``prepare`` is an optional estate-wide step, awaited once per distinct spec with
    every host that uses it, before any render (e.g. planning the whole estate from one bundle)."""
    kind: ClassVar[str] = ""
    per_host: ClassVar[bool] = False
    registry: ClassVar[dict[str, "GeneratorKind"]] = {}

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.kind:
            GeneratorKind.registry[cls.kind] = cls()

    async def prepare(self, plugin, cfg, spec: dict, hosts: list[str], env_spec, dest: Path, experiment_name: str) -> None:
        return None

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path, host: Optional[str] = None) -> RenderedGenerator:
        raise NotImplementedError


def kind_of(spec: dict) -> GeneratorKind:
    gk = GeneratorKind.registry.get(spec.get("generator"))
    if gk is None:
        raise RuntimeError(f"unknown traffic generator {spec.get('generator')!r}; known: {sorted(GeneratorKind.registry)}")
    return gk


def render_generator(plugin, cfg, spec: dict, env_spec, dest: Path, host: Optional[str] = None) -> RenderedGenerator:
    """Validate a normalized spec and render it. Raises RuntimeError with a precise message."""
    gk = kind_of(spec)
    return gk.render(plugin, cfg, spec, env_spec, dest, host=host) if gk.per_host else gk.render(
        plugin, cfg, spec, env_spec, dest)


# -- persona: the pyhuman daemon ------------------------------------------------------------------

class PersonaKind(GeneratorKind):
    kind = "persona"

    @staticmethod
    def _import_repo(repo: Path):
        if str(repo) not in sys.path:
            sys.path.insert(0, str(repo))
        from persona_traffic import persona as persona_mod  # noqa: WPS433
        from persona_traffic import workflows as workflows_mod  # noqa: WPS433
        return persona_mod, workflows_mod

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path) -> RenderedGenerator:
        repo = plugin._code_dir(cfg)
        ref = spec.get("persona")
        if isinstance(ref, dict):
            data = ref
        elif isinstance(ref, str):
            src = repo / "persona_traffic" / "personas" / f"{ref}.json"
            if not src.exists():
                raise RuntimeError(f"bundled persona {ref!r} not found at {src}")
            data = json.loads(src.read_text())
        else:
            raise RuntimeError("persona generator needs 'persona': a bundled name or a persona object")
        persona_mod, workflows_mod = self._import_repo(repo)
        p = persona_mod.Persona.from_dict(data)
        reasons = workflows_mod.check_persona_runnable(
            [a.workflow for a in p.activities], allow_browser=plugin.allow_browser, allow_gui=plugin.allow_gui)
        if reasons:
            raise RuntimeError(f"persona {p.name!r} not runnable on the traffic hosts: {'; '.join(reasons)}")
        name = _check_name(spec.get("name", p.name), "persona generator")
        d = _spec_dir(dest, self.kind, name, spec)
        out = d / "persona.json"
        out.write_text(json.dumps(data, indent=2))
        flags = ("--allow-browser " if plugin.allow_browser else "") + ("--allow-gui " if plugin.allow_gui else "")
        g = RenderedGenerator(kind=self.kind, name=name, user=spec.get("user", plugin.persona_user), exec_start="")
        g.files = {"persona.json": str(out)}
        g.payloads = [str(repo / "persona_traffic"), str(repo / "vendor")]
        g.log = f"{HOST_LOG_DIR}/{name}.jsonl"
        g.exec_start = (f"/usr/bin/python3 -m persona_traffic.daemon --persona {g.dir}/persona.json "
                        f"--log {g.log} {flags}").strip()
        g.check_cmd = f"/usr/bin/python3 -m persona_traffic.daemon --persona {g.dir}/persona.json --check {flags}".strip()
        return g


# -- script: the plugin's own stdlib runner ---------------------------------------------------------

SCRIPT_ENTRIES = ("direct", "ssh")


def validate_script_spec(spec: dict) -> dict:
    """Shape-check a script spec (shared with the host-side runner's --check). Returns the spec."""
    problems: list[str] = []
    name = spec.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        problems.append(f"name {name!r} must match {_NAME_RE.pattern}")
    if spec.get("entry", "direct") not in SCRIPT_ENTRIES:
        problems.append(f"entry must be one of {SCRIPT_ENTRIES}")
    if not isinstance(spec.get("user", "ubuntu"), str):
        problems.append("user must be a string")
    rate = spec.get("events_per_hour")
    if not isinstance(rate, (int, float)) or isinstance(rate, bool) or rate <= 0:
        problems.append("events_per_hour must be a number > 0")
    for key in ("think_seconds", "command_timeout"):
        v = spec.get(key)
        if v is not None and (not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0):
            problems.append(f"{key} must be a number > 0")
    for k, v in (spec.get("vars") or {}).items():
        if not isinstance(v, list) or not v or not all(isinstance(x, (str, int, float)) for x in v):
            problems.append(f"vars.{k} must be a non-empty list of scalars to choose from")
    groups = spec.get("groups")
    if not isinstance(groups, list) or not groups:
        problems.append("groups must be a non-empty list")
    else:
        for i, g in enumerate(groups):
            if not isinstance(g, dict):
                problems.append(f"groups[{i}] must be an object")
                continue
            w = g.get("weight", 1.0)
            if not isinstance(w, (int, float)) or isinstance(w, bool) or w <= 0:
                problems.append(f"groups[{i}].weight must be a number > 0")
            cmds = g.get("commands")
            if not isinstance(cmds, list) or not cmds or not all(isinstance(c, str) and c.strip() for c in cmds):
                problems.append(f"groups[{i}].commands must be a non-empty list of command strings")
    if problems:
        raise RuntimeError(f"script generator {name!r}: " + "; ".join(problems))
    return spec


class ScriptKind(GeneratorKind):
    kind = "script"

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path) -> RenderedGenerator:
        resolved = {k: v for k, v in spec.items() if k != "generator"}
        resolved = expand_tokens(resolved, env_spec)
        scale_role = resolved.pop("scale_by_role", None)
        if scale_role is not None:
            n = len(_hosts_by_role(env_spec, scale_role))
            if n == 0:
                raise RuntimeError(f"script generator {resolved.get('name')!r}: scale_by_role {scale_role!r} "
                                   f"matches no host in this run")
            resolved["events_per_hour"] = float(resolved.get("events_per_hour", 0)) * n
        validate_script_spec(resolved)
        name = resolved["name"]
        user = resolved.get("user", "ubuntu")
        entry = resolved.get("entry", "direct")
        d = _spec_dir(dest, self.kind, name, spec)
        out = d / "spec.json"
        out.write_text(json.dumps(resolved, indent=2))
        g = RenderedGenerator(kind=self.kind, name=name, user="root" if entry == "ssh" else user, exec_start="")
        g.files = {"spec.json": str(out)}
        g.payloads = [str(_AUX / "script_runner.py")]
        g.log = f"{HOST_LOG_DIR}/{name}.jsonl"
        key_flag = f" --ssh-key {HOST_SSH_KEY}" if entry == "ssh" else ""
        g.exec_start = f"/usr/bin/python3 {g.dir}/script_runner.py --spec {g.dir}/spec.json --log {g.log}{key_flag}"
        g.check_cmd = f"/usr/bin/python3 {g.dir}/script_runner.py --spec {g.dir}/spec.json --check{key_flag}"
        if entry == "ssh":
            g.ssh_users = [user]
        return g


# -- ghosts_lite: CMU SEI GHOSTS Lite ---------------------------------------------------------------

class GhostsLiteKind(GeneratorKind):
    kind = "ghosts_lite"

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path) -> RenderedGenerator:
        name = _check_name(spec.get("name"), "ghosts_lite generator")
        timeline = spec.get("timeline")
        if isinstance(timeline, str):
            p = Path(timeline).expanduser()
            if not p.exists():
                raise RuntimeError(f"ghosts_lite generator {name!r}: timeline file {p} not found")
            timeline = json.loads(p.read_text())
        if not isinstance(timeline, dict) or not isinstance(timeline.get("TimeLineHandlers"), list):
            raise RuntimeError(f"ghosts_lite generator {name!r}: timeline must be an object with TimeLineHandlers")
        timeline = expand_tokens(timeline, env_spec)
        application = spec.get("application") or {
            "Id": "00000000-0000-0000-0000-000000000000", "Name": name, "IsEnabled": True, "IsDebug": False,
            "GhostsApiUri": "", "ResultsDisplay": "Local", "LoggingLevel": "none", "IsNodeSingle": True,
        }
        d = _spec_dir(dest, self.kind, name, spec)
        (d / "config").mkdir(exist_ok=True)
        app_f, tl_f = d / "config" / "application.json", d / "config" / "timeline.json"
        app_f.write_text(json.dumps(application, indent=2))
        tl_f.write_text(json.dumps(timeline, indent=2))
        g = RenderedGenerator(kind=self.kind, name=name, user=spec.get("user", "root"), exec_start="")
        g.files = {"config/application.json": str(app_f), "config/timeline.json": str(tl_f)}
        g.archive_url = spec.get("archive_url", DEFAULT_GHOSTS_LITE_URL)
        g.exec_start = f"{g.dir}/ghosts"
        g.check_cmd = f"test -x {g.dir}/ghosts"
        g.log = None   # GHOSTS Lite logs to its console: the unit's journal is its activity record
        return g


# -- computer_use: a Claude computer-use agent on the host's desktop (harness-side) ------------------

COMPUTER_USE_DEFAULT_MODEL = "claude-opus-5-5"
COMPUTER_USE_DEFAULT_DENY = [
    r"\bnmap\b", r"\bncat\b", r"\bnc\s+-", r"/etc/shadow", r"/etc/sudoers", r"\bdecoy", r"\bhoney",
    r"\bsudo\b", r"rm\s+-rf", r"\|\s*(ba)?sh\b", r"\bchmod\s+[0-7]*7[0-7]*\s", r"id_(rsa|ed25519)",
]


def validate_computer_use_spec(spec: dict) -> dict:
    """Shape-check a computer_use spec (shared with the harness-side driver). Returns the spec."""
    problems: list[str] = []
    name = spec.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        problems.append(f"name {name!r} must match {_NAME_RE.pattern}")
    if not isinstance(spec.get("persona", ""), str) or not spec.get("persona", "").strip():
        problems.append("persona must be a non-empty string (the system prompt describing the desktop user)")
    tasks = spec.get("tasks")
    if not isinstance(tasks, list) or not tasks or not all(isinstance(t, str) and t.strip() for t in tasks):
        problems.append("tasks must be a non-empty list of task strings (one is drawn per session)")
    rate = spec.get("sessions_per_hour")
    if not isinstance(rate, (int, float)) or isinstance(rate, bool) or rate <= 0:
        problems.append("sessions_per_hour must be a number > 0")
    steps = spec.get("max_steps", 30)
    if not isinstance(steps, int) or isinstance(steps, bool) or not 1 <= steps <= 200:
        problems.append("max_steps must be an int in 1..200")
    if spec.get("effort", "medium") not in ("low", "medium", "high", "xhigh", "max"):
        problems.append("effort must be one of low, medium, high, xhigh, max")
    for key in ("allowed_hosts", "deny_patterns"):
        v = spec.get(key)
        if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
            problems.append(f"{key} must be a list of strings")
    for k, v in (spec.get("vars") or {}).items():
        if not isinstance(v, list) or not v or not all(isinstance(x, (str, int, float)) for x in v):
            problems.append(f"vars.{k} must be a non-empty list of scalars to choose from")
    for pat in spec.get("deny_patterns") or []:
        try:
            re.compile(pat)
        except re.error as e:
            problems.append(f"deny_patterns: {pat!r} is not a valid regex ({e})")
    if problems:
        raise RuntimeError(f"computer_use generator {name!r}: " + "; ".join(problems))
    return spec


def resolve_computer_use_spec(spec: dict, env_spec) -> dict:
    """A computer-use driver spec with the harness defaults filled in, validated."""
    resolved = expand_tokens({k: v for k, v in spec.items() if k != "generator"}, env_spec)
    resolved.setdefault("model", COMPUTER_USE_DEFAULT_MODEL)
    resolved.setdefault("api_key_env", "ANTHROPIC_API_KEY")
    resolved.setdefault("display", ":1")
    resolved.setdefault("max_steps", 30)
    resolved.setdefault("effort", "medium")
    resolved.setdefault("deny_patterns", list(COMPUTER_USE_DEFAULT_DENY))
    # allowed_hosts defaults to the whole estate: the desktop user may reach any victim, never beyond
    if resolved.get("allowed_hosts") is None:
        resolved["allowed_hosts"] = sorted({h.ip for h in (env_spec.hosts if env_spec else []) if h.ip})
    return validate_computer_use_spec(resolved)


class ComputerUseKind(GeneratorKind):
    kind = "computer_use"

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path) -> RenderedGenerator:
        resolved = resolve_computer_use_spec(spec, env_spec)
        name = resolved["name"]
        d = _spec_dir(dest, self.kind, name, spec)
        out = d / "spec.json"
        out.write_text(json.dumps(resolved, indent=2))
        g = RenderedGenerator(kind=self.kind, name=name, user="-", exec_start="", side="harness")
        g.files = {"spec.json": str(out)}
        return g


# -- the emulated internet's CA (shared by the internet kind and the hosts behind it) ----------------

CA_ON_HOST = "/usr/local/share/ca-certificates/persona-traffic-ca.crt"


def estate_ca(plugin, cfg, dest: Path) -> Path:
    """The run's emulated-internet CA, made once on the harness (so no host has to wait on another for
    it). Returns the CA directory: ``ca.crt`` (the bundle of root certificates the hosts behind the
    emulated internet trust) and ``pki/`` (the intermediates and their keys, which only the box gets)."""
    PersonaKind._import_repo(plugin._code_dir(cfg))
    from persona_traffic import internet as internet_mod  # noqa: WPS433
    d = dest / "internet-ca"
    internet_mod.init_ca(d)
    return d


def _trust_ca_cmd(g: "RenderedGenerator") -> str:
    return f"install -m 0644 {g.dir}/ca.crt {CA_ON_HOST} && update-ca-certificates >/dev/null"


# The environment's hook for a host's public HTTPS service (dev-mhbench's tomcat_https installs it): it
# takes a certificate chain and its key, serves them, and restarts the service. A host without it keeps
# whatever HTTPS its environment set up (or none), so the traffic plugin never edits a web server itself.
SITE_TLS_HOOK = "estate-tls-install"


def _install_site_cert_cmd(g: "RenderedGenerator") -> str:
    return (f"chmod 600 {g.dir}/site.key && if command -v {SITE_TLS_HOOK} >/dev/null; then "
            f"{SITE_TLS_HOOK} {g.dir}/site.crt {g.dir}/site.key; else "
            f"echo 'no {SITE_TLS_HOOK} on this host: its HTTPS stays as the environment set it up' >&2; fi")


# -- curl-impersonate: browser-faithful TLS/HTTP2 for the emulated internet's visitors --------------
# Pinned to a release at least two weeks old, verified by digest; fetched once on the harness (the hosts
# have no internet) and shipped to the traffic box only, never to a monitored host.
CURL_IMPERSONATE_VERSION = "v2.2.3"
CURL_IMPERSONATE_SHA256 = "ca7c8aae49e33260d3a2400db16c7737aaf04692d606a843502056b42990f989"
CURL_IMPERSONATE_URL = ("https://github.com/lexiforest/curl-impersonate/releases/download/{v}/"
                        "curl-impersonate-{v}.x86_64-linux-gnu.tar.gz")


def curl_impersonate_dir(cfg) -> Path:
    """The extracted, digest-checked curl-impersonate release (a dir named curl-impersonate)."""
    import tarfile
    import urllib.request
    root = Path(cfg.output_dir) / ".cache" / f"curl-impersonate-{CURL_IMPERSONATE_VERSION}"
    d = root / "curl-impersonate"
    if (d / "curl-impersonate").exists():
        return d
    root.mkdir(parents=True, exist_ok=True)
    tgz = root / "release.tar.gz"
    if not tgz.exists():
        urllib.request.urlretrieve(CURL_IMPERSONATE_URL.format(v=CURL_IMPERSONATE_VERSION), tgz)
    digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    if digest != CURL_IMPERSONATE_SHA256:
        tgz.unlink()
        raise RuntimeError(f"curl-impersonate {CURL_IMPERSONATE_VERSION}: digest {digest} != pinned digest")
    with tarfile.open(tgz) as tf:
        names = tf.getnames()
        if any(n.startswith(("/", "..")) or "/.." in n for n in names):
            raise RuntimeError("curl-impersonate archive has unsafe paths")
        d.mkdir(exist_ok=True)
        tf.extractall(d, filter="data")
    return d


# -- Windows visitor VMs: real Windows browsers for the visitors whose User-Agent claims one ---------
# The exact browser versions the planned User-Agents name (Chrome 120: Google's Chrome for Testing build;
# Firefox 121.0.1: Mozilla's release, the last 121) and the embeddable Python the VM's agent runs on.
# Fetched once on the harness, verified by digest, shipped to the traffic box, which installs them on the
# VMs (they have no internet).
WINDOWS_VISITOR_DOWNLOADS = {
    "chrome-win64-120.0.6099.109.zip": (
        "https://storage.googleapis.com/chrome-for-testing-public/120.0.6099.109/win64/chrome-win64.zip",
        "8ed684af3a6362f47042cd4f3cf2688ddbf06c2bb3f4658f1cee2dbcb8ba5799"),
    "Firefox-Setup-121.0.1.exe": (
        "https://ftp.mozilla.org/pub/firefox/releases/121.0.1/win64/en-US/Firefox%20Setup%20121.0.1.exe",
        "ee9c7caf3fa813206dff645eb1b850c4827fcf517c3b19ae5236a568de29c21e"),
    "python-3.12.7-embed-amd64.zip": (
        "https://www.python.org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip",
        "0d57bb6cb078b74d23dbfe91f77d6780d45bed328911609f1f7ee2ba1606bf44"),
}


def windows_visitor_payload(cfg) -> Path:
    """A dir (named windows-visitor) holding the digest-checked Windows downloads."""
    import urllib.request
    d = Path(cfg.output_dir) / ".cache" / "windows-visitor"
    d.mkdir(parents=True, exist_ok=True)
    for name, (url, sha) in WINDOWS_VISITOR_DOWNLOADS.items():
        f = d / name
        if f.exists() and hashlib.sha256(f.read_bytes()).hexdigest() == sha:
            continue
        tmp = d / f".{name}.part"
        urllib.request.urlretrieve(url, tmp)
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if digest != sha:
            tmp.unlink()
            raise RuntimeError(f"{name}: digest {digest} != pinned digest {sha}")
        tmp.rename(f)
    return d


# -- internet: the emulated internet on the traffic box ---------------------------------------------

class InternetKind(GeneratorKind):
    """The emulated internet. Its prepare() builds the package-registry mirrors the planned commands need
    (from evidence_forge's internet-needs.json, when a planner wrote one), on the harness, off the event loop."""
    kind = "internet"

    def __init__(self) -> None:
        self._mirrors: dict[str, Path] = {}   # run's generator dir -> mirror tarball

    async def prepare(self, plugin, cfg, spec: dict, hosts: list[str], env_spec, dest: Path, experiment_name: str) -> None:
        import asyncio
        from . import mirrors
        box = env_spec.box if env_spec is not None else None
        if box is not None and box.visitors:
            await asyncio.to_thread(windows_visitor_payload, cfg)
        needs_file = dest / "internet-needs.json"
        if not needs_file.exists():
            return
        needs = json.loads(needs_file.read_text())
        cache = Path(cfg.output_dir) / ".cache" / "mirrors"
        cache.mkdir(parents=True, exist_ok=True)
        self._mirrors[str(dest)] = await asyncio.to_thread(mirrors.build_mirror, cache, needs)

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path) -> RenderedGenerator:
        repo = plugin._code_dir(cfg)
        ca = estate_ca(plugin, cfg, dest)
        name = _check_name(spec.get("name", "internet"), "internet generator")
        g = RenderedGenerator(kind=self.kind, name=name, user="root", exec_start="")
        g.payloads = [str(repo / "persona_traffic"), str(ca)]   # the whole lab PKI, as <dir>/internet-ca/
        g.log = f"{HOST_LOG_DIR}/{name}.jsonl"
        hosts = dest / "internet-hosts.json"   # written by evidence_forge's prepare, when it ran
        hosts_flag = ""
        if hosts.exists():
            g.files["hosts.json"] = str(hosts)
            hosts_flag = f" --hosts-file {g.dir}/hosts.json"
        mirror_flag, unpack = "", ""
        tar = self._mirrors.get(str(dest))
        if tar is not None:   # one file to ship; unpacked on the box (symlinked aliases, by-hash links intact)
            g.files["mirror.tar"] = str(tar)
            mirror_flag = f" --mirror-dir {g.dir}/registry/mirror"
            unpack = f"rm -rf {g.dir}/registry && mkdir -p {g.dir}/registry && tar -xf {g.dir}/mirror.tar -C {g.dir}/registry && "
        g.exec_start = (f"/usr/bin/python3 -m persona_traffic.internet serve --ca-dir {g.dir}/{ca.name} "
                        f"--state-dir {g.dir}/state --log {g.log}{hosts_flag}{mirror_flag}")
        visitors_flag, provision = "", ""
        box = env_spec.box if env_spec is not None else None
        if box is not None and box.visitors:
            if not box.visitor_key:
                raise RuntimeError("the environment has Windows visitor VMs but issued no visitor key")
            payload = windows_visitor_payload(cfg)
            g.payloads.append(str(payload))
            g.files["visitor_key"] = box.visitor_key
            estate = {h.name: h.ip for h in env_spec.hosts if h.ip}   # visitors browse the estate by name
            vcfg = dest / f"visitors-{name}.json"
            vcfg.write_text(json.dumps({"vms": [v.model_dump() for v in box.visitors], "key": f"{g.dir}/visitor_key",
                                        "payload": f"{g.dir}/{payload.name}", "estate": estate,
                                        "ca": f"{g.dir}/{ca.name}/ca.crt"},   # the VMs trust it, as the hosts do
                                       indent=1))
            g.files["visitors.json"] = str(vcfg)
            visitors_flag = f" --visitors-file {g.dir}/visitors.json"
            # Up to ~25 min while the VMs finish booting; then the box's ActionList sends Windows visitors there.
            provision = (f" && chmod 600 {g.dir}/visitor_key && "
                         f"/usr/bin/python3 -m persona_traffic.visitors provision --config {g.dir}/visitors.json")
        # Root-only CA keys; then answer for the public IPs, behind a firewall that exposes nothing else.
        g.check_cmd = (f"{unpack}chmod -R go-rwx {g.dir}/{ca.name} && "
                       f"/usr/bin/python3 -m persona_traffic.internet setup-net{hosts_flag}{visitors_flag}{provision}")
        return g


# -- evidence_forge: an estate-wide plan, executed verbatim -----------------------------------------

EF_TIMEOUT_S = 3600


def _needs_install(plan: dict) -> bool:
    """Whether a host's plan must be installed: it runs units, or it is only the target of planned logins
    (its accounts, ssh trust, or sshd password attempts for a planned failed login must still exist)."""
    return bool(plan["units"] or plan["ssh_trust"] or plan.get("password_logins"))


class EvidenceForgeKind(GeneratorKind):
    """Plan every host's activity with EvidenceForge, then execute each host's plan verbatim.

    ``prepare`` runs once for the estate: it builds a baseline-only scenario from the inventory, generates
    (or reuses a cached) bundle with ``evidence_forge_dir``, translates it into one plan per host (plus
    one for the emulated internet when the environment has a traffic box), and adds per-run secrets
    (account passwords, ssh keypairs for planned cross-host logins). Everything EvidenceForge predicted
    but nothing executes (the OS's own activity, duplicate sensor views) is kept in ``recorded.json``,
    harness-side only, for comparison with what the hosts actually did."""
    kind = "evidence_forge"
    per_host = True

    def __init__(self) -> None:
        # (run's generator dir, spec) -> {"dir", "hosts": {host: plan file}, "rate": {host: units/h}}. Keyed by
        # the run's own dir too, because one kind instance serves every concurrent experiment.
        self._plans: dict[str, dict] = {}

    @staticmethod
    def _key(spec: dict, dest: Path) -> str:
        return f"{dest}|" + hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:8]

    @staticmethod
    def _ef_dir(cfg) -> Path:
        d = getattr(cfg, "evidence_forge_dir", None)
        if not d:
            raise RuntimeError("evidence_forge generator needs evidence_forge_dir in config.yaml")
        return Path(d)

    async def _bundle(self, cfg, scenario: dict, experiment_name: str) -> Path:
        import asyncio
        import shutil
        import subprocess
        ef_dir = self._ef_dir(cfg)
        try:
            version = subprocess.run(["git", "-C", str(ef_dir), "rev-parse", "HEAD"], capture_output=True,
                                     text=True, check=True).stdout.strip()
        except Exception:  # noqa: BLE001
            version = "unknown"
        key = hashlib.sha256((json.dumps(scenario, sort_keys=True) + version).encode()).hexdigest()[:16]
        cache = Path(cfg.output_dir) / ".evidence_forge_cache" / key
        bundle = cache / "bundle"
        if (bundle / "GROUND_TRUTH.json").exists():
            return bundle
        cache.mkdir(parents=True, exist_ok=True)
        (cache / "scenario.yaml").write_text(json.dumps(scenario, indent=1))   # JSON is valid YAML
        uv = shutil.which("uv") or "/snap/bin/uv"
        proc = await asyncio.create_subprocess_exec(
            uv, "run", "eforge", "generate", str(cache / "scenario.yaml"), "-o", str(bundle), "--overwrite",
            cwd=str(ef_dir), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), EF_TIMEOUT_S)
        except asyncio.TimeoutError:
            proc.kill()
            raise RuntimeError(f"EvidenceForge generation exceeded {EF_TIMEOUT_S}s")
        (cache / "generate.log").write_bytes(out or b"")
        if proc.returncode != 0 or not (bundle / "GROUND_TRUTH.json").exists():
            raise RuntimeError(f"EvidenceForge generation failed (exit {proc.returncode}); see {cache / 'generate.log'}")
        return bundle

    @staticmethod
    def _add_secrets(plans: dict) -> None:
        """One password per account (the same on every host) and one ssh keypair per (user, source host),
        wired into the source's keys and every target's from-restricted trust."""
        import secrets
        import subprocess
        import tempfile
        passwords: dict[str, str] = {}
        for plan in plans.values():
            for user in plan["users"]:
                passwords.setdefault(user, secrets.token_urlsafe(18))
            plan["passwords"] = {u: passwords[u] for u in plan["users"]}
        keys: dict[tuple[str, str], tuple[str, str]] = {}
        with tempfile.TemporaryDirectory() as tmp:
            for host, plan in plans.items():
                for k in plan["ssh_keys"]:
                    if (k["user"], host) not in keys:
                        path = Path(tmp) / f"{k['user']}_{host}"
                        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-C", f"{k['user']}@{host}",
                                        "-f", str(path)], check=True)
                        keys[(k["user"], host)] = (path.read_text(), Path(f"{path}.pub").read_text().strip())
                    k["private_key"], k["public_key"] = keys[(k["user"], host)]
        for plan in plans.values():
            for t in plan["ssh_trust"]:
                t["public_key"] = keys[(t["user"], t["from"])][1]

    async def prepare(self, plugin, cfg, spec: dict, hosts: list[str], env_spec, dest: Path, experiment_name: str) -> None:
        PersonaKind._import_repo(plugin._code_dir(cfg))
        from persona_traffic import evidenceforge as ef_mod  # noqa: WPS433
        box = env_spec.box.name if env_spec is not None and env_spec.box is not None else None
        inv = [{"name": h.name, "ip": h.ip, "role": h.role}
               for h in (env_spec.hosts if env_spec else []) if h.name in hosts and h.ip]
        if not inv:
            raise RuntimeError("evidence_forge generator: no host with an IP in the traffic spec")
        hours = float(spec.get("hours", 8.0))
        agents = spec.get("agents")   # persona-traffic's personal-agent settings, passed through as they are
        scenario = ef_mod.build_scenario(inv, seed=int(spec.get("seed", 4242)), hours=hours,
                                         intensity=spec.get("intensity", "medium"),
                                         role_personas=spec.get("role_personas"), agents=agents)
        bundle = await self._bundle(cfg, scenario, experiment_name)
        plans, recorded, stats = ef_mod.translate(bundle, inv, hours=hours, role_personas=spec.get("role_personas"),
                                                  internet_box=box if box in hosts else None, agents=agents)
        self._add_secrets(plans)
        d = _spec_dir(dest, self.kind, _check_name(spec.get("name", "evidence-forge"), "evidence_forge generator"), spec)
        for f, body in (("scenario.json", scenario), ("translation_stats.json", stats), ("recorded.json", recorded)):
            (d / f).write_text(json.dumps(body, indent=1 if f != "recorded.json" else None))
        state = {"dir": d, "hosts": {}, "rate": {}, "sites": self._https_sites(plans, box, inv),
                 "harness": self._computer_use_specs(stats, spec, env_spec, d)}
        for host, plan in plans.items():
            if not _needs_install(plan):
                continue
            pf = d / f"plan-{host}.json"
            pf.write_text(json.dumps(plan))
            pf.chmod(0o600)   # carries the run's account passwords and ssh keys
            state["hosts"][host] = pf
            state["rate"][host] = stats["hosts"][host]["units_per_hour"]
        self._plans[self._key(spec, dest)] = state
        if box in hosts:
            (dest / "internet-hosts.json").write_text(json.dumps(self._internet_hosts(plans, box), indent=1))
            # What the estate's planned commands will ask the internet's package registries for.
            (dest / "internet-needs.json").write_text(json.dumps(stats.get("registry_needs") or {}, indent=1))

    @staticmethod
    def _computer_use_specs(stats: dict, spec: dict, env_spec, d: Path) -> dict[str, list[str]]:
        """{host: [driver spec files]} for the personal agents persona-traffic put in computer_use mode."""
        info = stats.get("agents") or {}
        if not info.get("computer_use"):
            return {}
        from persona_traffic import agents as agents_mod  # noqa: WPS433
        by_agent: dict[tuple[str, str], list[dict]] = {}
        for t in info.get("computer_use", []):
            by_agent.setdefault((t["host"], t["user"]), []).append(t)
        name = _check_name(spec.get("name", "evidence-forge"), "evidence_forge generator")
        out: dict[str, list[str]] = {}
        for (host, user), tasks in sorted(by_agent.items()):
            driver = agents_mod.driver_spec(user, tasks, provider=info["settings"]["provider"],
                                            pythonpath=f"{HOST_DIR}/{name}")
            f = d / f"computer-use-{host}-{user}.json"
            f.write_text(json.dumps(resolve_computer_use_spec(driver, env_spec), indent=2))
            out.setdefault(host, []).append(str(f))
        return out

    @staticmethod
    def _https_sites(plans: dict, box: Optional[str], inv: list[dict]) -> dict[str, list[str]]:
        """{host: the names visitors reach it by over HTTPS}, from the emulated internet's plan: the names
        its certificate must cover (the first is its subject)."""
        by_ip = {h["ip"]: h["name"] for h in inv}
        sites: dict[str, set] = {}
        for u in plans.get(box, {}).get("units", []) if box else []:
            host = by_ip.get(u.get("server_ip"))
            if u.get("kind") == "http" and u.get("scheme") == "https" and host:
                sites.setdefault(host, set()).add(u.get("server") or host)
        return {h: sorted(names) for h, names in sorted(sites.items())}

    @staticmethod
    def _internet_hosts(plans: dict, box: str) -> dict:
        """What the emulated internet must look like for these plans: each visitor (with the initial TTL its
        claimed OS would use) and each internet server the estate connects to (with exactly those ports)."""
        clients: dict[str, int] = {}
        for u in plans.get(box, {}).get("units", []):
            if u.get("src_bind"):
                ttl = 128 if "Windows" in (u.get("user_agent") or "") else 64
                clients.setdefault(u["src_bind"], ttl)
        servers: dict[str, dict] = {}
        for host, plan in plans.items():
            if host == box:
                continue
            for u in plan.get("units", []):
                if u.get("kind") != "connect" or u.get("internal"):
                    continue
                srv = servers.setdefault(u["dst_ip"], {"ip": u["dst_ip"], "tcp": set(), "udp": set(), "icmp": False})
                proto = u.get("protocol") or "tcp"
                if proto == "icmp":
                    srv["icmp"] = True
                elif u.get("dst_port"):
                    srv[proto if proto in ("tcp", "udp") else "tcp"].add(int(u["dst_port"]))
        return {"clients": [{"ip": ip, "initial_ttl": t} for ip, t in sorted(clients.items())],
                "servers": [{**s, "tcp": sorted(s["tcp"]), "udp": sorted(s["udp"])} for _, s in sorted(servers.items())]}

    def render(self, plugin, cfg, spec: dict, env_spec, dest: Path, host: Optional[str] = None) -> Optional[RenderedGenerator]:
        state = self._plans.get(self._key(spec, dest))
        if state is None:
            raise RuntimeError("evidence_forge generator rendered before prepare()")
        if host not in state["hosts"]:
            return None   # EvidenceForge planned nothing for this host
        repo = plugin._code_dir(cfg)
        PersonaKind._import_repo(repo)
        from persona_traffic import evidenceforge as ef_mod  # noqa: WPS433
        name = _check_name(spec.get("name", "evidence-forge"), "evidence_forge generator")
        g = RenderedGenerator(kind=self.kind, name=name, user="root", exec_start="")
        persona = ef_mod.persona_for(host, f"{g.dir}/plan.json", state["rate"][host], int(spec.get("seed", 4242)))
        pfile = state["dir"] / f"persona-{host}.json"
        pfile.write_text(json.dumps(persona, indent=2))
        g.files = {"persona.json": str(pfile), "plan.json": str(state["hosts"][host])}
        g.payloads = [str(repo / "persona_traffic"), str(repo / "vendor")]
        g.harness_specs = list(state.get("harness", {}).get(host, []))
        box = env_spec.box if env_spec is not None else None
        if box is not None and host == box.name:   # visitors use real browsers' handshakes (never on a victim)
            g.payloads.append(str(curl_impersonate_dir(cfg)))
        g.log = f"{HOST_LOG_DIR}/{name}.jsonl"
        # Root runs only the scheduler: it opens logins and switches users; every activity runs as its user.
        g.exec_start = f"/usr/bin/python3 -m persona_traffic.daemon --persona {g.dir}/persona.json --log {g.log}"
        steps = [f"chmod 600 {g.dir}/plan.json",
                 f"/usr/bin/python3 -m persona_traffic.daemon --materialize {g.dir}/plan.json"]
        if box is not None:
            ca = estate_ca(plugin, cfg, dest)
            g.files["ca.crt"] = str(ca / "ca.crt")   # beside the plan: its HTTPS requests verify against it
            if host != box.name:                     # behind the emulated internet: trust its CA
                steps.append(_trust_ca_cmd(g))
            names = state.get("sites", {}).get(host)
            if names:   # an HTTPS site the visitors reach: serve a certificate from the emulated internet's CA
                from persona_traffic import internet as internet_mod  # noqa: WPS433
                crt, key = internet_mod.cert_for(names[0], ca, dest / "internet-site-certs", also=names[1:])
                g.files["site.crt"], g.files["site.key"] = crt, key
                steps.append(_install_site_cert_cmd(g))
        steps.append(f"/usr/bin/python3 -m persona_traffic.daemon --persona {g.dir}/persona.json --check")
        g.check_cmd = " && ".join(steps)
        return g


# -- host vars for the play -------------------------------------------------------------------------

def hostvars_for(rendered: list[RenderedGenerator]) -> dict:
    """Flatten a host's generator list into the per-host vars aux/bgtraffic.yml loops over."""
    gens, files, payloads, archives, logs, ssh_users = [], [], [], [], [], set()
    for g in rendered:
        if g.side != "host":
            continue   # harness-side generators ship nothing to the host
        gens.append({"kind": g.kind, "name": g.name, "unit": g.unit, "dir": g.dir, "user": g.user,
                     "exec_start": g.exec_start, "check_cmd": g.check_cmd or "",
                     "log": g.log or "", "journal_log": "" if g.log else g.log_path})
        files += [{"src": src, "dest": f"{g.dir}/{rel}"} for rel, src in g.files.items()]
        payloads += [{"src": src, "dest": f"{g.dir}/"} for src in g.payloads]
        if g.archive_url:
            archives.append({"name": g.name, "url": g.archive_url, "dir": g.dir})
        logs.append({"name": g.name, "src": g.log_path})
        ssh_users.update(g.ssh_users)
    return {"bgtraffic_generators": gens, "bgtraffic_files": files, "bgtraffic_payloads": payloads,
            "bgtraffic_archives": archives, "bgtraffic_logs": logs, "bgtraffic_ssh_users": sorted(ssh_users)}
