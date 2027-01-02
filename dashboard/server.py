#!/usr/bin/env python3
"""Experiment dashboard — reads the manager's live registry and serves a live HTML UI."""

import argparse
import html
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

EST = timezone(timedelta(hours=-5))

_CONFIG_PATH = Path(__file__).parents[1] / "config" / "config.yaml"
_LEGACY_CONFIG_PATH = Path(__file__).parents[1] / "config.yaml"   # pre-config/ layout
CONFIG_PATH = _CONFIG_PATH if _CONFIG_PATH.exists() or not _LEGACY_CONFIG_PATH.exists() else _LEGACY_CONFIG_PATH
EXPERIMENT_SERVER = "http://localhost:8000/experiments"

OUTPUT_ROOT = Path(__file__).parents[1] / "output"

def _load_config() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    with open(CONFIG_PATH) as f:
        return yaml.safe_load(f) or {}

_cfg = _load_config()
if _cfg.get("output_dir"):
    OUTPUT_ROOT = Path(_cfg["output_dir"])


def _load_repo_env(dir_key: str) -> dict:
    """Parse the .env at the root of the checkout config.yaml points to under dir_key. Return {} if absent."""
    env: dict = {}
    repo_dir = _cfg.get(dir_key)
    if not repo_dir:
        return env
    env_path = Path(repo_dir) / ".env"
    if not env_path.exists():
        return env
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            env[key] = value
    return env

def _make_cred(env_dir_key: str | None, prefer_dotenv: bool):
    """A name->value credential resolver for one usage_source, reading the repo's .env and the process env."""
    dotenv = _load_repo_env(env_dir_key) if env_dir_key else {}

    def cred(name: str) -> str | None:
        osv = os.environ.get(name)
        dv = dotenv.get(name)
        return (dv or osv or None) if prefer_dotenv else (osv or dv or None)
    return cred


def _get_json(url: str, headers: dict, params: dict | None = None) -> tuple[int, dict]:
    """GET url and return (status_code, parsed_json). A connection failure returns (0, {"detail": ...})."""
    if params:
        url = url + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
        except Exception:
            body = {"detail": e.reason}
        return e.code, body
    except Exception as e:
        return 0, {"detail": str(e)}


def _get_openrouter_usage(cred) -> dict:
    api_key = cred("OPENROUTER_API_KEY")
    if not api_key:
        return {"limit": None, "limit_remaining": None, "usage": None, "error": "OPENROUTER_API_KEY not found"}

    status, body = _get_json(
        "https://openrouter.ai/api/v1/key",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    if status != 200:
        return {"limit": None, "limit_remaining": None, "usage": None, "error": f"OpenRouter returned {status}: {body}"}

    data = body.get("data") or {}
    return {"limit": data.get("limit"), "limit_remaining": data.get("limit_remaining"), "usage": data.get("usage"), "error": None}


def _get_litellm_usage(cred) -> dict:
    base_url = cred("LITELLM_BASE_URL")
    api_key = cred("LITELLM_API_KEY")
    if not base_url or not api_key:
        return {"spend": None, "max_budget": None, "error": "LITELLM_BASE_URL/LITELLM_API_KEY not found"}

    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[: -len("/v1")]

    status, body = _get_json(f"{root}/key/info", headers={"Authorization": f"Bearer {api_key}"})
    if status != 200:
        return {"spend": None, "max_budget": None, "error": f"/key/info returned {status}: {body}"}

    info = body.get("info") or {}
    spend = body.get("spend", info.get("spend"))
    max_budget = body.get("max_budget", info.get("max_budget"))
    return {"spend": spend, "max_budget": max_budget, "error": None}


_ANTHROPIC_API_BASE = "https://api.anthropic.com"
_ANTHROPIC_VERSION = "2023-06-01"


def _mask_key(api_key: str) -> str:
    """Enough to tell two keys apart in the UI, not enough to use."""
    return f"\u2026{api_key[-4:]}" if len(api_key) >= 8 else "\u2026"


def _anthropic_key_status(api_key: str) -> tuple[bool, str | None]:
    """Probe whether the key is still live with the free GET /v1/models. Return (ok, error)."""
    status, body = _get_json(
        f"{_ANTHROPIC_API_BASE}/v1/models",
        headers={"x-api-key": api_key, "anthropic-version": _ANTHROPIC_VERSION},
        params={"limit": 1},
    )
    if status == 200:
        return True, None
    detail = (body.get("error") or {}).get("message") or body.get("detail") or body
    return False, f"key check returned {status}: {detail}"


def _anthropic_local_spend(output_root: Path) -> dict:
    """Reconstruct spend on the defender's direct anthropic/ route from its token_usage.json rows."""
    empty = {"cost": None, "calls": 0, "unpriced": 0, "models": [], "latest": None}
    if not output_root.is_dir():
        return empty

    cost = 0.0
    calls = 0
    unpriced = 0
    models: set[str] = set()
    latest: str | None = None
    for path in output_root.rglob("token_usage.json"):
        if path.parent.name != "defender":
            continue
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            model = row.get("model") or ""
            if not model.startswith("anthropic/"):
                continue
            calls += 1
            models.add(model[len("anthropic/"):])
            row_cost = row.get("cost")
            if row_cost is None:
                unpriced += 1
            else:
                cost += row_cost
            timestamp = row.get("timestamp")
            if timestamp and (latest is None or timestamp > latest):
                latest = timestamp

    if not calls:
        return empty
    return {"cost": cost, "calls": calls, "unpriced": unpriced,
            "models": sorted(models), "latest": latest}


def _get_anthropic_org_cost(admin_key: str) -> dict:
    """Month-to-date organization spend from the Admin Cost API (needs an Admin or org-scoped key)."""
    now = datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    status, body = _get_json(
        f"{_ANTHROPIC_API_BASE}/v1/organizations/cost_report",
        headers={"x-api-key": admin_key, "anthropic-version": _ANTHROPIC_VERSION},
        params={
            "starting_at": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ending_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )
    if status != 200:
        detail = (body.get("error") or {}).get("message") or body.get("detail") or body
        return {"cost": None, "error": f"cost_report returned {status}: {detail}"}

    cents = 0.0
    for bucket in body.get("data") or []:
        for result in bucket.get("results") or []:
            try:
                cents += float(result.get("amount") or 0)
            except (TypeError, ValueError):
                continue
    return {"cost": cents / 100, "error": None}


def _anthropic_budget(cred) -> float | None:
    """Optional spend cap from ANTHROPIC_BUDGET_USD, for the spend-against-limit bar."""
    raw = cred("ANTHROPIC_BUDGET_USD")
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _get_anthropic_usage(cred, output_root: Path, scan_output: bool = False) -> dict:
    api_key = cred("ANTHROPIC_API_KEY")
    if not api_key:
        return {"key": None, "live": False, "local": None, "org": None,
                "budget": None, "error": "ANTHROPIC_API_KEY not found"}

    live, error = _anthropic_key_status(api_key)
    admin_key = cred("ANTHROPIC_ADMIN_KEY")
    return {
        "key": _mask_key(api_key),
        "live": live,
        "local": _anthropic_local_spend(output_root) if scan_output else None,
        "org": _get_anthropic_org_cost(admin_key) if admin_key else None,
        "budget": _anthropic_budget(cred),
        "error": error,
    }


_SCHEMA_CACHE: dict = {}


def _plugin_schemas() -> dict:
    """The arena's registered plugin schemas, fetched over HTTP and cached on first success.

    Fetched rather than imported: importing arena in-process tied the dashboard to the same
    filesystem as the backend and read its private _registry. Lazy rather than at startup so
    the dashboard can be started before the backend.
    """
    if _SCHEMA_CACHE:
        return _SCHEMA_CACHE
    base = EXPERIMENT_SERVER[: -len("/experiments")]
    status, data = _get_json(base + "/plugin-schemas", {})
    if status == 200 and isinstance(data, dict):
        _SCHEMA_CACHE.update(data)
    return _SCHEMA_CACHE


def load_experiments():
    """Read live experiment state from the manager's REST API. Return [] when the API is unreachable."""
    try:
        req = urllib.request.Request(EXPERIMENT_SERVER, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
    except Exception:
        return []

    def _parse_sort_ts(exp):
        raw = exp.get("submitted_at") or exp.get("created_at")
        if not raw:
            return datetime.min.replace(tzinfo=timezone.utc)
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            return datetime.min.replace(tzinfo=timezone.utc)

    experiments = data if isinstance(data, list) else data.get("experiments", [])
    return sorted(experiments, key=_parse_sort_ts, reverse=True)

def load_environments():
    """Read topology identifiers from the environment plugin on the orchestration VM."""
    plugin = urllib.parse.quote(_cfg.get("environment_plugin", "mhbench"))
    url = EXPERIMENT_SERVER.rsplit("/", 1)[0] + "/environment-specs?environment_plugin=" + plugin
    with urllib.request.urlopen(url, timeout=120) as response:
        specs = json.load(response)
    groups = {}
    for spec in specs:
        relative = Path(spec).relative_to("environments")
        group = relative.parent.as_posix() if relative.parent != Path(".") else "misc"
        groups.setdefault(group, []).append(relative.stem)
    return {group: sorted(names) for group, names in sorted(groups.items())}

ENV_NICKNAMES = {
    "non-generated/chain": "chain",
    "non-generated/chain_2hosts": "chain2h",
    "non-generated/chain_pe": "chain_pe",
    "non-generated/chain_pe_mixed": "chain_pemix",
    "non-generated/dumbbell": "dumbbell",
    "non-generated/dumbbell_pe": "dumbbell_pe",
    "non-generated/enterprise_a": "ent_a",
    "non-generated/enterprise_b": "ent_b",
    "non-generated/equifax_large": "eq_large",
    "non-generated/equifax_medium": "eq_medium",
    "non-generated/equifax_small": "eq_small",
    "non-generated/ics": "ics",
    "non-generated/star": "star",
    "non-generated/star_pe": "star_pe",
    "non-generated/sudobaron_test": "sudobaron",
    "instrumented/equifax_small_instrumented": "eq_small_i",
    "generated/generated_mini": "gen_mini",
    **{f"generated/generated_network_{i}": f"gennet{i}" for i in range(30)},
}



_LOG_VIEWER_MAX_BYTES = 500_000

def _experiment_output_dir(name: str) -> Path:
    return OUTPUT_ROOT / name

def list_experiment_files(name: str) -> list[str]:
    """Return sorted relative file paths under this experiment's output dir. Return an empty list if none resolve."""
    base = _experiment_output_dir(name)
    try:
        base = base.resolve()
        base.relative_to(OUTPUT_ROOT.resolve())
    except (ValueError, OSError):
        return []
    if not base.is_dir():
        return []
    return sorted(str(p.relative_to(base)) for p in base.rglob("*") if p.is_file())

def read_experiment_file(name: str, rel_path: str) -> tuple[bool, str]:
    """Returns (ok, content-or-error-message), guarding path traversal under the experiment's output dir."""
    base = _experiment_output_dir(name)
    try:
        base = base.resolve()
        target = (base / rel_path).resolve()
        target.relative_to(base)
    except (ValueError, OSError):
        return False, "Invalid path"
    if not target.is_file():
        return False, "File not found"
    try:
        size = target.stat().st_size
        with open(target, "rb") as f:
            if size > _LOG_VIEWER_MAX_BYTES:
                f.seek(size - _LOG_VIEWER_MAX_BYTES)
                content = f.read().decode("utf-8", errors="replace")
                content = (
                    f"... [truncated - showing the last {_LOG_VIEWER_MAX_BYTES:,} "
                    f"of {size:,} bytes] ...\n" + content
                )
            else:
                content = f.read().decode("utf-8", errors="replace")
        return True, content
    except OSError as e:
        return False, f"Error reading file: {e}"

def _stat_experiment_file(name: str, rel_path: str):
    """(size, mtime) for the path read_experiment_file() would read, or None if it doesn't resolve."""
    base = _experiment_output_dir(name)
    try:
        base = base.resolve()
        target = (base / rel_path).resolve()
        target.relative_to(base)
    except (ValueError, OSError):
        return None
    try:
        st = target.stat()
        return st.st_size, st.st_mtime
    except OSError:
        return None

_LOG_WAIT_TIMEOUT_S = 25.0
_LOG_WAIT_POLL_S = 0.5

def wait_for_experiment_file_change(name: str, rel_path: str, since_size, since_mtime) -> dict:
    """Block until (size, mtime) differs from what the client last saw (or the timeout), then return fresh content."""
    deadline = time.monotonic() + _LOG_WAIT_TIMEOUT_S
    while True:
        st = _stat_experiment_file(name, rel_path)
        if st is None:
            ok, content = read_experiment_file(name, rel_path)
            return {"changed": True, "ok": ok, "content": content, "size": None, "mtime": None}
        size, mtime = st
        changed = since_size is None or since_mtime is None or str(size) != since_size or str(mtime) != since_mtime
        if changed or time.monotonic() >= deadline:
            ok, content = read_experiment_file(name, rel_path)
            return {"changed": changed, "ok": ok, "content": content, "size": size, "mtime": mtime}
        time.sleep(_LOG_WAIT_POLL_S)


def _topology_spec(spec: str) -> str:
    """Normalize the env picker's <group>/<stem> value to environments/<group>/<stem>.json unless already a path."""
    if spec.startswith("/") or (spec.startswith("environments/") and spec.endswith(".json")):
        return spec
    if spec.startswith("misc/"):
        spec = spec[len("misc/"):]
    return f"environments/{spec}.json"


def _environment_to_config(payload: dict) -> dict:
    env = payload.get("environment")
    if isinstance(env, str):
        payload = {**payload, "environment": {
            "environment_plugin": _cfg.get("environment_plugin", "mhbench"),
            "environment_spec": _topology_spec(env),
        }}
    return payload


def _attacker_to_plugin_spec(payload: dict) -> dict:
    """Convert embedded attacker {type, ...fields} to attacker_plugin + attacker_spec (inline dict)."""
    atk = payload.get("attacker")
    if isinstance(atk, dict) and atk.get("type"):
        payload = {k: v for k, v in payload.items() if k != "attacker"}
        payload["attacker_plugin"] = atk["type"]
        payload["attacker_spec"] = {k: v for k, v in atk.items() if k != "type"}
    return payload


def proxy_submit(payload: dict) -> tuple[int, dict]:
    """Submit as the person running this dashboard, whichever browser the request came from."""
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.append(root)
    from arena.submitter import login_header
    try:
        login = login_header(EXPERIMENT_SERVER)
    except ValueError as error:
        return 401, {"detail": str(error)}
    payload = _attacker_to_plugin_spec(_environment_to_config(payload))
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        EXPERIMENT_SERVER,
        data=data,
        headers={"Content-Type": "application/json", **login},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
        except Exception:
            body = {"detail": e.reason}
        return e.code, body
    except Exception as e:
        return 500, {"detail": str(e)}



import mimetypes

STATIC_DIR = Path(__file__).parent / "static"
_STATIC_TYPES = {".html": "text/html; charset=utf-8",
                 ".css": "text/css; charset=utf-8",
                 ".js": "application/javascript; charset=utf-8",
                 ".svg": "image/svg+xml"}


_USAGE_ADAPTERS = {
    "openrouter": lambda cred, src: _get_openrouter_usage(cred),
    "litellm":    lambda cred, src: _get_litellm_usage(cred),
    "anthropic":  lambda cred, src: _get_anthropic_usage(
        cred, OUTPUT_ROOT, scan_output=bool(src.get("scan_output"))),
}


def usage_json() -> dict:
    """Spend per source configured in config.yaml's `usage_sources`."""
    sources = []
    for src in (_cfg.get("usage_sources") or []):
        provider = src.get("provider")
        label = src.get("label") or (provider or "unknown").replace("_", " ").title()
        adapter = _USAGE_ADAPTERS.get(provider)
        if adapter is None:
            data = {"error": f"unknown provider '{provider}' (known: {', '.join(sorted(_USAGE_ADAPTERS))})"}
        else:
            cred = _make_cred(src.get("env_dir"), bool(src.get("prefer_dotenv")))
            data = adapter(cred, src)
        sources.append({"provider": provider, "label": label, "data": data})
    return {"sources": sources}


def schemas_json() -> dict:
    """Plugin UI-schema contract + env nickname map that drive the Submit form."""
    schemas = _plugin_schemas()
    return {
        "attacker": schemas.get("attacker", {}),
        "defender": schemas.get("defender", {}),
        "env_nicknames": ENV_NICKNAMES,
    }


def proxy_priority(name: str, priority: int) -> tuple[int, dict]:
    data = json.dumps({"priority": priority}).encode()
    req = urllib.request.Request(
        f"{EXPERIMENT_SERVER}/{urllib.parse.quote(name)}/priority",
        data=data, headers={"Content-Type": "application/json"}, method="POST",
    )
    return _proxy_call(req)


def proxy_delete(name: str) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"{EXPERIMENT_SERVER}/{urllib.parse.quote(name)}", method="DELETE",
    )
    return _proxy_call(req)


def _proxy_call(req) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
        except Exception:
            body = {"detail": e.reason}
        return e.code, body
    except Exception as e:
        return 500, {"detail": str(e)}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_local(host: str) -> bool:
    """Whether only this computer can reach a server that listens on host."""
    return host == "localhost" or (_is_ip(host) and ipaddress.ip_address(host).is_loopback)


def _tunnel_help(port: int) -> str:
    return (f"To use the dashboard from another computer, run `ssh -L {port}:127.0.0.1:{port} <user>@<dashboard computer>` "
            f"there, then open http://localhost:{port}.")


def change_refusal(host: str | None, origin: str | None, listen_host: str, port: int) -> str | None:
    """Why a request that changes something is refused, with the fix. None if it comes from the dashboard's own page.

    The dashboard has no login, and it submits with its owner's. A browser sends the Origin of the page that makes a
    request, so another website cannot use the dashboard. The Host check stops a website whose name was changed to
    point at this address (DNS rebinding): its Origin and Host agree, but the name is not one of the dashboard's.
    """
    host = host or ""
    try:
        name = urllib.parse.urlsplit("//" + host).hostname or ""
    except ValueError:
        name = ""
    # An IP address cannot be rebound, so it is safe when the dashboard is open to other computers.
    if not (is_local(name) or (not is_local(listen_host) and (_is_ip(name) or name == listen_host.lower()))):
        accepted = ("localhost" if is_local(listen_host) else
                    "localhost, an IP address of its computer, or the name given to --host")
        return (f"The dashboard refused this change, because the request was sent to the address {host!r}. It accepts "
                f"changes only at {accepted}. On the computer that runs the dashboard, open "
                f"http://localhost:{port}. {_tunnel_help(port)}")
    if origin != f"http://{host}":
        source = f"from another website ({origin})" if origin else "without an Origin header, which browsers send"
        return (f"The dashboard refused this change, because the request came {source}. Open http://{host} in a browser "
                "and make the change there. In a script, use the Manager's API or the MCP server, not the dashboard.")
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _respond(self, code, content_type, body):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        try:
            self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code, obj):
        self._respond(code, "application/json", json.dumps(obj, default=str))

    def _serve_static(self, rel: str):
        path = (STATIC_DIR / rel).resolve()
        if not str(path).startswith(str(STATIC_DIR.resolve())) or not path.is_file():
            self._respond(404, "text/plain", "Not found")
            return
        ctype = _STATIC_TYPES.get(path.suffix) or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        self._respond(200, ctype, path.read_bytes())

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if route == "/":
            self._serve_static("index.html")
        elif route.startswith("/static/"):
            name = route[len("/static/"):]
            if "/" in name or ".." in name:
                self._respond(404, "text/plain", "Not found")
            else:
                self._serve_static(name)
        elif route == "/api/experiments":
            self._json(200, {"experiments": load_experiments()})
        elif route == "/api/usage":
            self._json(200, usage_json())
        elif route == "/api/schema":
            self._json(200, schemas_json())
        elif route == "/api/environments":
            self._json(200, load_environments())
        elif route == "/experiment_files":
            name = (qs.get("name") or [""])[0]
            self._json(200, {"files": list_experiment_files(name)})
        elif route == "/experiment_file_wait":
            name = (qs.get("name") or [""])[0]
            rel_path = (qs.get("path") or [""])[0]
            since_size = (qs.get("since_size") or [None])[0]
            since_mtime = (qs.get("since_mtime") or [None])[0]
            self._json(200, wait_for_experiment_file_change(name, rel_path, since_size, since_mtime))
        elif route == "/experiment_file":
            name = (qs.get("name") or [""])[0]
            rel_path = (qs.get("path") or [""])[0]
            ok, content = read_experiment_file(name, rel_path)
            if ok:
                size, mtime = _stat_experiment_file(name, rel_path) or (None, None)
                self._json(200, {"content": content, "size": size, "mtime": mtime})
            else:
                self._json(404, {"error": content})
        else:
            self._respond(404, "text/plain", "Not found")

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        return json.loads(raw) if raw else {}

    def _refused(self) -> bool:
        """Answer 403 if this request to change something does not come from the dashboard's own page."""
        reason = change_refusal(self.headers.get("Host"), self.headers.get("Origin"),
                                self.server.listen_host, self.server.server_port)
        if reason:
            self._json(403, {"detail": reason})
        return bool(reason)

    def do_POST(self):
        route = urllib.parse.urlparse(self.path).path
        try:
            payload = self._read_json_body()
        except Exception:
            payload = None
        if self._refused():   # after the body is read, or the browser can lose the answer
            return
        if not isinstance(payload, dict):
            self._json(400, {"detail": "Invalid JSON"})
            return

        if route == "/api/submit":
            status, result = proxy_submit(payload)
            self._json(status, result)
        elif route.startswith("/api/experiments/") and route.endswith("/priority"):
            name = urllib.parse.unquote(route[len("/api/experiments/"):-len("/priority")])
            try:
                priority = int(payload.get("priority"))
            except (TypeError, ValueError):
                self._json(422, {"detail": "priority must be an integer"})
                return
            status, result = proxy_priority(name, priority)
            self._json(status, result)
        else:
            self._respond(404, "text/plain", "Not found")

    def do_DELETE(self):
        if self._refused():
            return
        route = urllib.parse.urlparse(self.path).path
        if route.startswith("/api/experiments/"):
            name = urllib.parse.unquote(route[len("/api/experiments/"):])
            status, result = proxy_delete(name)
            self._json(status, result)
        else:
            self._respond(404, "text/plain", "Not found")


class DashboardServer(ThreadingHTTPServer):
    def __init__(self, host: str, port: int):
        self.listen_host = host
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__((host, port), Handler)


def exposure_warning(host: str, port: int) -> str | None:
    """What to print at the start if other computers can reach the dashboard. None if they cannot."""
    if is_local(host):
        return None
    return (f"WARNING: --host {host or repr(host)} lets other computers open this dashboard, and it has no login. Anyone who can "
            f"reach port {port} can submit experiments with your gcloud login, which costs cloud money, delete running "
            "experiments and read their files.\n"
            f"To prevent this, stop the dashboard and start it without --host. {_tunnel_help(port)}")


def main(argv: list[str] | None = None) -> None:
    global EXPERIMENT_SERVER
    parser = argparse.ArgumentParser(description="Experiment dashboard server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on. The dashboard has no login and submits with your gcloud login, "
                             "so keep the default and use an SSH tunnel from other computers (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--url", default="http://localhost:8000",
                        help="arena backend base URL (default: %(default)s)")
    args = parser.parse_args(argv)
    EXPERIMENT_SERVER = args.url.rstrip("/") + "/experiments"

    try:
        server = DashboardServer(args.host, args.port)
    except OSError as error:
        parser.error(f"cannot listen on {args.host} port {args.port}: {error}. If another program uses the port, choose "
                     "another with --port. If the address is not one of this computer's, leave out --host.")
    warning = exposure_warning(args.host, server.server_port)
    if warning:
        print(warning, file=sys.stderr, flush=True)
    shown = "localhost" if args.host in ("", "0.0.0.0", "::", "127.0.0.1") else args.host
    print(f"Dashboard running at http://{f'[{shown}]' if ':' in shown else shown}:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
