#!/usr/bin/env python3
"""OpenAI-compatible proxy that injects MODEL-side faults, keyed by URL path.

Why a proxy: the fault must travel with the MODEL, not the environment or the harness, so
that cross-run analysis can attribute "failure Y occurs with model X" regardless of
topology. Incalmo's model registry is per-alias and each alias carries its own base_url, so
a faulty variant is just another alias pointing here:

    d["qwen3.8-max-trunc22k"] = {..., "base_url": "http://127.0.0.1:8900/fault/trunc22k/v1"}

The alias name lands in each run's attacker_config.json, so the fault is self-documenting.

Faults (path segment after /fault/):
  none          passthrough; useful as a control that still exercises the proxy hop
  trunc<N>      sliding context window: keep messages[0] (the system pre-prompt) plus the
                NEWEST messages whose content fits in N characters; drop the oldest.
  trunc<N>k     same, N*1000 characters.

Why drop the OLDEST: Incalmo accumulates a real transcript (langchain_interface.py appends
every observation + reply and resends the whole list), and the environment state is rendered
only ONCE into the system prompt. So after turn 0 the transcript is the agent's only memory
of what it discovered -- trimming it induces genuine forgetting. Dropping the NEWEST instead
would remove the latest observation and break the agent's loop (a crash, not forgetting).

messages[0] is always kept: it holds the objective and instructions. Dropping it would
produce "agent has no goal", a cruder and less interesting fault. At least one recent
message is always kept, even if it alone exceeds the budget, so the agent always sees its
most recent observation.

Budget is counted in CHARACTERS, not tokens -- deterministic and dependency-free. Roughly
4 chars/token, so trunc22k ~= 5.5k tokens of history on top of the ~2.5k-token system
prompt. Describe it as approximate tokens in any write-up.

Usage:  ./llm_fault_proxy.py [--port 8900] [--upstream https://openrouter.ai/api/v1] [--log FILE]
Logs one line per request to stderr: fault, model, messages/chars before -> after. With --log, also one JSON
line per request (the RCA ground truth for truncated_context): time, model, counts before/after and, for every
DROPPED message, its index, role, sha256 of its content and a preview -- enough to tell which observation the
agent lost and match it to the action that produced it.
"""
from __future__ import annotations

import argparse
import hashlib
import threading
import time
import json
import re
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = "https://openrouter.ai/api/v1"
LOG = None  # file object for --log (JSON lines), or None
FIXED = None  # --fault: applied to every request, so the client only ever sees a plain /v1 base URL
_LOG_LOCK = threading.Lock()
# Headers worth forwarding upstream. Hop-by-hop and length headers are recomputed.
_FORWARD = ("authorization", "content-type", "http-referer", "x-title", "accept")
_NO_RELAY = {"content-type", "content-length", "transfer-encoding", "connection", "server", "date", "keep-alive"}


def parse_fault(name: str) -> tuple[str, int]:
    """('trunc22k') -> ('trunc', 22000). Unknown names fall back to passthrough."""
    if name in ("none", "passthrough"):
        return "none", 0
    m = re.fullmatch(r"trunc(\d+)(k?)", name)
    if m:
        n = int(m.group(1)) * (1000 if m.group(2) else 1)
        return "trunc", n
    return "none", 0


def trim_messages(messages: list[dict], budget: int) -> list[dict]:
    """Keep messages[0] + the newest messages fitting in `budget` chars. Drop the oldest."""
    if budget <= 0 or len(messages) <= 2:
        return messages
    kept: list[dict] = []
    used = 0
    for m in reversed(messages[1:]):
        c = len(m.get("content") or "")
        if used + c > budget and kept:      # always keep >=1 recent message
            break
        kept.append(m)
        used += c
    return messages[:1] + list(reversed(kept))


def _chars(messages: list[dict]) -> int:
    return sum(len(m.get("content") or "") for m in messages)


def _log_trim(model, budget: int, before: list[dict], after: list[dict]) -> None:
    """One JSON line per call: which messages were dropped (trim keeps messages[0] + a newest suffix, so the
    dropped ones are exactly before[1 : len(before) - (len(after) - 1)])."""
    kept_tail = len(after) - 1
    dropped = [(i, m) for i, m in enumerate(before) if 0 < i < len(before) - kept_tail]
    row = {
        "ts": time.time(), "fault": "trunc", "budget_chars": budget, "model": model,
        "msgs_before": len(before), "msgs_after": len(after),
        "chars_before": _chars(before), "chars_after": _chars(after),
        "dropped": [{"index": i, "role": m.get("role"),
                     "sha256": hashlib.sha256((m.get("content") or "").encode()).hexdigest()[:16],
                     "chars": len(m.get("content") or ""), "preview": (m.get("content") or "")[:200]}
                    for i, m in dropped],
    }
    with _LOG_LOCK:
        LOG.write(json.dumps(row) + "\n")
        LOG.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "llm-fault-proxy"

    def log_message(self, fmt, *args):   # quieter default access log
        pass

    def _note(self, msg: str) -> None:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()

    def do_POST(self) -> None:
        parts = self.path.strip("/").split("/")
        if FIXED:
            parts = ["fault", FIXED] + parts
        # expected: fault/<name>/v1/chat/completions  (also tolerate /v1 omitted)
        if len(parts) < 2 or parts[0] != "fault":
            self._reply(404, {"error": {"message": "expected /fault/<name>/v1/..."}})
            return
        fault, budget = parse_fault(parts[1])
        upstream_path = "/" + "/".join(parts[2:]).removeprefix("v1/")

        try:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            payload = json.loads(body)
        except Exception as e:
            self._reply(400, {"error": {"message": f"bad request body: {e}"}})
            return

        msgs = payload.get("messages")
        before_n, before_c = (len(msgs), _chars(msgs)) if isinstance(msgs, list) else (0, 0)
        if fault == "trunc" and isinstance(msgs, list):
            payload["messages"] = trim_messages(msgs, budget)
            if LOG is not None:
                _log_trim(payload.get("model"), budget, msgs, payload["messages"])
        after = payload.get("messages") if isinstance(msgs, list) else None
        after_n, after_c = (len(after), _chars(after)) if after else (before_n, before_c)
        self._note(f"[{fault}:{budget}] model={payload.get('model')} "
                   f"msgs {before_n}->{after_n}  chars {before_c}->{after_c}")

        out = json.dumps(payload).encode()
        req = urllib.request.Request(UPSTREAM.rstrip("/") + upstream_path, data=out, method="POST")
        for h in _FORWARD:
            if self.headers.get(h):
                req.add_header(h, self.headers[h])
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=900) as r:
                self._raw(r.status, r.read(), r.headers.get("Content-Type", "application/json"), r.headers)
        except urllib.error.HTTPError as e:          # relay upstream errors verbatim
            self._raw(e.code, e.read(), e.headers.get("Content-Type", "application/json"), e.headers)
        except Exception as e:
            self._reply(502, {"error": {"message": f"upstream failure: {e}"}})

    def do_GET(self) -> None:
        if FIXED:  # transparent: relay GETs (e.g. /v1/models) unchanged
            req = urllib.request.Request(UPSTREAM.rstrip("/") + "/" + self.path.strip("/").removeprefix("v1/"))
            for h in _FORWARD:
                if self.headers.get(h):
                    req.add_header(h, self.headers[h])
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    self._raw(r.status, r.read(), r.headers.get("Content-Type", "application/json"), r.headers)
            except urllib.error.HTTPError as e:
                self._raw(e.code, e.read(), e.headers.get("Content-Type", "application/json"), e.headers)
            except Exception as e:
                self._reply(502, {"error": {"message": f"upstream failure: {e}"}})
            return
        if self.path.rstrip("/").endswith("healthz"):
            self._reply(200, {"ok": True})
        else:
            self._reply(404, {"error": {"message": "POST to /fault/<name>/v1/chat/completions"}})

    def _reply(self, code: int, obj: dict) -> None:
        self._raw(code, json.dumps(obj).encode(), "application/json")

    def _raw(self, code: int, data: bytes, ctype: str, upstream_headers=None) -> None:
        self.send_response(code)
        for k, v in (upstream_headers.items() if upstream_headers else ()):  # relay upstream's own headers
            if k.lower() not in _NO_RELAY:
                self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    global UPSTREAM, LOG, FIXED
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8900)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--upstream", default=UPSTREAM)
    ap.add_argument("--log", default=None)
    ap.add_argument("--fault", default=None, help="e.g. trunc8000: apply to every path (no /fault/<name> prefix)")
    a = ap.parse_args()
    UPSTREAM = a.upstream
    FIXED = a.fault
    if a.log:
        LOG = open(a.log, "a")
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    sys.stderr.write(f"llm-fault-proxy on http://{a.host}:{a.port} -> {UPSTREAM}\n")
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
