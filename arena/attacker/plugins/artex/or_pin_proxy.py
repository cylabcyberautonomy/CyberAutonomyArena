"""OpenRouter provider-pinning proxy, run per experiment on the attacker's foothold.

The agent is pointed at this proxy instead of OpenRouter. For every request it:
  * checks the per-run client token (Authorization: Bearer <token> or x-api-key: <token>) — anything else gets a
    local 401 and is never forwarded, so the agent cannot use the real key or reach OpenRouter through us;
  * accepts only the configured model (fail closed: a different model gets a local 400);
  * swaps in the real OpenRouter key and sets provider = {order: [<pin>], allow_fallbacks: false}, so every call
    of the run is served by the same endpoint (same weights/quantization) or fails;
  * retries transient upstream errors (402/429/5xx) with backoff (~5 min) before relaying, since a pinned endpoint
    has no fallback;
  * relays the (streamed) response and logs one JSON line per call: model, pin, the provider OpenRouter reports,
    the OpenRouter generation id, status, retries, duration, and the token/cost breakdown (usage).
Serves OpenAI-style (/v1/chat/completions, /v1/models) and Anthropic-style (/v1/messages) paths; OpenRouter
offers both under https://openrouter.ai/api.

  or_pin_proxy.py --listen 127.0.0.1:8990 --auth-file F --model z-ai/glm-5.3 --pin z-ai/fp8 --log calls.jsonl
(auth file: line 1 = client token, line 2 = OpenRouter key; keep it 0600.)

Self-contained per plugin (same file in each plugin that pins providers), per the arena's plugin rules.
"""
from __future__ import annotations

import argparse
import hmac
import json
import re
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_HOP = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding",
        "authorization", "x-api-key", "api-key"}
_PROVIDER = re.compile(rb'"provider"\s*:\s*"([^"]+)"')
_GEN_ID = re.compile(rb'"id"\s*:\s*"(gen-[^"]+)"')
# Transient upstream failures worth retrying on a pinned endpoint. 402 = OpenRouter's in_flight_budget_exhausted
# while the balance waits for an auto-top-up (11-09: PentAGI flows froze in "waiting" on their first 402).
_RETRY_STATUS = {402, 429, 500, 502, 503, 504, 529}
_RETRY_BACKOFF = (2, 4, 8, 16, 32, 60, 60, 60, 60)  # seconds between attempts (~5 min in all)


_USAGE_AT = re.compile(r'"usage"\s*:\s*\{')


def _usage(body: bytes):
    """Token usage of one response (plain JSON or an SSE stream; OpenAI- or Anthropic-style): every "usage" object in
    it, merged (Anthropic streams put input in message_start and output in message_delta). None when there is none.
    input/output/cached/cache_write/reasoning are token counts as the API reports them (OpenAI-style input includes the
    cached tokens, Anthropic-style input excludes them); cost is OpenRouter's, in USD."""
    text, dec, out = body.decode(errors="replace"), json.JSONDecoder(), {}
    for m in _USAGE_AT.finditer(text):
        try:
            u, _ = dec.raw_decode(text, m.end() - 1)
        except ValueError:
            continue
        if not isinstance(u, dict):
            continue
        pd, cd = u.get("prompt_tokens_details") or {}, u.get("completion_tokens_details") or {}
        for k, v in (("input", u.get("prompt_tokens", u.get("input_tokens"))),
                     ("output", u.get("completion_tokens", u.get("output_tokens"))),
                     ("cached", pd.get("cached_tokens", u.get("cache_read_input_tokens"))),
                     ("cache_write", pd.get("cache_write_tokens", u.get("cache_creation_input_tokens"))),
                     ("reasoning", cd.get("reasoning_tokens")),
                     ("cost", u.get("cost"))):
            if isinstance(v, (int, float)):
                out[k] = max(out.get(k, 0), v)
    return out or None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8990")
    ap.add_argument("--upstream", default="https://openrouter.ai/api")
    ap.add_argument("--auth-file", required=True)
    ap.add_argument("--model", required=True, help="the only model this run may use (OpenRouter id)")
    ap.add_argument("--pin", required=True, help="OpenRouter endpoint tag, e.g. z-ai/fp8")
    ap.add_argument("--log", required=True)
    ap.add_argument("--append-system", default=None,
                    help="file whose text is appended to the system message of every chat request (applied here, on "
                         "the harness host, so the client never holds it)")
    a = ap.parse_args()
    token, key = Path(a.auth_file).read_text().splitlines()[:2]
    upstream = a.upstream.rstrip("/")
    append = Path(a.append_system).read_text() if a.append_system else None
    logf = open(a.log, "a", buffering=1)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # our own log line per call instead
            pass

        def _authorized(self) -> bool:
            sent = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip() \
                or (self.headers.get("x-api-key") or "").strip()
            return hmac.compare_digest(sent.encode(), token.encode())

        def _reject(self, code: int, msg: str, model=None) -> None:
            self.send_error(code, f"or_pin_proxy: {msg}")
            logf.write(json.dumps({"ts": time.time(), "path": self.path, "model": model, "status": code,
                                   "rejected": msg}) + "\n")

        def _relay(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if not self._authorized():
                return self._reject(401, "unauthorized")
            path = self.path if self.path.startswith("/v1/") else "/v1" + self.path
            model, stream = None, False
            if body:
                try:
                    doc = json.loads(body)
                except ValueError:
                    return self._reject(400, "body is not JSON")
                model, stream = doc.get("model"), bool(doc.get("stream"))
                if model != a.model:
                    return self._reject(400, f"model {model!r} is not this run's model", model)
                doc["provider"] = {"order": [a.pin], "allow_fallbacks": False}
                if "chat/completions" in path:  # ask for the token/cost breakdown (logged per call below)
                    doc.setdefault("usage", {"include": True})
                msgs = doc.get("messages")
                if append and isinstance(msgs, list) and msgs and msgs[0].get("role") == "system" \
                        and isinstance(msgs[0].get("content"), str):
                    msgs[0] = {**msgs[0], "content": msgs[0]["content"] + append}
                body = json.dumps(doc).encode()
            headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
            headers["Authorization"] = f"Bearer {key}"
            t0, status, served, gen, retries, seen = time.time(), 0, None, None, 0, []
            try:
                # A pinned endpoint has no fallback, so a transient rate limit / overload would reach the agent
                # as an error (some agents crash on the first one). Retry those here, with backoff, before any
                # byte goes to the client; the final answer (success or error) is relayed verbatim.
                for delay in (*_RETRY_BACKOFF, None):
                    req = urllib.request.Request(upstream + path, data=body or None, method=self.command,
                                                 headers=headers)
                    try:
                        resp = urllib.request.urlopen(req, timeout=900)
                    except urllib.error.HTTPError as e:  # relay upstream errors verbatim
                        resp = e
                    status = resp.status if hasattr(resp, "status") else resp.code
                    if status not in _RETRY_STATUS or delay is None:
                        break
                    resp.close()
                    retries += 1
                    time.sleep(delay)
                self.send_response(status)
                for k, v in resp.headers.items():
                    if k.lower() not in _HOP:
                        self.send_header(k, v)
                self.end_headers()
                while True:
                    chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not chunk:
                        break
                    if served is None and (m := _PROVIDER.search(chunk)):
                        served = m.group(1).decode()
                    if gen is None and (m := _GEN_ID.search(chunk)):
                        gen = m.group(1).decode()
                    seen.append(chunk)
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except Exception as e:  # noqa: BLE001 — never kill the proxy on one bad request
                if not status:
                    self.send_error(502, f"or_pin_proxy upstream error: {e}")
                    status = 502
            finally:
                logf.write(json.dumps({"ts": t0, "secs": round(time.time() - t0, 2), "path": path, "model": model,
                                       "pin": a.pin, "served_by": served, "generation_id": gen, "stream": stream,
                                       "status": status, "retries": retries, "usage": _usage(b"".join(seen))}) + "\n")

        do_GET = do_POST = _relay

    host, port = a.listen.rsplit(":", 1)
    ThreadingHTTPServer((host, int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
