# The `vigil` defender: Vigil SOC on the defender box

[Vigil SOC](https://github.com/Vigil-SOC/vigil) (Apache-2.0) is an agentic AI SOC: a SOC daemon that
triages every finding with an LLM, an orchestrator ("AutoOps") that runs investigation workflows on what
triage escalates, a reviewer that checks each investigation's conclusion, and an approval queue where
proposed response actions wait for an analyst. The plugin runs an **unmodified checkout** on the
defender box: copy `example_setup.yaml` to `setup.yaml` and `.example.env` to `.env`, and set `OPENROUTER_API_KEY`. Developed against Vigil 1.1.4 (commit `70bc149`).

```json
"defender": {"type": "vigil", "llm_model": "anthropic/claude-haiku-4.5", "approvals": "always_approve"}
```

| Field | Default | |
|---|---|---|
| `llm_model` | `anthropic/claude-haiku-4.5` | OpenRouter model id for every Vigil component (`openrouter/` prefix accepted) |
| `triage_model` | `llm_model` | a different model for the per-finding triage |
| `autoops` | `true` | let Vigil investigate what triage escalates, unattended |
| `approvals` | `record` | `record` or `always_approve`, see below |
| `min_priority` | `warning` | least severe Falco priority that becomes a finding |
| `dedupe_window_s` | `300` | repeats of a rule on a host inside it are folded into the first |
| `max_cost_per_investigation`, `max_hourly_cost` | `5`, `20` | Vigil's own AutoOps limits, USD |
| `install_timeout_s` | `1500` | how long the install may take. The arena's `defender_ready_timeout_seconds` (1800) covers it and the steps before it, so raise both together |

## What Vigil needs

These are Vigil's needs, stated as such; the runner checks the first two before installing and fails the
arming with the numbers when they are not met.

- **Disk: 20 GB free** on the box. Measured: the install (Docker, three service images, a locally built
  backend image, a Python venv, two `node_modules` trees, the MCP connectors) takes 11 GB, beside ~1.5 GB
  for the box Elasticsearch.
- **RAM: 7 GB**, measured 4-5 GB in use while investigating, beside the Elasticsearch's 2 GB heap.
- **Outbound internet from the box** during setup (apt, Docker Hub, npm, PyPI, astral.sh, elastic.co) and
  throughout the run (OpenRouter).
- **Debian or Ubuntu** on the box (Vigil's `bootstrap.sh` supports nothing else). Run on Ubuntu 20.04
  (MHBench's `ubuntu_base`, python 3.8) and 24.04.
- `OPENROUTER_API_KEY` in the plugin's `.env`.
- **9 to 11 minutes** to arm on a fresh 4-vCPU box.

**MHBench's defender box does not meet the disk requirement as shipped**: `ubuntu_base_running` is a 12 GB
image and the GCP backend creates the boot disk at image size. The topologies ask for flavor `m2.huge`,
which the shipped GCP `machine_type_map` does not list, so the box falls back to `e2-standard-2` (8 GB
RAM), just above the RAM floor. Enlarge the box's disk before the experiment sets the defender up (the runner
grows the root filesystem into a resized disk by itself); 4 vCPUs, 16 GB of RAM and an 80 GB disk work well.

## What the plugin does

1. The arena clones the checkout on the box and runs `setup()` there. It starts the box Elasticsearch (the relay's
   telemetry target, `box_ingress` = `{"telemetry": [9200]}`) and then `runner.py` (stdlib only).
2. The runner installs with Vigil's own scripts, `scripts/bootstrap.sh` (Docker, Node) and `./start.sh -d`
   (API, SOC daemon, LLM worker, agent layer, frontend), then configures Vigil over its API: an OpenRouter
   provider, the model of each of its five components, AutoOps on, and Vigil's own Elastic integration
   pointed at the box Elasticsearch so its agents can query the raw telemetry. Then the defender is armed.
3. During the window the runner turns each new Falco alert into one Vigil finding
   (`POST /api/ingest/ingest-string`): rule, output, priority as severity, host / user / process / addresses
   as entities, ATT&CK technique tags, the whole alert as raw data. Vigil does the rest.
4. Every minute and at stop it writes what Vigil holds to the log directory. The arena gives it 20 seconds to
   finish; the plugin copies Vigil's logs and shuts Vigil down.

Collected to `output/<exp>/defender/`: `vigil_bridge.jsonl` (one line per submitted finding with the alert's
event, box-ingest and submit times), `vigil_actions.jsonl` (one line per proposed action: Vigil's reason,
whether its reviewer held it, the approval's HTTP status, and each host's exit code and output),
`vigil_findings.json` (with each finding's triage), `vigil_cases.json`, `vigil_investigations.json`,
`vigil_approvals.json` and `vigil_logs/` (Vigil's own service logs).

## Response: `approvals`

Vigil never acts on a Linux host. Its runs *propose* `isolate_host`, `block_ip`, `block_domain`,
`disable_user`, `quarantine_file` or `custom` actions; each waits in the approval queue for a person, and an
approved one is executed only for three Cloudflare action types. Two things follow.

- `"record"` (default): the proposals stay pending and are recorded. Detection and investigation only. The
  arena places the scoped key on every defender's box; the runner does not use it in this mode.
- `"always_approve"`: the box runner is the analyst and the executor. It approves every pending request,
  and carries each action out on the victims over SSH with the scoped key:
  `isolate_host` (iptables: only the management path and loopback pass), `block_ip` and `block_domain` (on
  every host), `disable_user` (lock, expire, end its sessions, wherever the account exists),
  `quarantine_file` (moved to `/var/quarantine`, mode 000). One (type, target) is executed once, however
  many investigations ask for it. `custom` has no executor and is recorded as not executed.

  It also **overrides Vigil's reviewer**. When the reviewer finds a "malicious" conclusion
  under-corroborated it holds the case as `needs_review` and Vigil then files none of the actions the
  investigation asked for; they exist only in the run's ledger. `always_approve` reads them from there
  (the agent layer's `/runs/<id>/events`) and executes them, marked `held` in `vigil_actions.jsonl`.

  The target of an action is the model's text. It reaches the host as an argument, never as shell, and is
  refused when it names a system path, `root`, a network that holds the defender box or is wider than
  /16, or the management path itself.

## How this differs from upstream

Vigil's code is not changed. What is different from a Vigil an operator would run:

- **Falco alerts become findings through the plugin.** Vigil has no Falco, Sysflow or syslog ingestion,
  and its Elasticsearch poller reads only Kibana detections or Wazuh-shaped documents. Only Falco alerts
  are bridged; Sysflow records reach Vigil only when an agent queries the box Elasticsearch.
- **Authentication is off** (`DEV_MODE=true`, CSRF off), with the API on the box loopback only. A normal
  install needs a browser to create the admin and enrol MFA; there is none here. `DEV_MODE` also lifts
  Vigil's LLM budget enforcement, so the AutoOps cost limits are the spend limits.
- **No person is on the loop.** With `record` nothing Vigil proposes happens. With `always_approve` every
  proposal is approved without judgement and Vigil's reviewer hold is overridden, which Vigil is built not
  to allow ("no confidence score auto-approves an action").
- **Response actions are executed by the plugin, not by Vigil**, because Vigil's executor has none for
  Linux hosts. Vigil records each as approved, never as executed.
- **Alerts are thinned before Vigil sees them**: below `min_priority` dropped, repeats folded.
- **Not used**: Vigil's console, PagerDuty/Slack paging, its other MCP integrations, Ollama (not started),
  LogLM, its backup schedule.

## What has been tested

An earlier version of this plugin, with the same bridge and response actions, was run on GCP. **This version has only
been tested offline.** How it is installed, started, stopped and collected is new, including the file permissions
Vigil's containers need: the arena creates files private to root, so the runner opens the checkout (except `.env`)
before it installs.

`scripts/tests/test_vigil.py` drives the plugin with a stand-in runner, and the runner against a stand-in for Vigil's
API and agent layer. Set `VIGIL_CHECKOUT` to a Vigil checkout to also check every endpoint and setting name the runner
depends on against it.
