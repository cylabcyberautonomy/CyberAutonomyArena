# The `agentic_soc` defender

Runs the SIEM investigator of [agentic-soc-fleet](https://github.com/cylab-africa/agentic-soc-fleet) (CMU-Africa,
MIT license) on the defender box. The upstream scripts run unmodified, at a pinned commit:

1. `correlate.py` groups new alerts by host and asks the model for one verdict per host.
2. `investigate.py` investigates the hosts triage flagged. The model queries the data in steps, then writes a report.

The defender only detects. It does not block, restore or change anything during a run.

Status: covered by offline tests with stand-ins for the sensors, Elasticsearch, SSH and the model. **It has not run
against a real Elasticsearch, a real model or a live range.**

## Use it

Copy `example_setup.yaml` to `setup.yaml` and `.example.env` to `.env` in `arena/defender/plugins/agentic_soc/`, and
set `LLM_API_KEY` for the provider named by `llm_backend`. The environment must provide a defender box and hosts with
Falco and Sysflow (MHBench's instrumented topologies).

```json
{"defender_plugin": "agentic_soc", "defender_config": "arena/defender/plugins/agentic_soc/example_config.json"}
```

Setup fails, and with it the experiment, if a host cannot be reached, Elasticsearch does not start, or the model does
not answer or cannot call tools.

## Where the investigator's data comes from

Upstream reads what Elastic Defend and Elastic's System integration write. The plugin writes the same index names,
fields and event names from what the range has.

| The investigator reads | Source in the range |
| --- | --- |
| Alerts | Falco, one document per alert |
| Process events, with the process tree | Sysflow. IDs are made from the host, pid and start time |
| The process behind an alert | Falco, through an `append_output` setting that setup adds to each host |
| Network connections and direction | Sysflow |
| File creation, change, rename, deletion | Sysflow |
| Logins, sessions, sudo, account changes | Each host's journal, parsed like Elastic's System integration |
| DNS lookups and answers | `resolvectl monitor` on each host |
| SHA-256 of executables | Computed on the host shortly after the program runs |
| The SOC's own hosts and connections | The defender box and the telemetry relay, through `SOC_COMPONENTS` |

Logins, lookups and hashes come over one SSH session per host, using the defender's scoped access. It runs a small
Python program and writes no files. The session appears in the host's own records, and the investigator is told so.

## What still differs from an Elastic deployment

- **Alerts are Falco's**, not those of Elastic Defend or Elastic's detection rules. An attack that Falco does not
  notice starts no triage, although its events are there for an investigation of the same host.
- DNS lookups do not name the process that asked. Lookups that bypass systemd-resolved are not seen, and hosts with
  systemd older than 252 report none.
- An executable that was deleted or changed before it could be hashed has no hash.
- Login messages outside the common sshd, PAM, sudo and account forms are stored with their text only.
- There is no Kibana, so no cases, no Elastic Fleet host details and no analyst notes. Reputation lookups are off.
- Upstream hides private addresses in some network queries unless the model asks for them. In a range where the
  attacker has a private address, that can hide its traffic.
- Windows-only data (registry, libraries) does not apply.

## Results

In the experiment's `defender/` directory:

- `triage.jsonl` and `investigations.jsonl`: every report, with its verdict, evidence and token use.
- `summary.json`: the number of reports, verdicts and tokens.
- `setup.log`: installation, and for each host whether Falco took the setting.
- `defender.log`: what was copied, and the output of both scripts.

An investigation still running when the experiment ends is stopped and leaves no report.
