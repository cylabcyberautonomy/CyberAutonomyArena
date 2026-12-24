# Inspect evidence and results

Start with the status returned by `GET /experiments/{experiment_name}`. It tells you which part of the lifecycle the Arena reached; it does **not** by itself tell you whether an attacker met a goal or a defender prevented it.

In the saved repository snapshot, per-run output defaults to `output/<experiment_name>/`. A Manager configuration can change `output_dir`, and an experiment submission can override it. Look for:

| Path within the run directory | What it records | What it cannot establish alone |
| --- | --- | --- |
| `experiment/experiment.log` | Manager lifecycle messages | Whether a security goal was achieved |
| `experiment/experiment_result.json` | Status, timestamps, run state | A validated attack outcome |
| `attacker/attacker.log` | Attacker process messages | Ground truth about network state |
| `attacker/actions.json`, when emitted | Attacker action trace | That an attempted action succeeded |
| `defender/`, when emitted | Defender startup, logs and plugin output | That a decision actually stopped an attacker |
| `environment/`, when collected | Host evidence from the deployed network | Complete visibility across all hosts |

The Arena stores a submission record separately from its runtime record. Compare the submitted plugin configurations and environment with the runtime status and host evidence before drawing conclusions. In particular, a process exit, a detected alert, an attempted exfiltration action, and a verified attacker goal are different observations.

For a useful comparison across runs, record the topology and its version, attacker and defender plugin versions, plugin settings and external model versions, trial number, timeouts, and any scoring procedure. Aggregate repeated trials and report failures or incomplete evidence alongside scores. The snapshot exposes `trial` and timing/status data, but do not assume it automatically pins all external versions or supplies a universal goal scorer.

Continue with [troubleshooting](troubleshooting.md) if the run stopped early or expected artifacts are absent.

<!-- Sources: Nov 2026 repository snapshot, arena/experiment/models.py, arena/experiment/results.py, arena/experiment_log.py, scripts/tests/run_experiment_smoke.py. File availability depends on plugins and progress through lifecycle. -->
