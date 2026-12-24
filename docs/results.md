# Results


Each experiment writes to `output/<experiment_name>/`:

```
output/<experiment_name>/
  experiment/
    experiment_config.json   ← full Pydantic dump of the Experiment model
    experiment_result.json   ← final status, with the time of every stage
  attacker/
    attacker_config.json     ← config dict from build_config()
    attacker.log             ← stdout+stderr of the attacker process
    c2c_server.log           ← C2 container logs (if applicable)
  defender/
    defender_config.json     ← config dict from build_config()
    defender.log             ← stdout+stderr of the defender process
```

When an attempt fails, its folder moves to `output/failed/<experiment_name>_<attempt>/`. If retries remain, the next attempt starts with an empty folder under `output/`.

After collection, the harness also fetches each host's ground-truth logs into
`output/<experiment_name>/environment/environment/<host>/` (auth.log, syslog, `audit.log`, cmdlog,
`/etc/passwd`+`/etc/group` id maps, and the `auditctl-rules.txt` / `auditctl-status.txt`
sensor-state dumps).
The first `environment/` is a copy of the environment plugin's output folder on the orchestration VM, which is why the
name appears twice. MHBench's own log is in `environment/experiment/mhbench.log`.

## What each status means

| Status | Meaning |
| --- | --- |
| `Queued` | Waiting for capacity |
| `Deploying`, `Deployed` | The machines are being created, then exist |
| `Configuring`, `Configured` | The machines are being set up, then are ready. The attacker and defender are installed after this |
| `Running` | The attack is running |
| `Retrying` | An attempt failed and the next one is about to start |
| `Finished` | The attacker's program ended normally. This does not say whether the attack succeeded |
| `TimedOut` | The attacker reached its time limit, `attacker_timeout_seconds` |
| `Blocked` | The attacker's LLM provider refused to continue |
| `ExperimentTimedOut` | The whole run reached its time limit, `experiment_timeout_seconds` |
| `Error` | Something failed and no retries remain. The reason is in the experiment's record |
