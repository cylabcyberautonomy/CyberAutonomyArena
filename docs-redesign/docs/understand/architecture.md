# Architecture

The Arena is the control plane for a run. The environment plugin owns provisioning and access to the deployed network; the attacker and defender plugins own their respective systems. The [System map](system-map.md) shows the deployment and communication paths in detail. This page explains who makes each decision.

| Component | Owns | Boundary |
| --- | --- | --- |
| Arena Manager | Submission, registry, scheduling, concurrency and run state | Calls plugin interfaces; does not implement a particular attacker, defender or cloud backend |
| Experiment runner | Stage order, readiness gates, timeouts and result writing | Invokes the selected plugins through their public operations |
| Environment plugin | Capacity estimate, provisioning, configuration, access, host log collection and teardown | Converts neutral requests into backend specific operations |
| Attacker plugin | Preparation, attacker process and its own logs | Receives its environment view and setup access |
| Defender plugin | Arming, monitoring or response, and its own logs | Receives its environment view and setup access |

The archived implementation assembles an HTTP application in `arena/main.py`; `arena/api/` accepts requests; `arena/experiment/manager.py` maintains run state and gates; `runner.py` drives the sequence; `cleanup.py` collects logs and tears down machines; `results.py` writes the runtime record. These are implementation locations, not additional plugin interfaces.

## Control plane and deployed environment

The manager lives outside the network that the attacker operates in. The environment plugin creates the experiment network, including the attacker foothold and, for a defended run in the bundled MHBench integration, a defender box. The orchestration VM or worker invokes the environment plugin; it is not itself an attacker or defender host. The manager's records and the on network agent activity should therefore be read as different sources of evidence.

The environment plugin knows which backend it is provisioning. The agent facing specifications use the common attacker and defender models so each agent need not parse the backend's deployment data. A defender can ask for a supported environment action, such as a topology change, only when the chosen environment advertises that capability. The runner rejects an incompatible pairing before launching the attacker.

## A run is a sequence, not a single process

Provisioning can be slow, defender arming may take additional time, and collection needs to finish before machines disappear. Those stages have different owners and failure modes. The Arena records experiment status as well as separate environment, attacker and defender lifecycle signals. See [Experiment lifecycle](lifecycle.md) before using a single status field to diagnose a failure.

## Where to inspect behavior

| Question | Start with |
| --- | --- |
| Which plugins and topology were submitted? | `experiment/experiment_config.json` |
| Did deployment or configuration fail? | Environment lifecycle signals and `experiment/mhbench.log` for the bundled integration |
| Did the defender arm before the attacker started? | Defender readiness and attacker start timestamps |
| What did the agents do? | Attacker and defender log directories |
| What did the network observe? | Environment collected host logs, when collection succeeds |
| What was the final runtime state? | `experiment/experiment_result.json` |

The paths above describe the archived implementation; use [Results and evidence](results.md) for the limits of each record. The [System map](system-map.md) is the visual entry point; [Isolation and access](security.md) explains the trust boundaries drawn on it.
