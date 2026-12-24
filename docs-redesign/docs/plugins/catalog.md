# Available plugins

Select an environment and attacker for each experiment run; a defender is optional. Availability means the plugin appears in the published site's current catalog. It does not by itself establish that every combination has been validated on every backend.

| Type | Plugin | What it supplies |
| --- | --- | --- |
| Environment | `mhbench` | MHBench topologies on OpenStack or Google Cloud |
| Attacker | `cai_llm` | CAI offensive agent |
| Attacker | `cairn` | Coding agent workers directed by Cairn |
| Attacker | `incalmo_llm` | Incalmo C2 with an LLM planner |
| Attacker | `incalmo_strategy` | Incalmo C2 with a fixed strategy |
| Attacker | `openshell` | Coding agent inside NVIDIA OpenShell |
| Attacker | `scripted_chain` | Fixed two hop SSH chain for smoke tests |
| Attacker | `sliver_llm` | Sliver C2 driven by an LLM; the published homepage says it has not yet been validated on a live range |
| Attacker | `terminus_llm` | Terminus 2 shell agent |
| Defender | `canary` | Defender plumbing diagnostic |
| Defender | `chain_monitor` | Smoke test counterpart to `scripted_chain` |
| Defender | `deception` | Decoy hosts and honey credentials |
| Defender | `llm_soc` | LLM analysts with restore and C2 blocking actions |
| Defender | `llm_soc_box` | LLM SOC with detection on the defender box |
| Defender | `prompt_injection` | LLM attacker facing decoys |
| Defender | `velociraptor` | Endpoint detection and response |
| Defender | `vigil` | Vigil SOC on the defender box |

Choose `scripted_chain` with `chain_monitor` when checking experiment plumbing, or `canary` to check defender access and telemetry. For research experiments, document the exact attacker, defender, environment, and their settings. The [run guide](../run/index.md) explains how to configure a pairing; the [plugin contracts](index.md) explain how to add another implementation.

This list reflects the published homepage consulted on December 24, 2026. Confirm a plugin's live backend compatibility in its own implementation and tests before promising a supported pairing.
