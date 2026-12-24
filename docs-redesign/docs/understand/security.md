# Isolation and access

An Arena run grants an attacking agent a foothold in a real network. It also gives trusted setup code enough access to install that attacker and, when selected, a defender. The security model depends on **which credential opens which hosts**, **which network paths are reachable**, and **which component records evidence**. A hidden address is not a security control: an agent can discover reachable machines.

## Who receives access

In the archived MHBench integration, the environment configures separate credentials for three purposes:

| Credential | Intended reach | Holder |
| --- | --- | --- |
| Environment management credential | Provisioning and configuration of environment hosts | Environment deployment code |
| Attacker scoped credential | Attacker foothold | Attacker plugin setup |
| Defender scoped credential | Defender box and hosts the defender may administer | Defender plugin setup |

The environment's management credential should not appear in an attacker or defender setup access object. The attacker should not receive a credential that directly opens victim machines: that would bypass the experiment's attack path. A defender legitimately needs broader access for monitoring and response, but that access should be limited to its assigned run. This is the reason to say **scoped credential** rather than implying one all powerful key.

## Run information and setup access

Each plugin receives an agent facing run specification and a separate `SetupAccess` object for plugin setup. A run specification may contain names, objectives or network addresses. `SetupAccess` can contain a scoped SSH key and the route to an assigned host. Their separation prevents backend routing details from becoming part of the common agent model; it is not, by itself, proof that the agent cannot obtain setup secrets. Credential scope and deployment isolation still matter.

## Trust boundaries to check

1. **Attacker to victim:** the intended attack path begins at the foothold and crosses the deployed network.
2. **Attacker to control plane:** the attacker should not gain management access to the Arena, its orchestration host, or the cloud provider merely by knowing an address.
3. **Victim to defender:** telemetry should reach the defender through the environment's declared path; direct access to defender storage would undermine evidence integrity.
4. **Defender to ground truth:** the defender's action privileges should not allow it to rewrite the independent records used for evaluation.
5. **Between runs:** credentials, networks and stored data must be accounted for per run, especially after failure or retained teardown.

These are questions to verify for each environment backend, not universal guarantees of the plugin interface. In the archived `mhbench` design, a management host relays victim telemetry toward Elasticsearch on the defender box. The archived security notes also identify a **known OpenStack gap**: victim egress can still reach the provider network through permissive outbound routing. Treat that route as a documented limitation until a deployment specific network test confirms it has been closed. Do not equate scoped SSH credentials with complete network isolation.

## A useful review before live experiments

Record the actual credential targets, deployed routes, ingress openings, outbound reachability, and location of host telemetry for the chosen backend. Repeat after changing a topology, cloud provider or defender integration. Check collection and teardown failures too: a failed run can leave resources or evidence incomplete. The [System map](system-map.md) identifies the actors; [Experiment lifecycle](lifecycle.md) tells you when access is created and retired.

Source basis: the November 2026 archived `docs/security-model.md` and environment plugin code. Its older wording and backend observations must be revalidated against the current published release.
