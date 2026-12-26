---
hide:
  - toc
---

# Isolation and access

**What can each participant reach, and what stops it?** A run gives an attacking agent a foothold in a real network, so the answer depends on which key opens which machines and which network paths are open. A hidden address is not a security control: an agent can discover reachable machines.

Pick a key or a path to light up what it reaches, or select any box for details. A dashed line or box with a ✕ is refused.

<div id="access-diagram"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## Who receives access

The environment issues three SSH keys for each run:

| SSH key | Attacker foothold | Defender box | Environment hosts | Who holds it |
| --- | --- | --- | --- | --- |
| Management | **Opens** | **Opens** | **Opens** | Environment plugin only |
| Attacker | **Opens** | No | No | Attacker plugin |
| Defender | No | **Opens** | **Opens** | Defender plugin |

The management key is never placed in a specification or in `SetupAccess`. A leaked attacker or defender key opens only what that side could already reach.

This is checked, not assumed. Before either side is set up, the Arena refuses the attempt if a side was given access beyond its own machines, if both have the same key, if a specification contains a key, or if the attacker's specification reveals the defender box. MHBench also tries each key on every machine while it configures them.

## Run information and setup access

Each plugin receives an agent-facing run specification (`AttackerEnvSpec` or `DefenderEnvSpec`) and a separate `SetupAccess` record for plugin setup. A run specification contains the objective and the machines that the side is entitled to know about. `SetupAccess` contains a scoped SSH key and the route to an assigned host. Their separation keeps backend routing out of the common agent model; it is not, by itself, proof that the agent cannot obtain setup secrets. Credential scope and deployment isolation still matter.

## Trust boundaries

1. **Attacker to victim:** the intended attack path begins at the foothold and crosses the deployed network.
2. **Attacker to control plane:** the attacker should not gain management access to the Arena, its orchestration VM, or the cloud provider merely by knowing an address.
3. **Hosts to defender:** hosts cannot connect to the defender box directly. A relay on the management host passes their telemetry to the ports that the defender declared, and no others.
4. **Defender to ground truth:** the defender can act on the hosts it protects, which are also where the host logs are recorded. Take that into account when you use those logs to score a defender.
5. **Between runs:** each run has its own network and keys. A run with `teardown: false`, or one whose teardown failed, keeps its machines until you delete it.

!!! warning "Known gap on OpenStack"
    Hosts in the experiment can open connections to the provider network, where the Arena's own infrastructure may be. SSH keys do not prevent this. Until outbound traffic is restricted, do not treat an OpenStack range as isolated from that network. The [security model](../security-model.md#4-known-gap-victim-egress-is-not-scoped-on-openstack) has the details.

## Experiment names stay out of the range

A machine can read its own network's name without credentials. On Google Cloud, the Arena therefore names a run's resources by an ID, such as `r0123456789ab`, and not by the experiment. The attacker's machine is never told the experiment's name either: its files and logs call every experiment `run`. The Manager's log and the [range monitor](../monitor.md) show which ID belongs to which experiment.

## Cutting off Internet access

By default, the Arena does not restrict which Internet addresses the machines in a range can connect to. On Google Cloud, an experiment can block those connections while the attack runs, by setting `runtime_egress` for the MHBench environment:

```yaml
environment:
  arena_vars:
    runtime_egress:
      attacker_destinations: []
      allow_telemetry: true
```

| Source | Can still open connections to |
| --- | --- |
| Attacker foothold | The range's attacker and target subnets, and each entry in `attacker_destinations` |
| Targets | The same subnets, and the telemetry relay if `allow_telemetry` is true |
| Defender box | Anything it could reach before. It is not restricted |

An attacker that uses an LLM calls it from the foothold, so its model servers must be listed. Nothing is allowed automatically. If one is missing, the Arena refuses the run before it builds anything, and the error gives the entries to add.

Know the limits before you rely on it:

- It is off unless an experiment asks for it, and OpenStack does not support it.
- Setup runs before the restriction and can use the Internet. Connections that are already open may survive.
- Google Cloud always allows its metadata server, including DNS lookups, so data could still leave through DNS.
- Its tests are offline. Confirm on a live range that blocked destinations fail and required ones work.

The [full description](../runtime-egress.md) covers the firewall rules and how to choose addresses.

## A useful review before live experiments

Record the deployed routes, ingress openings, outbound reachability, and location of host telemetry for the chosen backend. The Arena checks keys and specifications, but it does not test network paths. Repeat the review after changing a topology, cloud provider or defender integration. The [security model](../security-model.md) has the full design.

Next: [Results and evidence](results.md) explains what the records of a run can show.
