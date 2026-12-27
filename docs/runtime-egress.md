# GCP runtime egress restrictions

This opt-in policy blocks outbound traffic from attacker and target VMs while an attack
runs. It is off unless an experiment sets `runtime_egress`, and supports only MHBench's
GCP backend.

```yaml
environment:
  arena_vars:
    runtime_egress:
      attacker_destinations: []
      allow_telemetry: true
```

## What is allowed

Arena calls the environment's `seal()` hook after actor installation and defender
readiness, before the attacker's START_RUN command.

| Source | Permitted new outbound connections |
| --- | --- |
| Attacker | Attacker/target subnets, plus each `attacker_destinations` entry (TCP) |
| Targets | Attacker/target subnets, plus the telemetry relay on TCP 9200 if `allow_telemetry` |
| Both | Everything else is denied, IPv4 and IPv6 |

The defender's own egress is not restricted. Existing ingress rules still limit which
connections inside the range succeed.

## Attackers that call an LLM

Attacker plugins run on the attacker VM, so an LLM attacker's model calls leave from
there. Nothing is allowed automatically. Before any machine is built, Arena looks up the
model servers the attacker will call and refuses the experiment unless every address is
listed. The error names the server and gives the entries to add:

```yaml
attacker_destinations:
  - {cidr: <provider IPv4 range>, ports: [443]}
```

VPC firewall rules match addresses, not hostnames, so this suits only providers with
fixed ranges. Anthropic publishes its
[API addresses](https://platform.claude.com/docs/en/api/ip-addresses); use the inbound
IPv4 ranges. Any process on the attacker VM can use an allowed destination, and other
services in the same range become reachable too. The provider key stays on that VM.

The check follows the attacker's own settings: its model, its `api_base`, and variables such
as `OPENAI_BASE_URL` in its `.env`. A model whose provider Arena does not know is refused
too. The addresses are those at the start of the run; a provider that changes them during
the attack can still become unreachable, which is why published ranges are safer.

A new attacker plugin states its servers in `model_urls(environment)`, or returns `[]` when
it uses no model. Without that method it cannot run with this policy.

Entries that overlap the topology, the management subnet, or loopback, link-local
(metadata) and multicast ranges are rejected.

## Enforcement

The adapter refuses VMs with public IPs, multiple network interfaces, attached service
accounts or unexpected tags, and conflicting higher-priority egress rules. Denies are
installed before exceptions, and any failure aborts the run before the attacker starts.
Rules use subnet tags, so replacement hosts and decoys inherit them. They belong to the
experiment VPC and are removed with it. The receipt is written to
`orchestration/egress.json`, and firewall-rule logging is enabled in GCP.

## Limits

- GCP always permits access to its metadata server, including recursive DNS, so this
  does not prevent DNS tunneling. See Google's
  [always-allowed traffic](https://docs.cloud.google.com/firewall/docs/firewalls#alwaysallowedtraffic)
  and [DNS response policies](https://docs.cloud.google.com/dns/docs/zones/manage-response-policies).
- Installation runs before sealing and may use the Internet. Connections established
  before sealing are not guaranteed to be cut.
- The tests are offline and make no cloud changes. Before relying on this, confirm on a
  live range that blocked destinations fail and that required ones work.
