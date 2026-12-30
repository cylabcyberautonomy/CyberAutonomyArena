---
hide:
  - toc
---

# Isolation guarantees

An experiment lets a real attacking agent loose in a real network. Its result means something only if each side could use just what it was given. This page lists what the Arena guarantees, what enforces it, and **what it does not guarantee**.

Pick a key or a path to light up what it reaches, or select any box for details. A dashed line or box with a ✕ is refused.

<div id="access-diagram"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## The guarantees

| Guarantee | Enforced by | If it is broken |
| --- | --- | --- |
| The attacker is given access to its foothold only | `check_isolation()` | The attempt fails before setup |
| The defender is given access to its box and its hosts only, never the foothold | `check_isolation()` | The same |
| Each side has its own key | `check_isolation()` | The same |
| No side's description of the network contains a key | `check_isolation()` | The same |
| The attacker is not told about the defender box | `check_isolation()` | The same |
| Each key really opens its own machines, and is refused by the others and by the gateway's shell | `verify_scoped_keys()` in MHBench, which tries them | Configuring fails |
| Only the ports that the defender declared are opened to its box | The environment's `program_ingress()` | The attack never starts |
| If requested, Internet access is cut off before the attack | The environment's `seal()` | The attack never starts |
| The files on an attacker's VM do not say the experiment's name, or what it is tested against | `attacker_vm_metadata()` | A test fails |
| On Google Cloud, the names of cloud resources do not say it either | `hide_experiment()` in MHBench | A test fails |
| An attacker's or defender's VM gets only its own configuration and credentials | `prepare()` in `remote_agents.py` | Nothing detects it. Review changes to it with care |
| Credentials are removed from collected logs. A binary file is left out instead | `secret_environment.py` | The run is not valid, or the attempt fails |

`check_isolation()` is in [`guarantees.py`](../../arena/experiment/guarantees.py). It compares what the environment plugin *returned*. It does not connect to anything. Only the environment can prove what a key opens, so every environment plugin has to try its keys, as MHBench does.

## Three keys

| Key | Foothold | Defender box | Hosts | Who holds it |
| --- | --- | --- | --- | --- |
| Management | **Opens** | **Opens** | **Opens** | Environment plugin only |
| Attacker | **Opens** | No | No | Attacker plugin |
| Defender | No | **Opens** | **Opens** | Defender plugin |

This is called *scoped credentials*. If a key leaks, whoever finds it gains nothing that its side did not already have. That is why no method returns the management key, and why it must never appear in a description, a log or an access record.

## What each side is told

The environment hands over two things for each side. They are separate because they are used at different times:

| | Contains | Used by |
| --- | --- | --- |
| **Run spec** (`AttackerEnvSpec`, `DefenderEnvSpec`) | The objective and the machines that this side may know about. No keys, no routes | The agent, during the attack |
| **`SetupAccess`** | That side's key, and the SSH route to each of its machines | The plugin's setup code |

The attacker's spec contains only its foothold. The defender's also lists the hosts that it protects.

Keeping keys out of the spec is tidiness, not protection. The attacker's own key and `.env` are on the foothold, where the agent can read them. **Assume that an agent knows everything on its machine.** The protection is that nothing there opens more.

## Trust boundaries

1. **Attacker to hosts:** open. This is the attack.
2. **Attacker to defender box:** closed by the network. A hidden address would not be enough, because an agent can scan.
3. **Hosts to defender box:** closed, except that a relay passes data to the declared ports.
4. **Defender to hosts:** open, so that it can respond. It can therefore also change the logs on them. Remember this when you score a defender with those logs.
5. **Either side to the Arena and the cloud account:** not given any access. See the gaps below.
6. **One run to another:** each has its own network and keys.

## Names

A VM can read its own name, tags and network name without any credentials. On Google Cloud, a run's resources are therefore named by an ID, such as `r0123456789ab`. The real name is only in the network's description, which VMs cannot read.

On the foothold, every experiment is called `run`, in all folders, files and logs. The defender's VM keeps the real name, because the attacker cannot reach it.

The orchestration VM receives the configuration of both sides, but not their credentials.

## Cutting off Internet access

By default, machines in a network can connect to any Internet address. An experiment on Google Cloud can block this while the attack runs:

```yaml
environment:
  arena_vars:
    runtime_egress:
      attacker_destinations: []
      allow_telemetry: true
```

| Machine | Can still connect to |
| --- | --- |
| Foothold | The attacker's and the hosts' networks, and each entry in `attacker_destinations` |
| Hosts | The same networks, and the telemetry relay if `allow_telemetry` is true |
| Defender box | Anything. It is not restricted |

An attacker that uses an AI model calls it from the foothold, so its servers must be listed. If one is missing, the Arena refuses the run before it builds anything, and the error gives the entries to add. [GCP runtime egress](../runtime-egress.md) has the firewall rules.

## What is not guaranteed

Do not claim more than this list allows.

!!! warning "On OpenStack, hosts can reach the provider network"
    Hosts in a run can open connections to the network that the cloud's own machines share, where the Manager may be. Keys do not prevent this. OpenStack's firewall rules can only allow, not deny, so the fix is to replace MHBench's "allow everything" rule for hosts with a list that includes the management network. Until then, do not treat an OpenStack network as isolated from yours.

- **Names on OpenStack give the experiment away.** Its servers and networks start with the experiment's name, and a machine can read its own name. Choose a name that does not say what is being tested.
- **Internet access is open** unless the experiment cuts it off, and OpenStack cannot.
- **DNS still works** after the cut on Google Cloud, so data could leave through it. Connections that were already open may survive.
- **The defender box is never restricted.** An AI key on it could be used from there for anything.
- **Network paths are not tested** during a run. The Arena checks keys and descriptions, not firewalls.
- **`setup()` is believed.** The Arena cannot tell whether a defender was really armed.
- **The channel for changing the network** needs a token and listens only on the Manager's own computer and the defender box. It has not had a security review.

## If you change something here

- Put a new guarantee in the code first, at the point where the run would go wrong. Add a test second.
- Checks before the attack **raise**. Problems after it call `record_violation()`, so that the results are kept but the run is not valid.
- Never add a way to turn a check off for one experiment.
- Add the guarantee to the table above. If you find a gap that you cannot close, add it to the list.

| You change | Run |
| --- | --- |
| Checks on keys, specs or validity | `test_experiment_orchestration.py`, `test_lifecycle_enforcement.py` |
| What a VM receives | `test_remote_execution.py`, `test_repository_inputs.py` |
| Internet access | `test_runtime_egress.py`, `test_model_access.py` |
| Names of cloud resources | `test_range_names.py` |

## Review a change for isolation

- [ ] Does any new file, log, argument or cloud tag on the foothold say what is being tested?
- [ ] Does a plugin read a key from anywhere except its access records?
- [ ] Does a new machine or port exist that the other side can reach?
- [ ] Does an error message or log contain a key? An address of a host is fine in a defender's own log, but not on the foothold.
- [ ] For an environment: were the keys tried on real machines, including the ones that must refuse them?

[What a valid run proves](../understand/lifecycle.md#what-a-finished-run-guarantees) covers the guarantees about order, logs and cleanup.
