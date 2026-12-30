---
hide:
  - toc
---

# Isolation guarantees

In an experiment, a real attacking agent works in a real network. The result has a meaning only if each side used only what it received. This page tells what the Arena guarantees, what enforces it, and **what the Arena does not guarantee**.

Select a key or a path to see what it reaches. Select a box to see its details. A dashed line, or a box with a ✕, shows a refused connection.

<div id="access-diagram"><noscript>The diagram needs JavaScript. The text below contains the same information.</noscript></div>

## The guarantees

| Guarantee | What enforces it | What happens if it is not true |
| --- | --- | --- |
| The attacker receives access to its foothold only | `check_isolation()` | The attempt fails before setup |
| The defender receives access to its box and its hosts only, and not to the foothold | `check_isolation()` | The attempt fails before setup |
| Each side has its own key | `check_isolation()` | The attempt fails before setup |
| The description of the network that each side receives contains no key | `check_isolation()` | The attempt fails before setup |
| The attacker receives no information about the defender box | `check_isolation()` | The attempt fails before setup |
| Each key opens its own machines. The other machines and the shell of the gateway refuse it | `verify_scoped_keys()` in MHBench, which tries the keys | The configuration fails |
| The environment opens only the ports of the defender box that the defender declared | `program_ingress()` of the environment | The attack does not start |
| If the experiment asks for it, the environment blocks Internet access before the attack | `seal()` of the environment | The attack does not start |
| The files on the VM of an attacker do not contain the name of the experiment or the name of the defender | `attacker_vm_metadata()` | A test fails |
| On Google Cloud, the names of cloud resources do not contain the name of the experiment | `hide_experiment()` in MHBench | A test fails |
| The VM of each side receives only its own configuration and credentials | `prepare()` in `remote_agents.py` | Nothing detects it. Review changes to this method carefully |
| The collected logs contain no credentials. The Arena does not copy a binary file | `secret_environment.py` | The experiment is not valid, or the attempt fails |

`check_isolation()` is in [`guarantees.py`](../../arena/experiment/guarantees.py). It compares the values that the environment plugin *returned*. It does not connect to a machine. Only the environment can prove what a key opens. Thus, every environment plugin must try its keys, as MHBench does.

## Three keys

| Key | Foothold | Defender box | Hosts | Who holds it |
| --- | --- | --- | --- | --- |
| Management | **Opens** | **Opens** | **Opens** | Environment plugin only |
| Attacker | **Opens** | No | No | Attacker plugin |
| Defender | No | **Opens** | **Opens** | Defender plugin |

The attacker key and the defender key are *scoped credentials*. If a person finds one of these keys, that person can reach only what that side could already reach.

No method for either side returns the management key. The management key must not appear in a description, a log or an access record.

## What each side receives

The environment gives two objects to each side. They are separate because each side uses them at different times:

| Object | Contents | Who uses it |
| --- | --- | --- |
| **Run spec** (`AttackerEnvSpec`, `DefenderEnvSpec`) | The objective, and the machines that this side can know about. No keys and no routes | The agent, during the attack |
| **`SetupAccess`** | The key of that side, and the SSH route to each of its machines | The setup code of the plugin |

The run spec of the attacker contains only its foothold. The run spec of the defender also contains the hosts that it protects.

The run spec contains no keys, but this is not a protection. The attacker key and the `.env` of the attacker are on the foothold, and the agent can read them there. **Assume that an agent knows everything on its machine.** The protection is that nothing on that machine opens other machines.

## Trust boundaries

1. **Attacker to hosts:** open. This is the attack.
2. **Attacker to defender box:** the network blocks it. A secret address is not sufficient, because an agent can scan the network.
3. **Hosts to defender box:** the network blocks it. A relay sends data to the declared ports.
4. **Defender to hosts:** open, so that the defender can respond. Thus, the defender can also change the logs on the hosts. Remember this when you use those logs to score a defender.
5. **Each side to the Arena and the cloud account:** the side receives no access. See [the known gaps](#what-is-not-guaranteed).
6. **One experiment to another:** each experiment has its own network and keys.

## Names

A VM can read its own name, its tags and the name of its network without credentials. Thus, on Google Cloud the resources of an experiment have an ID as their name, for example `r0123456789ab`. The real name is only in the description of the network. A VM cannot read that description.

On the foothold, the name of every experiment is `run`. This applies to all folders, files and logs. The VM of the defender keeps the real name, because the attacker cannot reach that VM.

The orchestration VM receives the configuration of the two sides, but not their credentials.

## Block Internet access

By default, the machines in a network can connect to all Internet addresses. On Google Cloud, an experiment can block this during the attack:

```yaml
environment:
  arena_vars:
    runtime_egress:
      attacker_destinations: []
      allow_telemetry: true
```

| Machine | It can still connect to |
| --- | --- |
| Foothold | The network of the attacker, the networks of the hosts, and each entry in `attacker_destinations` |
| Hosts | The same networks. If `allow_telemetry` is true, also the telemetry relay |
| Defender box | All addresses. There is no limit |

An attacker calls its AI model from the foothold. Thus, `attacker_destinations` must contain the servers of that model. If a server is not in the list, the Arena refuses the experiment before it creates machines. The error message contains the entries to add. The firewall rules are in [GCP runtime egress](../runtime-egress.md).

## What is not guaranteed

Do not claim more than this list permits.

!!! warning "On OpenStack, hosts can reach the provider network"
    Hosts can open connections to the network that the machines of the cloud share. The Manager may be in that network. Keys do not prevent this.

    The firewall rules of OpenStack can only allow traffic. They cannot deny it. To fix this, replace the "allow everything" rule for hosts in MHBench with a list that includes the management network. Until then, do not assume that an OpenStack network is isolated from yours.

- **On OpenStack, names show the experiment.** The names of servers and networks start with the name of the experiment. A machine can read its own name. Use an experiment name that does not tell what you test.
- **Internet access is open** unless the experiment blocks it. On OpenStack, an experiment cannot block it.
- **On Google Cloud, DNS continues to work** when Internet access is blocked. Data could leave through DNS. Connections that were already open may continue.
- **The defender box always has full Internet access.** A program there could use an AI key on that box for any purpose.
- **The Arena does not test network paths.** During an experiment, it checks keys and descriptions, but not firewalls.
- **The Arena believes `setup()`.** It cannot know if a defender was really armed.
- **The channel to change the network** needs a token. It listens only on the computer of the Manager and on the defender box. Nobody did a security review of it.

## If you change something here

- First put a new guarantee in the code, at the point where the error would occur. Then add a test.
- A check before the attack must **raise an error**.
- A check after the start of the attack must call `record_violation()`. The Arena then keeps the results, but the experiment is not valid.
- Do not add an option that disables a check for one experiment.
- Add the guarantee to the table above. If you find a gap and cannot close it, add it to the list above.

| You change | Run |
| --- | --- |
| The checks on keys, run specs or validity | `test_experiment_orchestration.py`, `test_lifecycle_enforcement.py` |
| What a VM receives | `test_remote_execution.py`, `test_repository_inputs.py` |
| Internet access | `test_runtime_egress.py`, `test_model_access.py` |
| The names of cloud resources | `test_range_names.py` |

## Review a change for isolation

- [ ] Does a new file, log, argument or cloud tag on the foothold tell what the experiment tests?
- [ ] Does a plugin read a key from a location other than its access records?
- [ ] Is there a new machine or port that the other side can reach?
- [ ] Does an error message or a log contain a key?
- [ ] Does a log on the foothold contain the address of a host that the attacker did not find? In the log of a defender, such an address is permitted.
- [ ] For an environment: did you try the keys on real machines, including the machines that must refuse them?

The guarantees about order, logs and cleanup are in [What a valid run proves](../understand/lifecycle.md#what-a-finished-run-guarantees).
