---
hide:
  - toc
---

# 2. How a run works

Every experiment gets a network of its own. The Arena builds it, installs the plugins, runs the attack, saves the logs and deletes it.

Each column is a stage, in order from left to right. Each row is a VM. Boxes in the same column belong to the same stage. Pick a stage, or select a box for details.

<div id="guide-run"><noscript>The diagram needs JavaScript. The table below covers the same ideas.</noscript></div>

## Where and when

| | Stage | Where | What happens | Methods called |
| --- | --- | --- | --- | --- |
| 1 | Measure | Orchestration VM | The environment plugin counts the VMs and CPUs that the run needs. The run waits if that is over your limits | `capacity` |
| 2 | Build | Orchestration VM | The environment plugin creates the VMs, sets them up and issues the keys | `provision` `configure` |
| 3 | Install the attacker | Attacker VM | Its repository is downloaded and set up. It does not attack yet | `setup` |
| 4 | Install the defender | Defender VM | Its repository is downloaded and set up, and the defense starts | `setup` `run` |
| 5 | Attack | Attacker and defender VMs | The attacker starts. Both run at the same time | `run` |
| 6 | Save logs | All of them | The logs of the hosts, attacker and defender are copied to your computer | `collect` `collect_logs` |
| 7 | Delete | Orchestration VM | The environment plugin deletes every VM built for the run | `teardown` |

**The defender is always ready first.** If it cannot start, the attempt fails. The attack never runs against a network that was supposed to be defended.

## The machines

| Machine | Who provides it | Lifetime |
| --- | --- | --- |
| Your computer | You. It runs the Arena Manager | Keep the Manager running until your experiments end |
| Orchestration VM | You. One Linux VM with access to your cloud | Shared by all your runs. It can be set to [delete itself when idle](../operate/index.md#when-the-orchestration-vm-is-idle) |
| Attacker VM, defender VM, hosts, gateway VM | The environment plugin | One run |

The attacker and defender plugins each choose the size of their own VM. Most attackers ask for 8 vCPUs and 32 GB of memory.

In the code and the detailed pages, the attacker VM is called the *foothold* and the defender VM is called the *defender box*.

For every step in detail, see the [lifecycle](../understand/lifecycle.md) and the [system map](../understand/architecture.md).

Next: [3. Schedule and monitor](experiments.md)
