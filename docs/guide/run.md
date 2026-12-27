---
hide:
  - toc
---

# 2. How a run works

Every experiment gets a network of its own. The Arena builds it, installs the plugins, runs the attack, saves the logs and deletes it.

Read the timeline from left to right. Each row is one VM, and shows what its plugin does and when. Pick a stage to step through it.

<div id="guide-run"><noscript>The diagram needs JavaScript. The table below covers the same ideas.</noscript></div>

## Where and when

| | Stage | Where | What happens | Methods called |
| --- | --- | --- | --- | --- |
| 1 | Wait | Your computer | The environment plugin reports the size of the network, and the run waits until it fits | `capacity` |
| 2 | Build | Orchestration VM | The environment plugin creates the VMs and issues the keys | `provision` `configure` |
| 3 | Install the attacker | Attacker VM | Its repository is downloaded and set up. It does not attack yet | `setup` |
| 4 | Install the defender | Defender VM | Its repository is downloaded and set up, and the defense starts | `setup` `run` |
| 5 | Attack | Attacker and defender VMs | The attacker starts. Both run at the same time | `run` |
| 6 | Collect and delete | All of them | Logs are copied to your computer, then the VMs are deleted | `collect_logs` `collect` `teardown` |

**The defender is always ready first.** If it cannot start, the attempt fails. The attack never runs against a network that was supposed to be defended.

## The machines

| Machine | Who provides it | Lifetime |
| --- | --- | --- |
| Your computer | You. It runs the Arena Manager | Keep the Manager running until your experiments end |
| Orchestration VM | You. One Linux VM with access to your cloud | Shared by all your runs |
| Attacker VM, defender VM, hosts | The environment plugin | One run |

The attacker and defender plugins each choose the size of their own VM. Most attackers ask for 8 vCPUs and 32 GB of memory.

In the code and the detailed pages, the attacker VM is called the *foothold* and the defender VM is called the *defender box*.

For every step in detail, see the [lifecycle](../understand/lifecycle.md) and the [system map](../understand/architecture.md).

Next: [3. Schedule and monitor](experiments.md)
