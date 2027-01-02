---
hide:
  - navigation
  - toc
---

# System map

Every part of the Arena, where it runs and how it connects to the others. [How a run works](run.md) is the short version.

Pick a stage to light up what is working, or select any box for details.

<div id="arena-map"><noscript>The diagram needs JavaScript.</noscript></div>

## The plugins

All three roles are plugins, so you can swap any of them. These are the ones that the Arena has now.

### Environments

Build the network, issue the keys and delete everything afterwards. They run on the orchestration VM.
[Write an environment](../plugins/environment.md)

<!-- plugins: environment -->

### Attackers

Run on the attacker's VM, inside the network. [Write an attacker](../plugins/attacker.md)

<!-- plugins: attacker -->

### Defenders

Optional. Run on a VM of their own, and declare its size and the ports that they need.
[Write a defender](../plugins/defender.md)

<!-- plugins: defender -->
