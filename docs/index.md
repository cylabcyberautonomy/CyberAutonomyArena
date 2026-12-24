# CyberAutonomyArena

The arena runs cyber-range experiments. Each experiment builds a network of real machines, lets an attacking agent
loose in it, and can put a defending system in its way. When the attack ends, the arena collects the logs and deletes
the machines.

You choose three parts, and each one is a **plugin**:

| Part | What it does | Required? |
| --- | --- | --- |
| **Environment** | Builds the network and gives each side access to its own machines | Yes |
| **Attacker** | Attacks from one machine inside the network, called the foothold | Yes |
| **Defender** | Detects, deceives or responds to the attacker, from a machine of its own | No |

The arena only talks to a plugin through a fixed set of methods. You can therefore add an attacker or a defender
without changing the arena, and run it against everything that is already here.

```mermaid
flowchart LR
  M["Arena Manager<br/>queues and runs experiments"] --> O["Orchestration VM<br/>runs the environment plugin"]
  O --> F
  O --> D
  subgraph R["Network built for one experiment"]
    F["Attacker foothold"] -- attacks --> H["Environment hosts"]
    D["Defender box"] -- watches and responds --> H
  end
```

The [system map](https://cylabcyberautonomy.github.io/CyberAutonomyArena/system-map/) shows the same picture in
detail, stage by stage.

## Where to go next

- **See how it works:** the [system map](https://cylabcyberautonomy.github.io/CyberAutonomyArena/system-map/), then the
  [experiment lifecycle](lifecycle.md).
- **Run an experiment:** [get started](getting-started.md).
- **Add an attacker or a defender:** [your first plugin](first-plugin.md) takes you from an empty folder to a plugin
  that passes the arena's checks. You need no cloud account for it.
- **Change the arena itself:** [contributing](contributing.md).

## What you can already run

### Environments

<!-- plugins: environment -->

### Attackers

<!-- plugins: attacker -->

### Defenders

<!-- plugins: defender -->
