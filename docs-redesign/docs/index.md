# CyberAutonomy Arena

Evaluate attackers and defenders on deployed network environments.

An Arena experiment chooses an environment, an attacker, and optionally a defender. The Arena provisions the environment, gives each participant its own starting point, runs the experiment, and collects its outputs. Change one participant through a plugin while retaining the same experiment workflow.

| If you want to… | Begin here |
| --- | --- |
| See how the components fit together | [System map](understand/system-map.md) |
| Run an experiment | [Run experiments](run/index.md) |
| Add an attacker, defender or environment | [Build plugins](plugins/index.md) |
| Find a configuration or interface field | [Reference](reference/index.md) |

## One experiment, three choices

An **environment plugin** builds a network of machines. An **attacker plugin** starts from a foothold inside it. An optional **defender plugin** observes or responds from a defender box. The Arena Manager coordinates the run and records its progress. Each plugin owns its integration with the underlying system; the Arena invokes its contract.

The [System map](understand/system-map.md) follows those components through a complete run. Then [the experiment model](understand/experiment-model.md) defines what a specification, run and result mean.

## What you can do today

The published homepage lists MHBench as the environment plugin and multiple attacker and defender plugins, including `scripted_chain` and `canary` for checking the plumbing. Availability and requirements differ by plugin; consult the [plugin catalog](plugins/catalog.md) and the current repository before setting up a run.

The Arena is experimental infrastructure. Its output is evidence about the systems and environment used in a particular run. [Interpreting results](run/results.md) explains what to retain when comparing runs.
