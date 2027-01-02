---
hide:
  - toc
---

# Every step of a run

Each row is one participant, and time goes from left to right. [How a run works](run.md) is the short version.

Pick a stage to follow a run, or select any box for details.

<div id="lifecycle-diagram"><noscript>The diagram needs JavaScript. The table below covers the same stages.</noscript></div>

## What can go wrong at each stage

| Stage | What can go wrong |
| --- | --- |
| Wait for room | The environment cannot report its size; a model server is not allowed; the run waits in the queue |
| Build and configure | The cloud refuses a machine, a host cannot be configured, or a key opens a machine that it should not |
| Prepare attacker | Setup fails |
| Prepare defender | Arming fails. The attempt fails instead of becoming an undefended run |
| Pass the last gate | [Internet access](../manual/isolation.md#block-internet-access) cannot be cut off as requested, or a side is no longer ready. The attack never starts |
| Run the experiment | The attacker exits with an error, reaches its time limit or is refused by its model provider; the defender stops early |
| Collect and tear down | Some logs are missing, or machines remain in the cloud. The run is not certified |

[Troubleshoot](../run/troubleshooting.md) says what to do about each one. [Valid experiments](../manual/valid.md) lists what a run must keep to count.
