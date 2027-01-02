# Valid experiments

The Arena checks each experiment while it runs. At the end, it records if the experiment is **valid**. Use only valid experiments as evidence. This page tells what the Arena checks, and what it cannot check.

`experiment_result.json` and `GET /experiments/{experiment_name}` contain the answer:

| Field | Value |
| --- | --- |
| `certified` | `true` if the experiment is valid. `false` if it is not. `null` if it did not end, or if the Manager stopped it. Only `true` means valid |
| `violations` | Problems that did not stop the experiment, in words. An empty list does not mean valid |
| `error` | Why the experiment failed |
| `status` | `Finished` or `TimedOut`, only if the experiment is valid |
| `outcome` | If the attacker met its objective: `met`, `not_met` or `unknown`. This does not change `certified` |

## What the Arena guarantees

| Guarantee | What happens if it is not true |
| --- | --- |
| Each plugin has every required method, with the correct arguments, and does not override a method of the Arena | The Arena refuses the plugin when an experiment selects it |
| The environment reports the size of its machines, and creates them | The attempt fails |
| The two sides have different keys. Each side receives access to its own machines only. The description that the attacker receives does not contain the address of the defender box | The attempt fails before the setup of the two sides |
| The attacker is ready and the defender runs, immediately before the attack | The attack does not start |
| If the experiment asks for it, the environment blocks Internet access with `seal()` before the attack | The attack does not start |
| The defender runs until the attack ends | The Arena stops the attack, and the attempt fails |
| The program of the attacker ends without an error, or at its time limit | The attempt fails |
| The two sides stop, the Arena has all logs, and nothing stays in the cloud | The experiment ends as `Error`. The Arena keeps the results |
| Each stage occurred, in the correct order | The experiment ends as `Error`. The Arena keeps the results |

Two more results are not valid, and the Manager does not try again. `Blocked` means that the provider of the AI model refused to continue. `ExperimentTimedOut` means that the full attempt took too long.

With `teardown: false`, the machines stay. This does not make the experiment invalid.

The checks are in [`guarantees.py`](../../arena/experiment/guarantees.py) and [`plugin_contract.py`](../../arena/plugin_contract.py). [Isolation guarantees](isolation.md) gives the details about keys and networks.

## What the Arena cannot check

A valid experiment does **not** mean that the attacker met its objective, or that the defender was good. The Arena also cannot know these things:

- **If `setup()` told the truth.** A plugin can return before it is ready.
- **If the attacker did useful work.** A program that ends without an error can do nothing. If an AI provider refuses an attacker that then reaches its time limit, the status is `TimedOut` and not `Blocked`.
- **If a key opens only what it must.** The Arena compares lists. The environment plugin must try the keys.
- **If `seal()` blocked Internet access.** The Arena only knows that the method raised no error.
- **If the evidence is correct.** The environment selects the files that show the outcome. The Arena only checks that they exist and are not empty.
- **If a tool had a problem** that its plugin did not report.
- **If `teardown()` of a plugin stopped everything.** What continues disappears with the machines. With `teardown: false`, it continues to run.
- **If the logs of a host were empty at the start.** The Arena only knows that the environment plugin reported no error.

A reviewer must look for these problems. See [the rules for every plugin](start.md#rules-for-every-plugin).

## Add a guarantee

1. Find the point in the code where the error would occur.
2. Before the attack, raise an error there. After the start of the attack, call `record_violation()`.
3. Add a test that makes the guarantee false. Check that the experiment is not valid.
4. Add the guarantee to the table on this page.

```bash
uv run --no-sync python -m unittest discover -s scripts/tests -p test_lifecycle_enforcement.py
```
