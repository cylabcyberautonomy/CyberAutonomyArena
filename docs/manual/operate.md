---
hide:
  - toc
---

# Operate the Arena

An operator starts, watches and stops the Manager. The operator also makes sure that nothing stays in the cloud and costs money. This page tells how to do each task, what each action deletes, and how to recover from a failure.

In the diagram, a box with a ✕ is deleted or stopped. Select an event or a box.

<div id="operate-diagram"><noscript>The diagram needs JavaScript. The table below contains the same information.</noscript></div>

!!! danger "To start or stop the Manager deletes running experiments"
    The Manager does not continue an experiment after a restart. It also drops the experiments that wait in the queue. Before you stop it, make sure that [no experiment is in progress](#is-an-experiment-in-progress).

| Your task | Section |
| --- | --- |
| Install and start the Arena | [Before the first start](#before-the-first-start), [Start the Manager](#start-the-manager) |
| Change a limit, a time or a folder | [Settings](#settings) |
| See what the Arena does now | [Watch it](#watch-it) |
| Stop, delete or clean up | [Stop the Manager](#stop-the-manager), [Delete one experiment](#delete-one-experiment), [Remove everything](#remove-everything) |
| Correct a failure | [Recover from a failure](#recover-from-a-failure) |
| Share the Arena with other people | [More than one Manager](#more-than-one-manager), [Protect the Manager](#protect-the-manager) |
| Update the Arena | [Regular tasks](#regular-tasks) |

## What each action deletes

| Event | Network with `teardown: true` | Network with `teardown: false` | Orchestration VM | List of experiments |
| --- | --- | --- | --- | --- |
| Start the Manager | Deleted | Stays | Stays | Keeps experiments with `teardown: false`, and those whose deletion failed |
| Stop the Manager | Deleted | Stays, but the attack stops | Stays | Same as for a start |
| The Manager crashes | Stays | Stays | Stays | Stays, in `registry_path` |
| `DELETE /experiments/{experiment_name}` | Deleted, for this experiment only | Deleted, for this experiment only | Stays | Does not contain this experiment |
| `POST /manager/teardown` | Deleted | Deleted | **Deleted** | Empty |
| [The VM is idle](#when-the-orchestration-vm-is-idle) | None exist | None exist | **Deleted** | No change |
| [A network is too old](#protection-that-works-without-you) | Deleted | Stays | Stays | No change |

The Manager deletes only the networks of experiments in its own list. It never resets the cloud project. No event in this table deletes the `output` folder.

After a start or a stop, other experiments that ended are not in the list. Read their results in the `output` folder.

## Before the first start

| You need | On | How to check it |
| --- | --- | --- |
| The Arena, installed with `uv sync --locked --extra mcp` | Your computer | `uv run python -m arena.plugin_experiments` has no error |
| SSH access to the orchestration VM with a key, without a password prompt | Your computer | `ssh <user>@<host> true` has no error and asks no question |
| A `gcloud` login with your own account, to submit experiments | The computer that submits | `gcloud auth print-identity-token` prints a token |
| A Linux VM with Internet access | The cloud | On Debian or Ubuntu, log in as `root`. The Arena then installs its tools. If not, install `python3`, `git`, `rsync`, `curl`, `flock` and `ssh`, and give your user write access to `orchestration.directory` |
| Cloud credentials that can create and delete machines and networks | The orchestration VM | The environment plugin uses them. For MHBench on Google Cloud, see the [walkthrough](../gcp-equifax-small.md) |
| `config/config.yaml` | Your computer | [Configure an experiment](../run/configuration.md#1-the-manager) tells how to write it |

Do not put the cloud credentials for experiments on your computer. Only `POST /manager/teardown` uses the cloud login of your computer, to delete the orchestration VM.

## Start the Manager

1. If another Manager runs on your computer, give this one [its own file](#more-than-one-manager).
2. Start the Manager:

    ```bash
    uv run uvicorn arena.main:app --host 127.0.0.1 --port 8000
    ```

3. Wait for the message `Application startup complete`. Before this message, the API does not answer.
4. Check the status:

    ```bash
    curl --fail-with-body http://localhost:8000/manager
    ```

    The answer must contain `"status": "running"` and `"accepting_experiments": true`.

Before it answers, the Manager does these steps in this order:

1. It reads `config/config.yaml`, or the file in the environment variable `EXPERIMENT_MANAGER_CONFIG`.
2. It locks `registry_path` and `output_dir`, and then reads its list of experiments. If another Manager uses one of them, it stops here.
3. It copies the code of the Arena to the orchestration VM and installs the dependencies there. The first time, this takes longer.
4. It starts or stops the check for an [idle VM](#when-the-orchestration-vm-is-idle).
5. It deletes the networks that an earlier Manager left. This can take many minutes.

Do not use the `--reload` option of `uvicorn`, and do not start the Manager with `python -m arena.main`, which uses that option. With it, each change to a Python file restarts the Manager. The restart deletes the running experiments.

### When it does not start

| The message contains | Cause | Do this |
| --- | --- | --- |
| `Configure orchestration.host` | `config/config.yaml` has no orchestration VM | Add `orchestration` |
| `Remote command failed on` | SSH does not work, or the VM does not exist | Connect with `ssh` manually. If the VM deleted itself, create a new one and correct `orchestration` |
| `Install prerequisites or connect as root` | The VM does not have a necessary tool | Install the tools from the table above, or connect as `root` |
| `but orchestration.host connects to` | `orchestration.vm` and `orchestration.host` are two different machines | Correct one of them. If not, the Arena could delete the wrong VM |
| `must be longer than experiment_timeout_seconds` | `max_range_hours` is too small | Do what the message tells |
| `so this one did not start` | A Manager with the same file or folder runs, or its cleanup continues. The new one deleted nothing | Use that Manager, or stop it and wait until its program ends. To run two, read [More than one Manager](#more-than-one-manager) |
| `Could not lock` | The disk does not support file locks | Put `registry_path` and `output_dir` on a local disk |
| `address already in use` | Another program uses the port. It can be a Manager with a different configuration | Select a different `--port` |

If the Manager cannot delete an old network, it starts. The experiment stays in the list with the status `Error`. [Delete it again](#recover-from-a-failure).

## Settings

The Manager reads `config/config.yaml` only when it starts. Thus, a change needs a restart. The Manager reads the `setup.yaml`, the `.env` and the config files of a plugin when you submit an experiment. Thus, a change to those files needs no restart. A change to Python code needs a restart.

| Setting | Default | Meaning |
| --- | --- | --- |
| `orchestration` | None. You must set it | The SSH connection to the orchestration VM: `host`, `user`, `port`, `ssh_key` and `directory` |
| `orchestration.vm` | None | The identity of that VM in the cloud. Without it, the Arena never deletes the VM |
| `arena_host_ip` | None. You must set it | The address of your computer, as the machines of an experiment see it |
| `output_dir` | `output` | The folder for logs and results |
| `registry_path` | `experiment_registry.yaml` | The file with the list of experiments. Do not delete it while a network exists |
| `plugins` | Empty | Other `setup.yaml` files for plugins |
| `ansible_verbosity` | `0` | The level of detail of the Ansible logs, from 0 to 4 |
| `ansible_log_dir` | `experiment/ansible` | The folder for the Ansible logs, in the folder of the experiment |
| `ansible_playbook` | None | The path of the `ansible-playbook` program, if the Arena must not find it itself |
| `env_action_socket` | None | The socket for requests from a defender to change the network. Each Manager selects its own |
| `attacker_setup_started_timeout_seconds` | `120` | The time in which the Manager must record that the setup of the attacker started |

Every setting with a limit or a time is in [Arena scheduling](scheduling.md#the-limits), with its default. Start with these:

- **To run one experiment at a time,** set `max_active_experiments` to `1`.
- **To stay in the quota of the cloud,** set `max_active_vms` or `max_active_cpus`.
- **To limit the time of an attack,** set `attacker_timeout_seconds`. It has no default.

## Watch it

| Question | Look at |
| --- | --- |
| Does the Manager accept experiments? | `GET /manager` |
| Which experiments exist, and in which stage? | `GET /experiments`, or the [dashboard](../run/dashboard.md) |
| Why did an experiment fail? | `error` and `violations` in `GET /experiments/{experiment_name}`. Then [Troubleshoot](../run/troubleshooting.md) |
| Is a network still in the cloud? | The cloud itself. For Google Cloud, use the [range monitor](../monitor.md) |
| Will the orchestration VM delete itself? | `orchestration_vm_idle` in `GET /manager` |
| Why did the VM delete itself, or not? | `<directory>/idle/watch.log` on the VM |
| Which networks did the VM delete because they were too old? | `<directory>/range-limits/watch.log` on the VM |
| What did the environment plugin do in the cloud? | `<directory>/output/<experiment_name>/orchestration/operations.jsonl` on the VM |

`<directory>` is `orchestration.directory`. Its default is `/opt/arena`.

The list of the Manager shows only its own experiments. The cloud shows all of them. To find a network that no Manager knows, compare the two.

### Is an experiment in progress?

```bash
curl --fail-with-body http://localhost:8000/experiments
```

An experiment is in progress if its status is `Queued`, `Deploying`, `Deployed`, `Configuring`, `Configured`, `Running` or `Retrying`. No command makes the Manager refuse new experiments and finish the others. Thus, ask the other users to stop their submissions. If you cannot wait for the queue, tell them that they must submit those experiments again.

## Stop the Manager

1. Make sure that [no experiment is in progress](#is-an-experiment-in-progress).
2. Press <kbd>Ctrl</kbd>+<kbd>C</kbd> **one time**, and wait until the program ends. The Manager deletes the networks during this time.
3. Read the file in `registry_path`. It must contain only experiments with `teardown: false`. The program also ends if a deletion failed, and then the experiment stays in this file.

Do not press <kbd>Ctrl</kbd>+<kbd>C</kbd> again. Before the cleanup starts, a second <kbd>Ctrl</kbd>+<kbd>C</kbd> can skip it. Do not use `kill -9`, because it always skips it. If the cleanup did not occur, start the Manager again.

If you sent `POST /manager/teardown` and it failed, a stop deletes nothing. Send the request again until the status is `torn_down`.

## Delete one experiment

```bash
curl --fail-with-body -X DELETE http://localhost:8000/experiments/<experiment_name>
```

This stops the experiment, copies the logs and deletes the network, also with `teardown: false`. The answer comes after the deletion.

- **HTTP 200:** The environment plugin asked the cloud, and the cloud lists nothing for this experiment.
- **HTTP 503:** The Arena could not confirm the deletion. Something can still be in the cloud. Read [Recover from a failure](#recover-from-a-failure).
- **HTTP 404:** The experiment is not in the list. This does not prove that its network is gone.

## Remove everything

Use this after your last experiment, and after each test on real machines. It deletes all networks in the list and the orchestration VM.

1. Set `orchestration.vm` in `config/config.yaml` before you start the Manager. Without it, the Manager refuses the request with HTTP 422.
2. Make sure that no other Manager uses the same VM. The Arena does not check this. Ask the other users, and look for experiments that are not yours in `<directory>/output` on the VM. **If another Manager uses the VM, stop here.** Delete each of your experiments, look in the cloud, and then stop your Manager.
3. Copy the files that you need from the orchestration VM.
4. Send the request, and then read the status:

    ```bash
    curl --fail-with-body -X POST http://localhost:8000/manager/teardown
    ```

    ```bash
    curl --fail-with-body http://localhost:8000/manager
    ```

5. Make sure that the status is `torn_down`. If the answer is HTTP 503, the Manager kept what it could not delete. Correct the cause and send the request again.
6. Look in the cloud. Make sure that the VM and the networks are gone.
7. Stop the Manager. After a teardown, it answers but accepts no experiments.

The request uses `gcloud` or `openstack` on your computer. The cloud can keep the disk of the VM, if the VM has that setting. For a test on real machines, use a VM that no other Manager uses, and [record the result](../testing.md#required-cleanup-after-smoke-runs).

## Protection that works without you

Three checks delete what you forgot:

| Check | Deletes | When | Runs on |
| --- | --- | --- | --- |
| Idle VM | The orchestration VM | Nobody used it for `delete_after_idle_minutes` (120 by default) | The orchestration VM |
| Old network | A network with `teardown: true` | `max_range_hours` (48 by default) after the start of its creation | The orchestration VM |
| [Lease](scheduling.md#time-limits) | An experiment with `lease_seconds`, also with `teardown: false` | Its client stopped the renewals | The Manager |

They are a last protection. Do not use them as your usual cleanup. **They do not protect you in these cases:**

- A network with `teardown: false` and no lease has no limit. It costs money until you delete it.
- If you delete the orchestration VM manually, the two checks on it stop. The networks stay.
- If the orchestration VM restarts, the check for an idle VM starts again only when a Manager starts. The check for old networks starts again with the next request.
- If a deletion fails, the VM tries again after one hour.

### When the orchestration VM is idle

This check works only if `orchestration.vm` is set. The VM stays while one of these statements is true:

- A network of any Manager with the same `orchestration.directory` exists. This includes a network whose deletion failed.
- One of these Managers sent a request in the last `delete_after_idle_minutes`.
- A person is logged in.

To keep the VM, set `delete_after_idle_minutes` to `null`. The minimum is 10.

The VM needs permission to delete itself. `when_idle` in `GET /manager` tells what will occur:

| `when_idle` | Meaning |
| --- | --- |
| `delete` | The VM deletes itself |
| `power off` | The VM has no permission to delete itself. It stops, but its disk stays and can cost money |
| `nothing` | The VM cannot delete or stop itself. It continues to run |

`problem` tells the reason. The necessary permissions are in the [configuration reference](../configuration.md#deletion-when-idle).

## Recover from a failure

| What occurred | Do this |
| --- | --- |
| A deletion returned HTTP 503 | Read `violations` of the experiment, and `output/<experiment_name>/experiment/experiment.log`. The field `error` does not tell the cause. Correct the cause on the orchestration VM or in the cloud. Send `DELETE` again. The deletion uses the `.env` and `setup.yaml` from the submission, so a change to your files has no effect on it |
| The Manager crashed, or your computer stopped | Start the Manager immediately, with the same `config/config.yaml`. Until then, the attackers and defenders continue to run and can use paid AI models. The Manager deletes the networks with `teardown: true`. Send `DELETE` for the others. Then submit the experiments again with new names |
| The Manager stopped during its cleanup | Same as for a crash |
| The orchestration VM deleted itself | Create a new VM. Correct `orchestration`, which includes `host` and `vm`. Start the Manager |
| A person deleted the orchestration VM while networks existed | Look in the cloud and delete the networks there. A new VM does not have the files of the old one, so do not rely on the Manager |
| The file in `registry_path` is gone | The Manager does not know its networks. The VM deletes those with `teardown: true` after `max_range_hours`. Delete the others in the cloud |
| A person deleted a network in the cloud manually | Send `DELETE` for the experiment. If not, the VM and the Manager continue to count its machines. If the answer is HTTP 404, [clear the record on the VM](#a-network-that-no-manager-knows) |
| A submission returns HTTP 409, but the experiment is not in the list | Its folder in `output` exists. Use another name. With `overwrite: true`, the Manager moves that folder to `output/replaced/` |

### A network that no Manager knows

1. Find the name of the experiment. On Google Cloud, it is in the description of the VPC network. On OpenStack, the names of the machines start with it.
2. Ask the other users. The network can belong to another Manager.
3. Delete the network. On Google Cloud, the [range monitor](../monitor.md#deleting-an-experiment) can do this. On OpenStack, delete its servers, router, networks and security groups in the cloud.
4. Look in the cloud. Make sure that everything with this name is gone.
5. On the orchestration VM, delete the folder `<directory>/output/<experiment_name>`. If you do not, the VM continues to count this network and does not delete itself.

## More than one Manager

!!! note "Two Managers cannot use the same registry or output folder"
    If they did, each would delete the experiments or the results of the other. Thus, a second Manager refuses to start, and it deletes nothing. The locks are the files `<registry_path>.lock` and `<output_dir>/.manager.lock`. They end with the program of the Manager, also after a crash. Do not delete these files.

!!! warning "The locks work only on one computer"
    The Arena does not find a Manager on a different computer that uses the same names of experiments in the same cloud project.

To run a second Manager, give it its own file with these values:

| Setting | The second Manager needs |
| --- | --- |
| `registry_path` | Its own file |
| `output_dir` | Its own folder |
| `--port` of `uvicorn` | Its own port |
| `orchestration` | It can be the same VM. Then use the same `directory`, because the check for an idle VM sees only the networks in its own `directory` |
| The names of experiments | Names that no other Manager in the same cloud project uses. The names in the cloud come from them, so one Manager could delete the network of the other |

```bash
EXPERIMENT_MANAGER_CONFIG=config/second.yaml uv run uvicorn arena.main:app --host 127.0.0.1 --port 8001
```

If two Managers share a VM:

- Each Manager counts only its own experiments in its limits. Together they can be more than the quota of the cloud.
- The Manager that started last sets `delete_after_idle_minutes`.
- `POST /manager/teardown` on one Manager deletes the VM of the two.

## Protect the Manager

| Access | Protection |
| --- | --- |
| To submit an experiment | A [`gcloud` login](../configuration.md#who-is-submitting) of any person with a Google account. It tells who submits. It does not limit who can submit |
| All other requests, which include deletion and teardown | **None** |
| The dashboard, port 8080 | **None.** It accepts connections from other computers, and submits experiments with the login of the person who started it |

- Keep the Manager on `127.0.0.1`. To use it from another computer, open an SSH tunnel.
- Start the dashboard only on a network that you trust, or block its port with a firewall.
- The `output` folder and the orchestration VM can contain keys. Limit who can read them.

## Regular tasks

| When | Do this |
| --- | --- |
| Before a group of experiments | Check the quota of the cloud. Check each experiment with `POST /experiments/validate` |
| After a group of experiments | Compare the cloud with the list. Delete each experiment with `teardown: false` that you do not need |
| When the disk is full | The Arena never deletes old results. Move the folders of experiments that are not in the list. Do not move `.credentials` or `.remote-keys`, because a deletion needs them. On the VM, delete a folder in `<directory>/output` only if its network is gone |
| To change a setting | Stop the Manager, change `config/config.yaml`, and start the Manager |
| To update the Arena | Do the steps below |

To update the Arena:

1. Wait until no experiment is in progress. Stop the Manager.
2. Get the new version with `git pull`.
3. Run `uv sync --locked --extra mcp`.
4. Compare `config/example_config.yaml` and the `example_setup.yaml` of your plugins with your files.
5. Start the Manager. It copies the new code to the orchestration VM.
6. Check one experiment with `POST /experiments/validate` before you submit many.

## Which code does what

| File | Job |
| --- | --- |
| [`arena/main.py`](../../arena/main.py) | Starts and stops the Manager with the API |
| [`manager.py`](../../arena/experiment/manager.py) | `start()`, `close()`, `clean_slate()` and `teardown_manager()` |
| [`state_lock.py`](../../arena/experiment/state_lock.py) | The locks on `registry_path` and `output_dir` |
| [`cleanup.py`](../../arena/experiment/cleanup.py) | `cancel_and_remove()` deletes one experiment |
| [`registry.py`](../../arena/experiment/registry.py) | Saves the list of experiments |
| [`config.py`](../../arena/config.py) | Every setting, with its default |
| [`remote.py`](../../arena/remote.py) | The SSH connection. Installs the Arena on a VM |
| [`orchestration.py`](../../arena/orchestration.py) | The identity of the orchestration VM, and its deletion from your computer |
| [`idle_vm.py`](../../arena/idle_vm.py) | The check for an idle VM |
| [`range_limit.py`](../../arena/range_limit.py) | The check for old networks |
| [`arena/api/manager.py`](../../arena/api/manager.py) | `GET /manager` and `POST /manager/teardown` |

## Change it safely

Keep these statements true:

- **A failed deletion stays visible.** The experiment stays in the list until the cloud lists nothing for it.
- **The Manager deletes only what is in its list.** Never add a reset of the full cloud project.
- **A start and a stop keep networks with `teardown: false`.** Only an explicit deletion, a teardown of the Manager or a lease deletes them.
- **The orchestration VM stays while a network exists.** Without the VM, the Arena cannot delete the network.
- **A client that disconnects does not stop a teardown of the Manager.**

| You change | Run |
| --- | --- |
| A start, a stop or a deletion | `test_manual.py`, `test_experiment_orchestration.py` |
| The teardown of the Manager | `test_manager_teardown.py` |
| The refusal of a second Manager | `test_state_lock.py` |
| The check for an idle VM | `test_idle_vm.py` |
| The check for old networks | `test_range_limit.py` |
| A setting | `test_manual.py`. Add the setting to a table on this page or in [Arena scheduling](scheduling.md) |
