# Get started

There are two ways to start, depending on what you want to do.

- **Write or change a plugin.** You only need the first step below. The tests need no cloud account, no virtual machine
  and no LLM key.
- **Run a real experiment.** You need every step, a cloud that MHBench can deploy to (Google Cloud or OpenStack), and a
  Linux virtual machine to use as the orchestration VM.

## 1. Install the arena

You need Git, Python 3.11 or later, and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/cylabcyberautonomy/CyberAutonomyArena.git
cd CyberAutonomyArena
uv sync --locked --extra mcp
```

Check the installation by running the tests:

```bash
uv run --no-sync python -m unittest discover -s scripts/tests
```

If you came to write a plugin, continue with [your first plugin](first-plugin.md).

## 2. Connect the arena to your orchestration VM

The arena runs on your computer. It uses SSH to reach the orchestration VM, which builds the networks.

```bash
cp config/example_config.yaml config/config.yaml
```

In `config/config.yaml`, set:

- `orchestration`: the address, user, SSH key and folder to use on the VM
- `arena_host_ip`: your computer's address, as the machines in an experiment see it

Connect to the VM once with `ssh` first, because the arena only accepts hosts that your computer already knows.

## 3. Prepare the plugins you want to use

Each plugin reads two private files from its own folder. Git ignores both.

- `setup.yaml` says which repository and commit to install
- `.env` holds API keys and passwords

For the MHBench environment, for example:

```bash
cd arena/environment/plugins/mhbench
cp example_setup.yaml setup.yaml
cp .example.env .env
```

Fill in the values that `.env` asks for, then do the same for your attacker and defender. The
[configuration guide](configuration.md) explains every file.

## 4. Describe and check an experiment

An experiment is a YAML file that names the plugins and the configuration of each one. Start from
[the Google Cloud example](gcp-equifax-small.md), and check it before you run it:

```bash
uv run python -m arena.composition --arena-config config/config.yaml --config config/experiments/gcp_equifax_small_reactive.yaml
```

This command only reads files. It connects to nothing and starts nothing. If something is missing, it tells you what.

## 5. Start the arena and submit

```bash
uv run uvicorn arena.main:app --host 127.0.0.1 --port 8000
```

!!! warning "Starting the arena cleans up"
    If an earlier run was interrupted, the arena deletes its machines when it starts.

Leave it running. The arena only accepts experiments from someone who is logged in with `gcloud`; see
[who is submitting](configuration.md#who-is-submitting). Submit from either of these:

- the [dashboard](dashboard.md), a web page
- the [MCP server](mcp.md), which lets an AI assistant submit and follow experiments

A submitted experiment creates cloud machines that cost money. The [lifecycle](lifecycle.md) describes what happens
next, and [results](results.md) says where to find the output.
