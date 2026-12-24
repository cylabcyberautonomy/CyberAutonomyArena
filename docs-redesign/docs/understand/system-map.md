---
hide:
  - navigation
  - toc
---

# System map

The arena runs an attacker against a network, with an optional defender. All three are plugins. Pick a stage to light up
what is working, or select any box to see its code.

<div id="arena-map"><noscript>The diagram needs JavaScript.</noscript></div>

## The plugins

A plugin subclasses its role's base class and registers with a `config_type`. The arena calls only the base-class
methods, so swapping a plugin never changes the arena.

### Environments

Build the network, issue the keys and delete everything afterwards. They run on the orchestration VM.
[Write an environment](../plugins/environment.md)

<!-- plugins: environment -->

### Attackers

Run on the foothold, inside the network. [Write an attacker](../plugins/attacker.md)

<!-- plugins: attacker -->

### Defenders

Optional. Run on the defender box, and declare the box size and the ports that they need.
[Write a defender](../plugins/defender.md)

<!-- plugins: defender -->

## Each side gets its own key

The environment plugin issues these SSH keys while it configures the network. Each row shows which machines a key can log
in to. A leaked attacker or defender key therefore opens only what that side could already reach. The
[security model](security.md) has the details.

| SSH key | Attacker foothold | Defender box | Environment hosts | Who holds it |
| --- | --- | --- | --- | --- |
| Management | **Opens** | **Opens** | **Opens** | Environment plugin |
| Attacker | **Opens** | No | No | Attacker plugin |
| Defender | No | **Opens** | **Opens** | Defender plugin |

Each side also gets two kinds of information:

- **Run spec:** what the agent acts on, which is its objective and the hosts it is entitled to know about. It carries no
  keys. The types are `AttackerEnvSpec` and `DefenderEnvSpec`.
- **Setup access:** what the plugin needs to install itself, which is its key and the route through the bastion. The types
  are `AttackerSetupAccess` and `DefenderSetupAccess`.

## Where to start a change

| You want to | Start in | Know first |
| --- | --- | --- |
| Add an attacker or defender | [Your first plugin](../plugins/first-plugin.md) | The first line of the plugin class's docstring becomes its entry on this page |
| Support another cloud or range | [`arena/environment/plugins/`](../../arena/environment/plugins) | Implement `EnvironmentPlugin`. Nothing in the arena should need to change |
| Change the stage order or timing | [`execution.py`](../../arena/experiment/execution.py) | The defender must be ready before the attack starts |
| Change queueing or limits | [`manager.py`](../../arena/experiment/manager.py), [`gates.py`](../../arena/experiment/gates.py) | Limits are set in `config/config.yaml` |
| Change retries, logs or teardown | [`cleanup.py`](../../arena/experiment/cleanup.py) | Logs must be collected before the VMs are deleted |
| Change how configs are read | [`composition.py`](../../arena/composition.py), [`plugin_config.py`](../../arena/plugin_config.py) | Older direct submissions must keep working |
| Add an API endpoint or MCP tool | [`arena/api/`](../../arena/api), [`arena/mcp_server/`](../../arena/mcp_server) | MCP tools go through the HTTP API |
| Test without a cloud | [Testing](../plugins/testing.md) | The tests need no cloud account or keys |
