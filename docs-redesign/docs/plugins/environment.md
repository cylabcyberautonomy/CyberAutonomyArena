# Environment plugin contract

An environment plugin makes an experiment's network real. It owns provisioning, configuring, scoped access for the two agents, evidence collection, and resource cleanup. An environment is responsible for every host it creates, including hosts added while the defender is running.

Subclass `arena.environment.plugins.base.EnvironmentPlugin`, register a matching `config_type`, and define `ui_schema()`. The principal methods in the inspected repository snapshot are:

| Phase | Methods | Required behavior |
| --- | --- | --- |
| Admission | `resolve_spec()`, `capacity()` | Resolve the selected environment; estimate per VM CPU, RAM, and disk before admission. |
| Deployment | `provision()`, `configure()` | Create and configure the range; report environment lifecycle signals. |
| Handoff | `attacker_spec()`, `defender_spec()` | Supply agent facing objectives and identities without setup credentials. |
| Access | `attacker_setup_access()`, `defender_setup_access()`, `attacker_credential()`, `defender_credential()`, `defender_box()` | Create separate, scoped access for each actor. |
| Runtime | `program_ingress()` | Open the ports requested by the defender and no others. |
| Evidence and cleanup | `collect()`, `teardown()` | Collect host logs before teardown; reclaim all resources created for this run. |

`provision()`, `configure()`, `collect()`, `teardown()`, `capacity()`, and `program_ingress()` are asynchronous. The spec and access producers are synchronous in the inspected interface. Consult the base class before implementation for exact signatures and return types.

There are two related outputs for each participant. The agent facing specification tells the attacker its objective and foothold, or tells the defender its objective and host inventory. `SetupAccess` carries keys and routing needed to prepare and run the system. The broad management credential stays with orchestration and is never an agent input. The environment must ensure that the attacker credential reaches only the foothold and the defender credential reaches the hosts that defender may access.

Dynamic topology changes are optional. To support them, implement `add_host()`, `remove_host()`, or `rebuild_host()`, and report support through `supports_dynamic_topology()`. `add_host()` must record created hosts durably enough that `teardown()` reclaims them even after a partial failure. Keep unsupported operations explicitly unsupported; do not silently claim success.

The [testing guide](testing.md) covers signatures and registration. Test provisioning, access boundaries, evidence collection, and cleanup on the actual backend separately; conformance tests cannot establish those properties offline.
