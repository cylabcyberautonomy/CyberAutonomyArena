# Build an Arena plugin

An experiment selects an environment and an attacker, and may select a defender. A plugin is the adapter between the Arena's experiment lifecycle and one implementation of one of those systems. The Arena decides *when* to provision, arm, start, stop, collect, and tear down; a plugin decides *how* its system performs its part.

| You want to… | Start with | Your implementation owns |
| --- | --- | --- |
| Run a new attacking agent | [Attacker contract](attacker.md) | Foothold setup, launch, shutdown, and its own logs |
| Run a new defense | [Defender contract](defender.md) | Arming, reactive loop, ingress needs, and its own logs |
| Deploy a different range | [Environment contract](environment.md) | Machines, identities, scoped access, evidence collection, and teardown |

Read the [System map](../understand/system-map.md) to see where each plugin runs. Then [trace the diagnostic defender](first-plugin.md) to see a real implementation before attempting a live range.

## One boundary, three implementations

The environment plugin creates the deployment and supplies an agent facing specification and setup access separately to the attacker and defender. The specifications contain objectives and inventory; setup access contains scoped credentials and routing information. Attackers and defenders should consume these neutral inputs instead of parsing a particular environment backend's topology. An environment can additionally implement requests to add, remove, or rebuild hosts; those operations are optional and must be reported as unsupported if unavailable.

All three plugin base classes register subclasses by `config_type`. A package under its corresponding `arena/<type>/plugins/` directory is imported during discovery. The class must also expose `ui_schema()` so the dashboard can construct its form. See [Testing](testing.md) before using the plugin in an experiment.

!!! note "Version boundary"
    The method details in this section were checked against the saved repository snapshot dated November 2026. Confirm signatures and the test suite against the branch you will publish; the published site lists plugins that are absent from that snapshot.
