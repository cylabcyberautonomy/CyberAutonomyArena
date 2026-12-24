# Operate the Arena

The Arena Manager is a service with effects beyond its own process. In the November 2026 code snapshot, startup calls `ExperimentManager.start()`, which runs a clean-slate procedure. That procedure stops matching local processes, asks attacker plugins to sweep stale state, asks environment plugins to reset their backends, and removes recorded experiments from the registry. Shutdown calls the same cleanup path. Check current code before relying on these exact behaviors.

This matters when multiple experiments or services share the same machine or cloud account. The old README's short instruction to start the service hides the scope of startup cleanup. Review the active backend, credentials, and any work you need to retain before launching or restarting a manager.

## Operational questions to answer before deployment

| Question | Where the older implementation answers it |
| --- | --- |
| What will a restart clean up? | `arena/experiment/cleanup.py`, `arena/experiment/manager.py` |
| How many runs can execute concurrently? | `max_concurrent_experiments` in `config/example_config.yaml` |
| Where are the registry and run outputs stored? | `arena/config.py`, `arena/experiment/registry.py`, `arena/experiment/results.py` |
| What happens on a failed attempt? | retry and teardown paths in `arena/experiment/cleanup.py` |
| Which services require access to cloud credentials? | the environment plugin and its backend configuration |

The final operator guide should include recovery procedures tested with the current manager, plus a documented way to distinguish a normal shutdown from a partial cleanup failure.
