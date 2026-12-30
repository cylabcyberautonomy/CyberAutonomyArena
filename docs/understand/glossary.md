# Glossary

These terms are used consistently across the documentation. Names of code fields appear in `monospace` when they differ from the prose term.

| Term | Meaning |
| --- | --- |
| **Arena Manager** | Application on your computer that accepts and schedules runs, drives their stages, keeps the registry and enforces limits. |
| **Experiment specification** | Submitted selection and configuration of environment, attacker and optional defender. Usually a YAML file that names a config file for each plugin. |
| **Experiment run** | One execution of a specification, with its own status, timestamps, logs and output directory. |
| **Attempt** | One try at completing a run. A failed attempt may be retried from the beginning. |
| **Environment** | The provisioned network and machines used for an experiment. |
| **Environment plugin** | Adapter that provisions, configures, grants scoped access to, collects from and tears down an environment. |
| **Attacker plugin** | Adapter that prepares and starts an attacking system. |
| **Defender plugin** | Adapter that arms and starts a defending system. |
| **Attacker foothold** | Machine or execution context where the attacker begins. It is not a credential for every host in the environment. |
| **Defender box** | Machine of the defender's own, built at the size that the defender plugin declares. It exists only in a defended run. |
| **Scoped credential** | Key issued to one side that opens only that side's machines. |
| **Run specification** | Agent-facing description produced by the environment for an attacker or defender. Distinct from the overall experiment specification. |
| **`SetupAccess`** | Setup-time host and connection information issued by the environment for a plugin, including its scoped credential where needed. |
| **Raw artifact** | Log, telemetry file or other unprocessed record produced during the run. |
| **Runtime result** | Arena record of execution state and timing, in `experiment_result.json`. It is distinct from a scored outcome. |
| **Certified** | The run kept every guarantee that the Arena checks. Only a certified run can be `Finished` or `TimedOut`. |
| **Violation** | A broken guarantee, recorded in the runtime result. |
| **Goal outcome** | A study-specific assessment based on authoritative evidence and an explicit scoring rule. |
| **Readiness** | Reported when a plugin's `setup()` returns. The attack starts only after both sides are ready and the defender is running. |
| **Orchestration VM** | Linux VM that you provide, where the environment plugin runs. It serves many runs and outlives them, but can be set to delete itself when idle. |

Avoid alternate names for credentials that imply unrestricted reach. Distinguish an experiment's submitted configuration, its running instance, its logs, its runtime result and its scored outcome; they answer different questions.
