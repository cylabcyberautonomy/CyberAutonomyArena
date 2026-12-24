# Glossary

These terms are used consistently across the documentation. Names of code fields appear in `monospace` when they differ from the prose term.

| Term | Meaning |
| --- | --- |
| **Arena Manager** | Application component that accepts and schedules runs, maintains registry state and enforces concurrency limits. |
| **Experiment specification** | Submitted selection and configuration of environment, attacker and optional defender. The code calls its validation model `ExperimentSpecs`. |
| **Experiment run** | One execution of a specification, with its own status, timestamps, logs and output directory. |
| **Environment** | The provisioned network and machines used for an experiment. |
| **Environment plugin** | Adapter that provisions, configures, grants scoped access to, collects from and tears down an environment. |
| **Attacker plugin** | Adapter that prepares and starts an attacking system. |
| **Defender plugin** | Adapter that arms and starts a defending system. |
| **Attacker foothold** | Machine or execution context where the attacker begins. It is not a credential for every host in the environment. |
| **Defender box** | Machine assigned to a defender in environments that support defended runs. |
| **Scoped credential** | Credential with a specified holder and target set; the effective scope must be enforced by the backend. |
| **Run specification** | Agent facing description produced by the environment for an attacker or defender. Distinct from the overall experiment specification. |
| **`SetupAccess`** | Setup time host and connection information issued by the environment for a plugin, including its scoped credential where needed. |
| **Raw artifact** | Log, telemetry file or other unprocessed record produced during the run. |
| **Runtime result** | Arena record of execution state and timing, such as `experiment_result.json`. It is distinct from a scored outcome. |
| **Goal outcome** | A study specific assessment based on authoritative evidence and an explicit scoring rule. |
| **Readiness** | Plugin signal that setup has completed sufficiently for the next stage. For a defender, readiness gates attacker start. |
| **Orchestration VM / worker** | Execution host that invokes environment setup and plugin work on behalf of the Arena. Deployment naming may vary; use the [System map](system-map.md) for the concrete deployment. |

Avoid alternate names for credentials that imply unrestricted reach. Distinguish an experiment's submitted configuration, its running instance, its logs, its runtime result and its scored outcome; they answer different questions.
