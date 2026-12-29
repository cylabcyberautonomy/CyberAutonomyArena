# Upstream configuration audit

Rechecked on December 23, 2026, against public GitHub source (111/111 pinned files). The audit covers all
16 plugin packages, including the shared Perry and Incalmo integrations. Canary
is implemented locally. `llm_soc_box` reuses the `llm_soc` settings.

The [source manifest](../scripts/tests/fixtures/upstream/sources.json) records
full commits, source paths, and SHA-256 digests. These are configuration and
source checks. No cloud resources, SSH sessions, model calls, or upstream
installation processes were started.

## Sources and configuration ownership

| Plugin packages | Audited upstream contract | Configuration handling |
| --- | --- | --- |
| `artex` | [ARTEX HTTP handlers and DTOs](https://github.com/BaaRai/ARTEX/tree/5f949de9b40e45f94ffe18f9e902c74b89614d58/server), native Compose stack and activity capture | Pinned source built on the attacker VM; provider profile and explicit target scope configured through the native API. Full activities and task states are exported. Live deployment validation is still pending. |
| `deception`, `llm_soc`, `prompt_injection` | [Perry Config](https://github.com/cylabcyberautonomy/Perry/blob/0ba7a528f74e329df714190d2bd5c720bbb398e2/config/config.py), [native example](https://github.com/cylabcyberautonomy/Perry/blob/0ba7a528f74e329df714190d2bd5c720bbb398e2/config/config_example.json) | Complete native `config/config.json`; provider variables from `.env.example` and the model registry |
| `incalmo_llm`, `incalmo_strategy` | [Incalmo AttackerConfig](https://github.com/cylabcyberautonomy/Incalmo/blob/8cd02e0e94889461bd04924c1db5b79cf7dc256c/config/attacker_config.py) and its two example files | Complete native `config/config.json`; Arena replaces run identity and C2 coordinates and merges per-experiment strategy options |
| `mhbench` | [MHBench Config](https://github.com/cylabcyberautonomy/MHBench/blob/a7e4cd0361cc1fc357277be4683d6846ec827931/config/config.py), [native example](https://github.com/cylabcyberautonomy/MHBench/blob/a7e4cd0361cc1fc357277be4683d6846ec827931/config/example_config.yaml), and `pyproject.toml` | Complete native `config/config.yaml`; backend is a native setting, with credentials supplied through native paths or ADC/environment |
| `cairn` | [Cairn dispatcher config](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/dispatcher/config.py), local example, and worker adapters | Arena generates `dispatch.yaml`; model/endpoint/key environment names depend on the selected worker |
| `cai` | [CAI config](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/config.py), `.env.example`, red-team agent, and SDK exports | Arena generates runner input and calls the SDK; no static native repository config is required |
| `terminus` | [Harbor Terminus 2](https://github.com/harbor-framework/harbor/blob/5d8c458690f8956f06169f5c0e86c1e21fe72119/src/harbor/agents/terminus_2/terminus_2.py), environment base, and context models | Arena constructs the agent and local environment; no static repository config is required |
| `openshell` | [OpenShell v0.1.11 CLI](https://github.com/ai-openshell/openshell/blob/2b03ec2d43c574ebe8df85426ddb7ceb98fc50c2/crates/openshell-cli/src/main.rs), provider profiles, example policy, and installer | Arena generates provider/sandbox arguments and optional policy YAML; installer manages the local gateway |
| `sliver` | [Sliver installer](https://github.com/BishopFox/sliver/blob/83aeb61bf15d95539e888f5bd0909fb8767789e9/docs/sliver-docs/public/install) and operator config implementation | Server generates the operator config; the runner consumes its path, rather than a hand-authored certificate/config example |
| `velociraptor` | [Velociraptor build instructions](https://github.com/Velocidex/velociraptor/blob/2dc35108aaf353532884cc398423b53d30594d26/README.md), Makefile, magefile, and `go.mod` | CLI generates server/client/API configs during setup; setup supplies an explicit source build recipe |
| `vigil` | [Vigil SOC](https://github.com/Vigil-SOC/vigil/tree/70bc149488a1b6c9189ad177f2693bc3b4a848b7): `env.example`, start scripts, API routers | Arena writes Vigil's `.env` from its example and configures the rest over its API; `OPENROUTER_API_KEY` comes from the plugin's `.env` |
| `canary` | Arena's local implementation | Arena generates runtime configuration; an empty `.env` is valid |

## Complete file selection

Each plugin now ships one complete `example_config.json`, `example_setup.yaml`, and
`.example.env`. Variants include the full upstream object and integration settings.
There are no repository-default plus experiment-delta example pairs. A role selects
any JSON/YAML path with `experiment_config`; relative paths resolve from the experiment
YAML. Only that config is loaded, and accepted submissions snapshot its contents.
Setup uses `commit` for the exact upstream Git SHA; old `revision` inputs remain readable.

The GCP variant resolves the actual project from `GOOGLE_CLOUD_PROJECT` through Hydra.
It uses ADC, standard SSH paths, and native image-name mapping rather than invented
project IDs or account-specific image names. Secret values in `.example.env` remain
empty or commented. Fill them with issued credentials; the examples contain no fake
API keys. Optional nulls disable unused integrations or select generated defaults.

## Corrections made

- Replaced Perry's `__complete_upstream_config_required__` object with actual
  schema-valid native defaults. Optional unused integrations are null and
  credentials are empty. Its legacy `openstack_config` block is still required
  by the upstream schema; Arena's remote orchestrator handles GCP actions without
  giving the defender a cloud credential.
- Expanded MHBench defaults to include compilation, registry, playbooks,
  management, OpenStack, and GCP sections. `gcp.credentials_file: null` selects
  ADC. The selected cloud account and SSH key must exist for the deployment.
- Replaced Incalmo's `arena-generated` placeholders with legitimate upstream
  example values. Its example model names are registered in the pinned source.
- Completed provider variable examples, including LiteLLM and TypeSafe for
  Incalmo. Variables are alternatives; every provider does not need a key.
  CAI's optional private-range fetch setting is documented explicitly.
- Fixed automatic Python installation for a `pyproject.toml` without a lockfile.
  MHBench has no committed `uv.lock`; GCP runs now install its `gcp` extra.
  Changing required extras also invalidates the installation cache.
- Corrected Cairn's Codex variables to `CODEX_MODEL` and `CODEX_BASE_URL`, selected
  credentials by worker, and added the selected Codex CLI installation. Its
  source checkout is pinned and supports checking out a commit rather than a branch.
- Pinned CAI and Harbor installations to the audited Git commits, and OpenShell's
  installer and package release to the audited v0.1.11 source. The custom OpenShell
  policy now includes upstream's system read paths.
- All setup examples identify their repository, including generated-config plugins.
  Installers read repository/commit metadata from setup; the local linter checks
  repository links in both setup files and examples. Sliver's installer source is
  pinned too, while that upstream installer still selects the latest server release.
- Supplied Velociraptor's GUI/build commands and copied `make auto`'s
  `output/velociraptor` binary to the adapter's expected `bin/velociraptor` path.
  The source's `go.mod` requires Go 1.27.2, despite the older minimum in its README;
  the recipe enables Go's automatic toolchain selection. This build was not run.
- Confirmed the pinned Equifax Small instrumented topology includes separate
  attacker and defender hosts. Removed the preset's misleading `RestoreServer`
  budget: Perry's reactive strategy counts and throttles restores without that cap.

## Regression coverage and limits

The offline suite checks every plugin's file contract and dotenv input. Static
native examples are validated against JSON Schema snapshots exported from the
inspected upstream Pydantic models. Required nested fields, types, and enums are
checked; arbitrary Python validators and real credentials are outside those snapshots.
The concrete GCP preset is also composed with copies of the shipped examples,
and all three resulting native configurations are validated.

Cairn's generated dispatch document is checked for both supported worker types.
Installer tests cover locked/unlocked Python projects, GCP extras, and cache
invalidation. Source hashes can be checked again with:

```sh
uv run python scripts/check_upstream_sources.py
```

These checks do not prove that a fresh VM can install every upstream or that a
live experiment succeeds. In particular, cloud images, IAM, quota, SSH keys,
provider authorization, and reactive actions require live verification. Sliver's
server release and Python client dependencies still select rolling releases;
Cairn's Claude CLI and general package-manager/bootstrap dependencies are also
not fully locked. The audit does not certify reproducibility of those installers.
No deployment or PR was performed as part of this audit.
