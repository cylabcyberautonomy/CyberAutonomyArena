# Testing Arena changes

The test suite checks whether a code update breaks behavior Arena already promises.
It runs automatically on GitHub pushes and pull requests through
[Arena tests](../.github/workflows/tests.yml), on Python 3.11 and 3.13. You can also
run it manually from the repository's Actions tab once the workflow is on the default branch.
Results appear in the pull request's checks and in the Actions tab. A failing test
fails its CI job. Requiring those checks before merge is a separate repository setting.

The workflow uses the committed `uv.lock` and the
[documented uv GitHub Actions integration](https://docs.astral.sh/uv/guides/integration/github/).
It installs Arena's runtime and test dependencies and runs offline checks; it does not need
cloud credentials, plugin checkouts, or LLM API keys.

## What each test file checks

| Test file | Changes it helps check | Example failure it catches |
| --- | --- | --- |
| `scripts/tests/test_plugin_layout.py` | Adding or reorganizing plugin packages | A plugin lacks `plugin.py`, `config.py`, `example_config.json`, `example_setup.yaml`, or `.example.env`, or a complete config omits a required runtime field |
| `scripts/tests/test_setup_files.py` | Plugin setup, repository links, required inputs, snapshots, and VM transport | A setup/example omits its repository, an installer ignores the configured source, a fresh clone lacks config/`.env`, or private sources enter the shared bundle |
| `scripts/tests/test_upstream_configs.py` | Audited native examples, provider variables, and installation inputs | A required upstream field disappears, a nested value has the wrong type, the concrete GCP preset breaks a native schema, or MHBench omits its GCP dependencies |
| `scripts/tests/test_experiment_config.py` | Repository defaults, experiment overrides, and workspace isolation | Nested defaults disappear, list overrides append unexpectedly, native model changes are ignored, or one run modifies another run's config |
| `scripts/tests/test_hydra_composition.py` | Hydra composition, concurrent requests, offline validation, and queued snapshots | The concrete GCP preset changes the wrong native file, leaks a credential, starts a worker during validation, or shares overrides between requests |
| `scripts/tests/test_batch_submission.py` | Named plugin files, precedence, batch queueing, snapshots, and rollback | File selection leaks between runs, an invalid member partially queues a batch, a failed write leaves entries behind, or the active-experiment limit is ignored |
| `scripts/tests/test_lifecycle_hooks.py` | Adding a plugin, or renaming or changing a base-class hook | A plugin keeps its install step in a method the arena no longer calls, a defender does not implement `setup()`, or the base class gains a default that reports it ready without arming, or a hook takes its arguments in a different order from the base |
| `scripts/tests/test_submission_errors.py` | Changing plugin base classes, submission models or the experiment endpoints | The submitter gets a generic server error, or errors about a format they did not use, instead of what is wrong and how to fix it |
| `scripts/tests/test_system_map.py` | Adding or renaming a plugin, or changing the system map | A plugin is missing from the published map, or has no description |
| `scripts/tests/test_docs_site.py` | Changing the plugin contract or the documentation | The plugin in the tutorial no longer runs, a method that plugins write has no description, a link from the docs to the code is broken, or the old address of a moved page stops working |
| `scripts/tests/test_manual.py` | Changing the plugin contract, a limit, an error message, or the manual | An example plugin in the manual no longer completes a valid experiment, a new limit is missing from the scheduling page, or the manual names a function or message that does not exist |
| `scripts/tests/test_plugin_cleanup_rules.py` | Adding or changing any plugin, or a base-class hook | A plugin hides an error, a `pkill -f` or `pgrep -f` command matches its own shell, or the arena offers a hook it never calls |
| `scripts/tests/test_plugin_review_rules.py` | Adding a plugin, a client, a download, or a framework module | A download runs without a checksum, a plugin starts its outcome at `False`, a client submits experiments without a lease, or no test reaches a new module |
| `scripts/tests/test_leases.py` | Changing submission, deletion, or restart | An experiment outlives the client that abandoned it, or an ended lease tears a range down twice |
| `scripts/tests/test_tooling.py` | Changing the checked-download commands | A changed file is installed anyway |
| `scripts/tests/test_lifecycle_enforcement.py` | Changing the plugin contract, the VM worker, or MHBench's checks | A plugin without a required step loads, a killed defender is reported as running, a key that opens another side's machine is accepted, or a range is called torn down while the cloud still lists it |
| `scripts/tests/test_plugin_boundaries.py` | Plugin imports, registration access, and lifecycle calls | Framework code imports a concrete plugin or bypasses the remote lifecycle wrappers |
| `scripts/tests/test_experiment_orchestration.py` | Changes to submission, API routes, manager state, scheduling, execution, retries, and cleanup | An attacker starts before the defender is ready, deletion leaves a task running or hides incomplete remote cleanup, submission loses credential snapshots, or provisioning failure loses a concurrency slot |
| `scripts/tests/test_remote_execution.py` | Worker protocol, artifact collection, and live-run verification | A worker loses runtime configuration or exports unredacted credentials |
| `scripts/tests/test_remote_recovery.py` | Failure, cancellation, persisted range ownership, and restart cleanup | Restart forgets a range whose teardown failed or repeats teardown of a completed range |
| `scripts/tests/test_repository_inputs.py` | Private configuration staging and redaction | A fresh clone loses private configuration or cleanup overwrites an original file |
| `scripts/tests/test_chain_smoke.py` | Deterministic chain validation and environment receipts | A live-run verifier accepts missing lateral movement or defender response |
| `scripts/tests/test_remind_to_merge.py` | Reminders on approved pull requests | An unapproved pull request gets a reminder, or one is reminded every day |
| `scripts/tests/test_legacy_config.py` | Older arena config files | A deployed config stops loading, a legacy value is dropped or overrides a current one, or a typo is silently accepted |
| `scripts/tests/test_submitter.py` | Who submitted an experiment | A submission is accepted without a genuine gcloud login, or a client does not send it safely |
| `scripts/tests/test_range_names.py` | Opaque Google Cloud range names | An experiment name reaches a VM, teardown misses a range or deletes another's VM, or a secret reaches a VPC description |
| `scripts/tests/test_monitor.py` | The Google Cloud range monitor | A VM lands in the wrong run, a failed VPC delete counts as an ended run, a page of results is skipped, a cost is wrong or hides what it leaves out, a kill deletes something else or can be asked for by another site, or a cloud error does not reach the page |
| `scripts/tests/test_model_access.py` | Every AI attacker's model servers against the egress list | An attacker starts without access to its model, or an error names the wrong addresses |
| `scripts/tests/test_runtime_egress.py` | GCP runtime egress policy, firewall planning, and sealing | An unlisted destination becomes reachable, an exception reopens the management subnet, or a failed seal lets the attacker start |
| `scripts/tests/test_defender_box_request.py` | The boxes attackers and defenders declare | A plugin gets a box of the wrong size or gives none, a shared topology is edited, or teardown misses the box |
| `scripts/tests/test_environment_config.py` | Explicit environment config options and parallel orchestration on one installed checkout | An environment omits its config-path contract, a lifecycle command falls back to a shared config, or one worker blocks or overwrites another worker's inputs |

The orchestration tests use the real Arena manager and lifecycle driver with fake
environment and actor implementations. For example, a fake defender announces
that it is ready, then the test checks that the real driver starts the attacker
after that announcement. If an edit to `execution.py` reverses that order, the test fails.

The setup-file tests discover every plugin, check separated metadata/native examples, and check explicit required-file contracts. For each repository
integration they clone a local Git fixture with gitignored config and `.env` files,
then use an installer that fails unless those files already exist. They also check
missing/invalid inputs, private file permissions, cached preparation, and selected
plugin transport. No upstream repository or cloud access is used.

These tests check the experiment-running setup. They do not measure an attacker's
effectiveness or verify that a particular plugin installs and runs correctly on a VM.

The environment config linter requires `Settings.config_argument` and
`Settings.runtime_config_path()` for each environment plugin. This checks the adapter
contract; it does not inspect an installed upstream CLI. The MHBench concurrency test
uses two real Arena worker and CLI subprocesses with a local upstream fixture. Both
must reach a barrier concurrently, receive separate configs/credentials/keys, and
reuse one installation without changing its native config or `.env`.

MCP matrix planning and protocol tests live in `scripts/tests/test_mcp_interface.py`.
CI installs the MCP extra so these checks run alongside the orchestration suite.

## What the review rules cannot see

`test_plugin_review_rules.py` reads source text. Exceptions are listed at its top, each with a reason, and an exception
that nothing needs any more fails the test. A reviewer still has to check:

- downloads made by an upstream installer that a plugin runs from a pinned commit (Sliver, OpenShell), by `pip`, `npm`
  or `apt`, or by Python code that writes an HTTP response to a file;
- that a pinned checksum came from the publisher;
- an outcome stored under another name, or a reward computed from something other than collected evidence;
- that a client renews its lease only while it still needs the experiment. A renewal loop that outlives its purpose
  defeats the lease;
- whether the tests that import a module also check its behavior. The module rule follows imports from the tests, and
  leaves out plugin packages, which have their own checks.

## When to change or add a test

Put a guarantee in the code first, so that breaking it is impossible or stops the run. A test then only shows that
the code does so. Rely on a test or workflow alone only for what the code cannot enforce.

- **Adding a plugin:** the existing plugin checks discover plugin packages on every run.
  Add plugin-specific tests for its configuration translation, validation, and other
  behavior that can run without remote services. Name the file `test_<plugin>.py`
  under `scripts/tests/`; CI discovers it automatically. The shared orchestration tests
  usually stay unchanged.
  `test_lifecycle_hooks.py` also fails if the arena can never reach one of the plugin's methods.
  It cannot tell whether `setup()` really waits until the plugin is armed. Add a test that
  makes installation or arming fail and checks that `setup()` raises.
- **Changing how experiments run:** add or extend an orchestration test for the behavior
  you are changing. For example, a new retry rule needs a test showing when a retry
  should happen and when it should not.
- **Fixing a bug:** add a test that reproduces the bug, check that it fails, then make
  the fix and check that it passes.
- **Intentionally changing a shared contract:** update the relevant tests and docs
  together. A failure after an ordinary refactor should prompt investigation of the code,
  rather than changing the expected result just to make CI pass.

Keep cloud, SSH, and LLM calls out of this offline suite. Verify installation, routing,
credentials, and real remote behavior with a separate live range run before relying
on a new integration.

## Merge reminders

[Merge reminders](../.github/workflows/merge-reminders.yml) runs on weekdays and comments on pull requests that were
approved at least a day ago and are still open, then again every three days. It mentions the author, or the approvers
when the author cannot merge, and names conflicts, failing checks and commits made after the approval. It never
merges. Converting a pull request to a draft stops its reminders. To preview the comments without posting them:

```sh
python3 scripts/remind_to_merge.py --repository cylabcyberautonomy/CyberAutonomyArena
```

## Running locally

Run the same dependency installation and test commands as CI from the repository root:

```sh
uv sync --locked --extra mcp
uv run --no-sync python -m arena.plugin_experiments
uv run --no-sync python -m unittest discover -s scripts/tests -v
```

Run only the experiment orchestration tests:

```sh
uv run python -m unittest discover -s scripts/tests -p 'test_experiment_orchestration.py' -v
```

Run the source-only plugin checks without installing dependencies:

```sh
python3 -m unittest discover -s scripts/tests -p 'test_plugin_*.py' -v
```

To re-read and hash-check the pinned public GitHub sources (network access, no
installation or upstream execution):

```sh
uv run python scripts/check_upstream_sources.py
```

The [audit manifest](../scripts/tests/fixtures/upstream/sources.json) records every
checked source path and digest. JSON Schema snapshots capture required fields,
nested types, defaults, and enums from the inspected upstream Pydantic models.
They do not encode arbitrary Python validators, authentication, or remote behavior.
When changing an upstream commit, inspect its schema and adapter APIs, regenerate
the schema snapshot from that reviewed model, update source hashes and examples,
then run the offline suite and source check. Ordinary CI never fetches upstream code.


## Required cleanup after smoke runs

Every live smoke run must finish with **manager teardown**, including failed,
timed-out, and cancelled runs. Experiment teardown alone leaves the orchestration
VM running. Do not report a smoke run as fully cleaned up until both the range and
its orchestration VM have been verified absent.

1. Use a dedicated smoke manager and orchestration VM. Configure its cloud identity
   in `orchestration.vm`; do not point a smoke manager at a shared orchestrator.
2. Give each experiment a unique name, set `teardown: true`, bound its runtime, and
   disable retries unless the check specifically exercises them.
3. Save local results, validation responses, and relevant logs before manager teardown.
4. Call `POST /manager/teardown` after the run, even when it failed or was cancelled.
   This stops new submissions, cleans every tracked experiment (including retained
   ranges), and then deletes the configured orchestration VM.
5. Check `GET /manager` for `status: torn_down` and `accepting_experiments: false`.
   Also query the cloud to verify no VM or experiment network belonging to this smoke
   run remains. Record the resource check in the smoke report.

```sh
curl --fail-with-body -X POST http://localhost:8000/manager/teardown
curl --fail-with-body http://localhost:8000/manager
```

If experiment cleanup fails, manager teardown preserves the orchestrator for recovery
and returns an error. Resolve the failure and retry the same endpoint. A failed cloud
lookup or deletion is also an error, not evidence that the VM was removed. Log any
remaining resource IDs and cleanup failure; the smoke check remains incomplete until
cleanup succeeds. Manager teardown never invokes a project-wide cloud reset.

Stopping the API process normally still preserves the orchestrator. It deletes itself later
when idle, but that is a safety net and not a verified cleanup. Use the explicit
manager teardown operation before stopping the API process for a smoke run. The API
remains available to return teardown status, but rejects new experiments after manager
teardown begins. Restarting the API is not part of the smoke cleanup procedure.
