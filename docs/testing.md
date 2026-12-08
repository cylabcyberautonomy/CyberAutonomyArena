# Testing Arena changes

The test suite checks whether a code update breaks behavior Arena already promises.
It runs automatically on GitHub pushes and pull requests through
[Arena tests](../.github/workflows/tests.yml), on Python 3.11 and 3.13. You can also
run it manually from the repository's Actions tab once the workflow is on the default branch.
Results appear in the pull request's checks and in the Actions tab. A failing test
fails its CI job. Requiring those checks before merge is a separate repository setting.

The workflow uses the committed `uv.lock` and the
[documented uv GitHub Actions integration](https://docs.astral.sh/uv/guides/integration/github/).
It installs Arena's runtime dependencies and runs offline checks; it does not need
cloud credentials, plugin checkouts, or LLM API keys.

## What each test file checks

| Test file | Changes it helps check | Example failure it catches |
| --- | --- | --- |
| `scripts/tests/test_plugin_layout.py` | Adding or reorganizing plugin packages | A plugin lacks `plugin.py`, `config.py`, or `example_config.json`, or its example is not a JSON object |
| `scripts/tests/test_plugin_boundaries.py` | Plugin imports, registration access, and lifecycle calls | Framework code imports a concrete plugin or bypasses the remote lifecycle wrappers |
| `scripts/tests/test_experiment_orchestration.py` | Changes to submission, API routes, manager state, scheduling, execution, retries, and cleanup | An attacker starts before the defender is ready, deletion hides incomplete remote cleanup, submission loses credential snapshots, or provisioning failure loses a concurrency slot |
| `scripts/tests/test_remote_execution.py` | Worker protocol, artifact collection, and live-run verification | A worker loses runtime configuration or exports unredacted credentials |
| `scripts/tests/test_remote_recovery.py` | Failure, cancellation, persisted range ownership, and restart cleanup | Restart forgets a range whose teardown failed or repeats teardown of a completed range |
| `scripts/tests/test_repository_inputs.py` | Private configuration staging and redaction | A fresh clone loses private configuration or cleanup overwrites an original file |
| `scripts/tests/test_chain_smoke.py` | Deterministic chain validation and environment receipts | A live-run verifier accepts missing lateral movement or defender response |

The orchestration tests use the real Arena manager and lifecycle driver with fake
environment and actor implementations. For example, a fake defender announces
that it is ready, then the test checks that the real driver starts the attacker
after that announcement. If an edit to `execution.py` reverses that order, the test fails.

These tests check the experiment-running setup. They do not measure an attacker's
effectiveness or verify that a particular plugin installs and runs correctly on a VM.

## When to change or add a test

- **Adding a plugin:** the existing plugin checks discover plugin packages on every run.
  Add plugin-specific tests for its configuration translation, validation, and other
  behavior that can run without remote services. Name the file `test_<plugin>.py`
  under `scripts/tests/`; CI discovers it automatically. The shared orchestration tests
  usually stay unchanged.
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

## Running locally

Run the same dependency installation and test commands as CI from the repository root:

```sh
uv sync --locked --no-dev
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
