# Test a plugin

Plugin tests answer different questions. Passing the fast contract suite is the first gate; a live experiment is the evidence that deployment, access, readiness, action handling, and cleanup work on a real backend.

| Check | What it can establish | What it cannot establish |
| --- | --- | --- |
| `test_plugin_conformance.py` | Registration, UI schema, lifecycle signatures, declared runner keys, and basic config hygiene | Remote installation, actual readiness, useful results |
| `test_arena_contract.py` | Compatibility across the Arena's experiment and plugin interfaces | Backend operation on live machines |
| Credential boundary tests | Assertions about the access objects and credentials passed between plugins | Comprehensive proof of isolation |
| One live experiment | Provisioning, running, observing, and collecting from a selected deployment | Reliability across every topology or cloud |
| Failure injection | Cleanup and artifact behavior when a stage fails or times out | General correctness outside tested cases |

Run the offline checks from the repository root after installing its development dependencies:

```sh
pytest -q scripts/tests/
```

If you add a new attacker or defender type, update the expected runner key table in `test_plugin_conformance.py`. Check that `REQUIRED_CONFIG_KEYS` matches every key the runner actually reads, and that `example_prepared()` permits offline `build_config()` validation when setup normally obtains remote state.

For the live check, record the selected experiment specification and the particular plugin version. Verify that setup reports ready only after real prerequisites are satisfied; inspect the runner's logs, environment logs, and the collected result; then verify teardown also removes dynamic hosts. Test an unsupported environment action if your defender issues such requests. A single successful smoke run is an integration check, not a performance evaluation.

