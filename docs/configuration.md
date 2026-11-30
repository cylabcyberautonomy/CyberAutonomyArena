# Configuration ownership

Every plugin package provides `plugin.py`, `config.py`, and `example_config.json`.
Its `config.py` exposes a `Settings` model, also available as the plugin class's
`settings_type`. The root configuration holds arena settings and a raw `plugins` mapping.

```yaml
arena_host_ip: 10.0.0.1
plugins:
  mhbench:
    checkout: /path/to/MHBench
  incalmo_strategy:
    checkout: /path/to/Incalmo
    python: /path/to/Incalmo/.venv/bin/python
  llm_soc:
    checkout: /path/to/Perry
```

Supported sections are `mhbench`, `incalmo_strategy`, `incalmo_llm`, `sliver_llm`,
`llm_soc`, `deception`, `prompt_injection`, and `velociraptor`.
The `llm_soc_box` variant uses `llm_soc` settings.

Python defaults to `<checkout>/.venv/bin/python`. Sliver's checkout defaults to
`<output_dir>/.sliver`. Velociraptor uses its binary.

Legacy flat keys such as `mhbench_dir`, `incalmo_strategy_dir`, and `llm_soc_python`
remain accepted. Explicit nested settings take precedence for each corresponding
field. Missing checkout settings fail when the integration needs them. The dashboard
reads both formats.

The optional root `ansible_playbook` setting selects an independent executable.
Its default is the configured MHBench checkout's venv executable, with
`ansible-playbook` on PATH used when that checkout is absent.

Incalmo loads its checkout's `.env` during attacker setup and preserves existing
process environment values. The `env_backend` section retains its existing loader.

Run the source checks with:

```sh
python3 -m unittest discover -s scripts/tests
```

Each `example_config.json` contains the value for that plugin's section under
`plugins`. CAI, Cairn, Terminus, OpenShell, and Canary currently need no host
settings, so their example is `{}`. Their experiment options, such as model and
turn limits, remain on their plugin classes. Sliver's empty example selects its
default checkout. Examples for other integrations include a placeholder checkout.

The layout lint check requires all three files and a JSON object in each example.

## Validation

GitHub Actions runs the offline regression suite on pushes and pull requests. See
[testing Arena changes](testing.md) for coverage and local commands.
