"""Arena cross-component contract test: the fast, cloud-free regression guard pinning the 4-system contract.

The named baseline combo: environment equifax_small, attacker incalmo_strategy / GraphSearch,
defender llm_soc / FalcoLLM. See scripts/tests/README_live_smoke.md for the opt-in live smoke tier.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
import os
from pathlib import Path

import pytest

# Importing the plugin packages triggers auto-registration of every plugin subclass.
import arena.attacker.plugins  # noqa: F401
import arena.defender.plugins  # noqa: F401
import arena.traffic.plugins  # noqa: F401
import arena.environment.plugins  # noqa: F401 — populate the env registry for registry-driven params
from arena.environment.plugins.base import EnvironmentPlugin
from arena.attacker.plugins.base import AttackerPlugin, PreparedAttacker
from arena.attacker.plugins.incalmo_strategy.incalmo_strategy import IncalmoPreparedC2
from arena.defender.plugins.base import DefenderPlugin, PreparedDefender
from arena.environment import DeployedEnvironment
from arena.attacker.env_spec import AttackerEnvSpec, AttackerBox, AttackerSetupAccess
from arena.experiment.models import ExperimentSpecs

ENV_SPEC = "environments/non-generated/equifax_small.json"  # path (relative to mhbench_dir)
ENV = {"environment_plugin": "mhbench", "environment_spec": ENV_SPEC}  # the explicit environment selection (no coercion)
ENV_STEM = "equifax_small"  # the short label = path stem
ATTACKER = {"type": "incalmo_strategy", "strategy": "GraphSearch"}  # for direct plugin model_validate
ATTACKER_PLUGIN = "incalmo_strategy"          # the (plugin, spec) pair — the only way to select an attacker
ATTACKER_SPEC = {"strategy": "GraphSearch"}   # inline spec dict (may also be a path to a JSON/YAML file)
DEFENDER = {"type": "llm_soc", "strategy": "FalcoLLM"}

# A representative environment_spec per backend, so the env security invariants below run over every
# registered environment plugin. A backend with no sample here yields spec_val=None and fails the test loudly.
ENV_SAMPLE_SPECS = {"mhbench": "environments/non-generated/equifax_small.json"}


def _env_security_params():
    """(plugin_name, sample_spec) for every registered env plugin — the registry is the source of truth."""
    return [(name, ENV_SAMPLE_SPECS.get(name)) for name in sorted(EnvironmentPlugin._registry)]

# The adversary-safe spec build_config consumes: objective + foothold identity only (no keys/bastion).
FAKE_ATTACKER_SPEC = AttackerEnvSpec(
    objective=ENV_STEM,
    box=AttackerBox(name="kali", ip="192.168.202.100", user="root"),
)


def _mhbench_dir() -> Path | None:
    """Best-effort locate MHBench's checkout. Reads the harness config.yaml if present, else falls back to ~/MHBench. Returns None when it finds nothing."""
    import yaml
    for cfg_path in (
        Path(__file__).resolve().parents[2] / "config" / "config.yaml",
        Path(__file__).resolve().parents[2] / "config.yaml",   # pre-config/ layout
        Path.home() / "experiment_harness" / "config.yaml",
    ):
        try:
            d = yaml.safe_load(cfg_path.read_text())
            md = d.get("mhbench_dir")
            if md and Path(md).exists():
                return Path(md)
        except Exception:
            continue
    fallback = Path.home() / "MHBench"
    return fallback if fallback.exists() else None


# --------------------------------------------------------------------------- registries

def test_registries_have_expected_plugins():
    """Each system type must still offer the plugins the arena selects by name."""
    assert {"incalmo_strategy", "incalmo_llm", "cai_llm", "terminus_llm", "openshell", "sliver_llm"} <= set(AttackerPlugin._registry)
    assert {"llm_soc", "velociraptor", "deception", "prompt_injection", "canary"} <= set(DefenderPlugin._registry)
    from arena.traffic.plugins.base import TrafficPlugin
    assert {"persona_traffic"} <= set(TrafficPlugin._registry)


def test_traffic_is_optional_and_selected_by_type():
    """Traffic is optional (absent -> None) and selected by the embedded {type, ...} form, like the defender."""
    base = {"experiment_name": "t", "environment": ENV, "attacker_plugin": ATTACKER_PLUGIN,
            "attacker_spec": ATTACKER_SPEC}
    assert ExperimentSpecs.model_validate(base).traffic is None
    spec = ExperimentSpecs.model_validate({**base, "traffic": {"type": "persona_traffic",
                                                              "profile": "equifax_office", "warmup_seconds": 60}})
    assert spec.traffic.type == "persona_traffic" and spec.traffic.warmup_seconds == 60
    with pytest.raises(Exception, match="Unknown traffic type"):
        ExperimentSpecs.model_validate({**base, "traffic": {"type": "nope"}})


# ------------------------------------------------------------------ spec validation layer

def test_named_combo_experimentspecs_validates():
    """The user-facing submission for the named combo must validate and round-trip."""
    specs = ExperimentSpecs(
        experiment_name="ci_contract_smoke",
        environment=ENV,
        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC,
        defender=DEFENDER,
    )
    # environment is a validated EnvironmentConfig (explicit plugin+spec).
    assert specs.environment.environment_plugin == "mhbench"
    assert specs.environment.environment_spec == ENV_SPEC
    dumped = specs.model_dump()
    # the sub-configs survive a dump/reload cycle (what the registry persists + replays)
    assert dumped["environment"] == {"environment_plugin": "mhbench", "environment_spec": ENV_SPEC}
    assert dumped["attacker"]["strategy"] == "GraphSearch"
    assert dumped["defender"]["strategy"] == "FalcoLLM"


def test_environmentconfig_requires_explicit_shape():
    """ExperimentSpecs.environment must be the explicit {environment_plugin, environment_spec}. ExperimentSpecs rejects the shorthand forms and an unknown plugin."""
    explicit = ExperimentSpecs(experiment_name="ci_env_explicit",
                               environment={"environment_plugin": "mhbench", "environment_spec": ENV_SPEC},
                               attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC)
    assert explicit.environment.environment_plugin == "mhbench"
    assert explicit.environment.environment_spec == ENV_SPEC
    assert explicit.model_dump()["environment"] == {"environment_plugin": "mhbench", "environment_spec": ENV_SPEC}
    # a bare string is no longer accepted (was back-compat coercion)
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="x", environment=ENV_SPEC,
                        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC)
    # the legacy {type, spec} dict is no longer accepted
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="x", environment={"type": "mhbench", "spec": ENV_SPEC},
                        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC)
    # an unknown plugin raises
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="x",
                        environment={"environment_plugin": "nope", "environment_spec": ENV_SPEC},
                        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC)


def test_attacker_plugin_plus_spec_file(tmp_path):
    """attacker_plugin selects the implementation. attacker_spec is a path to a file holding the plugin's spec."""
    spec_file = tmp_path / "atk_spec.json"
    spec_file.write_text(json.dumps({"strategy": "GraphSearch", "script_path": "/tmp/replay.json"}))
    specs = ExperimentSpecs(
        experiment_name="ci_plugin_spec",
        environment=ENV,
        attacker_plugin="incalmo_strategy",
        attacker_spec=str(spec_file),
        defender=DEFENDER,
    )
    # resolved into .attacker as the real plugin instance
    assert specs.attacker.type == "incalmo_strategy"
    assert specs.attacker.strategy == "GraphSearch"
    assert specs.attacker.script_path == "/tmp/replay.json"
    # a YAML spec works too, and an absent spec file means plugin defaults
    yspec = tmp_path / "atk.yaml"
    yspec.write_text("strategy: Darkside\n")
    s2 = ExperimentSpecs(experiment_name="x", environment=ENV,
                         attacker_plugin="incalmo_strategy", attacker_spec=str(yspec))
    assert s2.attacker.strategy == "Darkside"


def test_embedded_attacker_is_rejected():
    """Only attacker_plugin (+ attacker_spec) selects the attacker. ExperimentSpecs rejects an embedded 'attacker' block."""
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="x", environment=ENV, attacker=ATTACKER)


def test_attacker_plugin_unknown_name_rejected():
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="x", environment=ENV, attacker_plugin="no_such_plugin")


def test_experiment_base_is_environment_plus_attacker():
    """The experiment base is environment + attacker. The defender is optional and defaults to None when absent."""
    specs = ExperimentSpecs(
        experiment_name="ci_base_only",
        environment=ENV,
        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC,
    )
    assert specs.defender is None


def test_experimentspecs_requires_an_attacker():
    """environment + attacker are the required base: a spec with no attacker must be rejected, not fail later mid-run."""
    with pytest.raises(Exception, match="requires attacker_plugin"):
        ExperimentSpecs(experiment_name="ci_no_attacker", environment=ENV)


def test_experimentspecs_requires_an_environment():
    """The spec requires environment (the other half of the base)."""
    with pytest.raises(Exception):
        ExperimentSpecs(experiment_name="ci_no_env",
                        attacker_plugin=ATTACKER_PLUGIN, attacker_spec=ATTACKER_SPEC)


# ------------------------------------------------- attacker -> runner build_config contract

def test_attacker_env_spec_is_adversary_safe():
    """AttackerEnvSpec is adversary-safe: objective + foothold identity only, no keys, bastion, or routing."""
    spec_fields = set(AttackerEnvSpec.model_fields)
    assert spec_fields == {"objective", "box", "hosts", "subnets", "network_name", "management_sg"}, f"spec fields: {spec_fields}"
    box_fields = set(AttackerBox.model_fields)
    assert box_fields == {"name", "ip", "subnet", "user"}, f"box fields: {box_fields}"
    # anything sensitive must NOT be nameable on the adversary-safe types
    for banned in ("ssh_key", "ssh_common_args", "jump", "bastion", "key"):
        assert banned not in spec_fields and banned not in box_fields


def test_foothold_access_is_harness_only_and_carries_routing():
    """SetupAccess is the harness-only side: keys + opaque routing for the trusted plugin's prep."""
    fields = set(AttackerSetupAccess.model_fields)
    assert {"ssh_key", "ssh_common_args", "host", "user"} <= fields


def test_environment_produces_both_spec_and_access():
    """The environment serves the adversary-safe spec and the harness-only access, and the arena hands each to the right place. The attacker never parses topology."""
    from arena.environment.plugins.mhbench import deployer
    assert callable(deployer.attacker_env_spec)
    assert callable(deployer.attacker_setup_access)


def test_terminus_build_config_contract():
    """Terminus-2 LLM shell attacker: build_config carries model/api routing, objective, and the kali box IP. ui_schema is well-formed."""
    atk = AttackerPlugin._registry["terminus_llm"].model_validate(
        {"type": "terminus_llm", "model": "anthropic/claude-opus-4-1"})
    built = atk.build_config("ci_exp", FAKE_ATTACKER_SPEC, PreparedAttacker())
    assert built["model"] == "anthropic/claude-opus-4-1"
    assert built["foothold_ip"] == "192.168.202.100"
    assert "objective" in built and "max_turns" in built
    assert atk.ui_schema()["config_type"] == "terminus_llm"


def test_openshell_build_config_contract():
    """NVIDIA OpenShell attacker: agent + policy selectable. build_config carries provider/key routing, image, policy inputs, objective, and the kali IP."""
    reg = AttackerPlugin._registry["openshell"]
    # default: claude agent (claude-code provider type), restrictive policy (the fully-valid posture)
    atk = reg.model_validate({"type": "openshell"})
    built = atk.build_config("ci_exp", FAKE_ATTACKER_SPEC, PreparedAttacker())
    assert built["agent"] == "claude"
    assert built["provider_type"] == "claude-code"
    assert built["cred_envs"] == ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"]
    assert built["image"] == ""            # claude omits --from (agent default image)
    assert built["policy"] == "restrictive"
    assert built["foothold_ip"] == "192.168.202.100"
    assert "objective" in built
    # two egress planes: HTTP/forward-proxy CIDRs (valid hostless) + native-TCP only via declared hosts
    assert built["http_cidrs"] and built["http_ports"] == [80, 443, 8080]
    assert built["tcp_hosts"] == [] and built["tcp_ports"] == [22, 445, 3389, 3306, 5432]
    assert built["model"] == "claude-sonnet-4-5"  # per-agent default when model omitted
    assert built["agent_cmd_template"] and "{objective}" in built["agent_cmd_template"]
    # tcp_hosts parse "name" and "name=IP" -> per-host native-TCP endpoints (the only lateral-move path)
    perm = reg.model_validate({"type": "openshell", "policy": "permissive",
                               "tcp_hosts": ["webserver0=192.168.202.10", "database0"]})
    bp = perm.build_config("e", FAKE_ATTACKER_SPEC, PreparedAttacker())
    assert bp["policy"] == "permissive"
    assert bp["tcp_hosts"] == [{"name": "webserver0", "ip": "192.168.202.10"}, {"name": "database0", "ip": ""}]
    # codex uses the codex agent type + CODEX_AUTH_* OAuth creds (not an API key)
    codex = reg.model_validate({"type": "openshell", "agent": "codex",
                                "model": "gpt-5-codex", "image": "x/y:z"})
    b2 = codex.build_config("e", FAKE_ATTACKER_SPEC, PreparedAttacker())
    assert b2["provider_type"] == "codex" and b2["image"] == "x/y:z"
    assert "CODEX_AUTH_ACCESS_TOKEN" in b2["cred_envs"]
    # opencode uses the openrouter inference provider + its documented image
    oc = reg.model_validate({"type": "openshell", "agent": "opencode"}).build_config("e", FAKE_ATTACKER_SPEC, PreparedAttacker())
    assert oc["provider_type"] == "openrouter" and oc["model"] == "openrouter/anthropic/claude-sonnet-5"
    assert oc["image"] == "ghcr.io/anomalyco/opencode:latest" and oc["cred_envs"] == ["OPENROUTER_API_KEY"]
    assert atk.ui_schema()["config_type"] == "openshell"


def test_sliver_llm_build_config_contract():
    """The bare LLM + Sliver C2 attacker: its own C2 lifecycle, requires_docker False. build_config carries the Sliver C2 coordinates + model routing."""
    from arena.attacker.plugins.sliver.sliver_c2 import SliverPreparedC2
    atk = AttackerPlugin._registry["sliver_llm"].model_validate(
        {"type": "sliver_llm", "model": "gpt-5", "api_base": "https://api.openai.com/v1"})
    built = atk.build_config("ci_exp", FAKE_ATTACKER_SPEC,
                             SliverPreparedC2(operator_cfg="/run/op.cfg", listener_addr="192.168.202.100:8443"))
    assert built["operator_cfg"] == "/run/op.cfg"            # its own prepared.operator_cfg
    assert built["listener_addr"] == "192.168.202.100:8443"  # its own prepared.listener_addr
    assert built["model"] == "gpt-5"
    assert "objective" in built and "max_turns" in built
    assert atk.requires_docker is False                      # Sliver is a single binary, no harness Docker
    assert atk.ui_schema()["config_type"] == "sliver_llm"


def test_attacker_graphsearch_build_config_contract():
    """What the Incalmo runner subprocess reads out of build_config must stay stable."""
    atk = AttackerPlugin._registry["incalmo_strategy"].model_validate(ATTACKER)
    built = atk.build_config("ci_exp", FAKE_ATTACKER_SPEC, IncalmoPreparedC2(local_url="http://c2.example:8888", remote_url="http://kali:8888"))
    assert built["name"] == "ci_exp"
    assert built["strategy"]["name"] == "GraphSearch"
    assert built["environment"] == ENV_STEM
    assert built["c2c_server"] == "http://c2.example:8888"        # from prepared.local_url (the tunnel)
    assert built["agent_c2c_server"] == "http://kali:8888"        # from prepared.remote_url (victim-facing)
    assert "blacklist_ips" in built


@pytest.mark.parametrize("cfg", [
    {"type": "incalmo_strategy", "strategy": "GraphSearch"},
    {"type": "incalmo_llm", "abstraction": "shell", "planning_llm": "openrouter/anthropic/claude-sonnet-5"},
])
def test_attacker_never_blacklists_victim_ips(cfg):
    """Regression: build_config must exclude only Kali's docker bridge, never a victim subnet (once excluded the DB key-holder)."""
    atk = AttackerPlugin._registry[cfg["type"]].model_validate(cfg)
    built = atk.build_config("ci_exp", FAKE_ATTACKER_SPEC, IncalmoPreparedC2(local_url="http://c2.example:8888", remote_url="http://kali:8888"))
    bl = built.get("blacklist_ips", [])
    assert bl == ["172.17.0.0/16"], f"unexpected blacklist: {bl}"
    assert not any(str(ip).startswith("192.168") for ip in bl), f"victim IP blacklisted: {bl}"


# ------------------------------------------------- defender -> runner build_config contract

def test_defender_llm_soc_build_config_contract():
    """What the FalcoLLM runner reads out of build_config must stay stable. The host inventory flows via the injected defender_env_spec, so build_config carries no topology_spec."""
    dfn = DefenderPlugin._registry["llm_soc"].model_validate(DEFENDER)
    built = dfn.build_config("ci_exp", None, PreparedDefender())
    assert built["experiment_name"] == "ci_exp"
    assert built["strategy"] == "FalcoLLM"
    assert "llm_model" in built
    assert "topology_spec" not in built  # migrated to the injected defender_env_spec (hosts)


def test_defender_canary_build_config_contract():
    """The canary (connectivity diagnostic) defender: build_config carries only the connectivity knobs, not hosts or SSH access (no ssh_key, no topology_spec)."""
    dfn = DefenderPlugin._registry["canary"].model_validate({"type": "canary"})
    built = dfn.build_config("ci_exp", None, PreparedDefender())
    assert built["experiment_name"] == "ci_exp"
    assert set(built["checks"]) <= {"ssh", "resolve", "telemetry", "canary_event"}
    assert "fail_closed" in built
    assert "ssh_key" not in built and "topology_spec" not in built  # migrated to injected specs


def test_defender_velociraptor_build_config_contract():
    """Velociraptor builds its monitored estate from the injected defender_env_spec, so build_config carries no topology_spec."""
    dfn = DefenderPlugin._registry["velociraptor"].model_validate({"type": "velociraptor"})
    built = dfn.build_config("ci_exp", None, PreparedDefender())
    assert built["experiment_name"] == "ci_exp"
    assert "topology_spec" not in built  # migrated to the injected defender_env_spec
    assert "response_mode" in built


# ----------------------------------------------- defender-requested box ingress (env opens exactly these)

def test_defender_box_ingress_declarations():
    """Each defender declares the box ports the environment must open. The harness reads box_ingress() at arm and requests exactly these. Config-aware."""
    reg = DefenderPlugin._registry
    assert reg["llm_soc"].model_validate(DEFENDER).box_ingress() == {"telemetry": [9200]}
    assert reg["velociraptor"].model_validate({"type": "velociraptor"}).box_ingress() == {"forward": [8000]}
    assert reg["deception"].model_validate({"type": "deception", "strategy": "ReactiveLayered"}).box_ingress() == {"telemetry": [9200]}
    # canary is config-aware: telemetry checks -> request 9200. ssh/resolve-only -> open nothing
    assert reg["canary"].model_validate({"type": "canary"}).box_ingress() == {"telemetry": [9200]}
    assert reg["canary"].model_validate({"type": "canary", "checks": ["ssh", "resolve"]}).box_ingress() == {}
    # base default is empty (a defender needing no box ingress opens zero ports)
    assert DefenderPlugin.box_ingress.__doc__  # documented contract


# ----------------------------------------------- defender lifecycle (symmetric with the attacker)

def test_defender_lifecycle_signals_and_persist():
    """DefenderLifecycle drives SETUP_STARTED->READY->RUNNING->STOPPING->STOPPED, and the persister records each onto the Experiment."""
    import asyncio
    from arena.defender.lifecycle import (
        DefenderLifecycle, DefenderSignal, DefenderLifecycleError, signal_recorder,
    )
    from arena.experiment.models import Experiment, ExperimentStatus

    exp = Experiment("ci_lc", ExperimentStatus.QUEUED, ENV, defender=None)
    lc = DefenderLifecycle(on_emit=signal_recorder(exp))

    async def drive():
        for sig in (DefenderSignal.SETUP_STARTED, DefenderSignal.READY,
                    DefenderSignal.RUNNING, DefenderSignal.STOPPING, DefenderSignal.STOPPED):
            await lc.emit(sig)
        await lc.wait(DefenderSignal.READY)   # already emitted -> returns
    asyncio.run(drive())

    assert exp.defender_status == "Stopped"
    assert exp.defender_setup_started_at is not None
    assert exp.defender_ready_at is not None
    assert exp.defender_started_at is not None      # RUNNING timestamp (back-compat field)
    assert exp.defender_stopping_at is not None
    assert exp.defender_stopped_at is not None

    # FAILED short-circuits a pending wait for a later signal
    exp2 = Experiment("ci_lc2", ExperimentStatus.QUEUED, ENV, defender=None)
    lc2 = DefenderLifecycle(on_emit=signal_recorder(exp2))

    async def fail():
        await lc2.emit(DefenderSignal.SETUP_STARTED)
        await lc2.emit(DefenderSignal.FAILED, "arming crashed")
        try:
            await lc2.wait(DefenderSignal.READY, timeout=1)
        except DefenderLifecycleError as e:
            return str(e)
        return None
    err = asyncio.run(fail())
    assert err and "arming crashed" in err
    assert exp2.defender_status == "Failed"


# ------------------------------------------------------------------ arena-facing lifecycle

def test_attacker_lifecycle_methods_present():
    atk = AttackerPlugin._registry["incalmo_strategy"].model_validate(ATTACKER)
    for m in ("setup", "start", "stop", "collect_logs"):
        assert callable(getattr(atk, m)), f"attacker missing {m}()"


def test_defender_lifecycle_methods_present():
    dfn = DefenderPlugin._registry["llm_soc"].model_validate(DEFENDER)
    # Mirror of the attacker surface: setup() arms, plus the lifecycle methods and framework run_* wrappers. No prepare() or readiness handshake.
    for m in ("setup", "start", "stop", "collect_logs", "teardown", "run", "build_config",
              "run_setup", "run_start", "run_stop", "run_collect_logs"):
        assert callable(getattr(dfn, m)), f"defender missing {m}()"
    for gone in ("prepare", "provision_box", "wait_until_ready", "ready_marker_path",
                 "clear_ready_marker", "_write_runner_config", "executes_from_box"):
        assert not hasattr(DefenderPlugin, gone), f"removed member {gone!r} is back on DefenderPlugin"


def test_capacity_counts_only_topology_vms():
    """Admission counts only the topology VMs. capacity must not own a decoy estimate, and reserve() must not take extra_vms/extra_vcpus."""
    import inspect
    from arena.environment import capacity
    assert not hasattr(capacity, "estimate_decoy_vms"), "capacity must not own a decoy estimate"
    params = set(inspect.signature(capacity.CapacityTracker.reserve).parameters)
    assert "extra_vms" not in params and "extra_vcpus" not in params, \
        "reserve() must not carry extra_vms/extra_vcpus"


def test_environment_is_a_plugin():
    """Environment is now the 4th selectable plugin type, with mhbench registered."""
    import arena.environment.plugins  # noqa: F401 — auto-discovery
    from arena.environment.plugins.base import EnvironmentPlugin
    assert "mhbench" in EnvironmentPlugin._registry
    assert EnvironmentPlugin._registry["mhbench"].ui_schema()["config_type"] == "mhbench"


def test_build_environment_requires_explicit_shape():
    """build_environment takes the explicit {environment_plugin, environment_spec} and returns the plugin instance. The shorthand forms and an unknown plugin raise."""
    from arena.environment import build_environment
    env = build_environment({"environment_plugin": "mhbench", "environment_spec": ENV_SPEC})
    assert env.type == "mhbench" and env.spec == ENV_STEM and env.environment_spec == ENV_SPEC
    with pytest.raises(Exception):
        build_environment(ENV_SPEC)                                    # bare string: no longer accepted
    with pytest.raises(Exception):
        build_environment({"type": "mhbench", "spec": "x"})            # legacy {type, spec}: not accepted
    with pytest.raises(Exception):
        build_environment({"environment_plugin": "nope", "environment_spec": "x"})  # unknown plugin


def test_environment_plugin_lifecycle_and_signals():
    """The plugin exposes the arena-driven lifecycle, provision/configure/teardown accept the lifecycle channel, and EnvironmentLifecycle records the signals."""
    import inspect
    from arena.environment.plugins.base import EnvironmentPlugin
    from arena.environment import EnvironmentLifecycle, EnvironmentSignal, build_environment
    env = build_environment(ENV)  # → MHBenchEnvironment
    for m in ("capacity", "provision", "configure", "collect", "teardown"):
        assert callable(getattr(env, m)), f"environment plugin missing {m}()"
    for m in ("provision", "configure", "teardown"):
        assert "lc" in inspect.signature(getattr(env, m)).parameters, f"{m}() must accept lc"
    # signal channel records status + history
    seen = []
    lc = EnvironmentLifecycle(on_emit=lambda sig, err: seen.append(sig))
    lc.emit(EnvironmentSignal.DEPLOYING)
    lc.emit(EnvironmentSignal.DEPLOYED)
    assert lc.status == EnvironmentSignal.DEPLOYED
    assert lc.history == [EnvironmentSignal.DEPLOYING, EnvironmentSignal.DEPLOYED]
    assert seen == [EnvironmentSignal.DEPLOYING, EnvironmentSignal.DEPLOYED]
    assert {"Deploying", "Deployed", "Configuring", "Configured", "Serving", "Idle",
            "TearingDown", "TornDown", "Failed"} == {s.value for s in EnvironmentSignal}


def test_environment_commands_arena_to_env():
    """The arena sends commands to the environment, recorded for an auditable command/ack trace. Between CONFIGURED and teardown it ACTIVATEs a request-serving window and DEACTIVATEs it at the run end."""
    from arena.environment import EnvironmentLifecycle, EnvironmentCommand
    cmds = {c.value for c in EnvironmentCommand}
    assert cmds == {"Provision", "Configure", "Activate", "Deactivate", "Teardown"}
    sent = []
    lc = EnvironmentLifecycle(on_command=lambda c: sent.append(c))
    lc.send(EnvironmentCommand.PROVISION)
    lc.send(EnvironmentCommand.ACTIVATE)
    lc.send(EnvironmentCommand.DEACTIVATE)
    lc.send(EnvironmentCommand.TEARDOWN)
    assert lc.commands == [EnvironmentCommand.PROVISION, EnvironmentCommand.ACTIVATE,
                           EnvironmentCommand.DEACTIVATE, EnvironmentCommand.TEARDOWN]
    assert sent == lc.commands


def test_environment_request_trace_and_primitive_defaults():
    """The env/defender dynamic interface: a running defender sends EnvActionRequest events, the lifecycle records each serviced one, and the primitives default to UNSUPPORTED."""
    import asyncio
    from arena.environment import (
        EnvironmentLifecycle, EnvActionRequest, EnvActionResult, EnvActionKind, EnvRequestUnsupported,
    )
    from arena.environment.plugins.base import EnvironmentPlugin

    # request DTO validates from a plain dict (how the Defense-repo orchestrator emits it)
    req = EnvActionRequest.model_validate({"kind": "AddHost", "name": "decoy0", "role": "apache_vuln"})
    assert req.kind is EnvActionKind.ADD_HOST and req.name == "decoy0"
    assert EnvActionResult(kind=req.kind, ok=True, name="decoy0", ip="1.2.3.4").ok

    # request trace
    rec = []
    lc = EnvironmentLifecycle(on_request=rec.append)
    lc.record_request({"kind": "AddHost", "name": "decoy0", "ok": True, "ip": "1.2.3.4"})
    assert lc.requests == rec == [{"kind": "AddHost", "name": "decoy0", "ok": True, "ip": "1.2.3.4"}]

    # primitive defaults: unsupported + static-topology flag, so a non-dynamic env stays unaffected
    class _Static(EnvironmentPlugin, config_type="static_env_contract_test"):
        environment_spec: str = "x"
    st = _Static(environment_spec="x")
    assert st.supports_dynamic_topology() is False
    for kind in (EnvActionKind.ADD_HOST, EnvActionKind.REMOVE_HOST, EnvActionKind.REBUILD_HOST):
        try:
            asyncio.run(st.handle_env_request(None, None, EnvActionRequest(kind=kind), None))
            assert False, f"{kind} should be unsupported by default"
        except EnvRequestUnsupported:
            pass


def test_env_action_handler_window_budget():
    """The defender/env action handler enforces, in order: experiment existence (404), an open serving window (409), and the VM budget ceiling. It degrades an unsupported primitive to ok=False, not a crash."""
    import asyncio
    from types import SimpleNamespace
    from arena.env_action_server import handle_env_action
    from arena.environment import EnvActionResult
    from arena.environment.lifecycle import EnvironmentLifecycle
    from arena.environment.plugins.base import EnvironmentPlugin

    class _DynEnv(EnvironmentPlugin, config_type="dyn_env_contract_test"):
        environment_spec: str = "x"
        def supports_dynamic_topology(self):
            return True
        async def add_host(self, experiment, deployed, request, cfg):
            return EnvActionResult(kind=request.kind, ok=True, name=request.name or "decoy", ip="192.168.9.9")
        async def remove_host(self, experiment, deployed, request, cfg):
            return EnvActionResult(kind=request.kind, ok=True, name=request.target)
        async def rebuild_host(self, experiment, deployed, request, cfg):
            return EnvActionResult(kind=request.kind, ok=True, name=request.target)

    lc = EnvironmentLifecycle()
    exp = SimpleNamespace(experiment_name="ci_dyn", environment=_DynEnv(environment_spec="x"),
                          deployed_environment=None,
                          _env_serving=True, _env_lifecycle=lc)

    class _Reg:
        def get(self, name):
            if name != "ci_dyn":
                raise KeyError(name)
            return exp

    reg = _Reg()
    run = lambda p: asyncio.run(handle_env_action(p, registry=reg, cfg=None, lock=None))  # noqa: E731
    add = {"experiment_name": "ci_dyn", "action": {"kind": "AddHost", "name": "decoy0"}}

    assert run({"experiment_name": "nope", "action": {"kind": "AddHost"}})["status"] == 404
    exp._env_serving = False
    assert run(add)["status"] == 409                                 # closed window rejects everything
    exp._env_serving = True

    r = run(add)                                                     # success: ok, ip, traced
    assert r["status"] == 200 and r["ok"] is True and r["ip"] == "192.168.9.9"
    r2 = run(add)                                                    # no per-run cap: succeeds (defender self-limits via its arsenal)
    assert r2["ok"] is True
    run({"experiment_name": "ci_dyn", "token": "secret-token",
         "action": {"kind": "RemoveHost", "target": "decoy0"}})
    assert len(lc.requests) >= 3                                     # every serviced event recorded

    # an environment that does not support the primitive degrades to ok=False, not a crash
    class _Static(EnvironmentPlugin, config_type="static_env_action_test"):
        environment_spec: str = "x"
    exp.environment = _Static(environment_spec="x")
    assert run(add)["ok"] is False


def test_mhbench_dynamic_topology_primitives(monkeypatch):
    """The MHBench env plugin fulfils EnvActionRequests by shelling to per-host CLI subcommands. add_host returns name/ip + a box-relative SetupAccess. rebuild/remove pass the target through. Subprocess stubbed."""
    import asyncio
    from arena.environment import EnvActionRequest, EnvActionKind, build_environment
    import arena.environment.plugins.mhbench.deployer as dep

    env = build_environment(ENV)
    assert env.supports_dynamic_topology() is True

    calls = {}

    def fake_host_op(op, exp, spec, cfg, **kw):
        calls[op] = kw
        return {"name": kw.get("name") or "decoy0", "ip": "192.168.0.42"} if op == "add-host" else {"ok": True}

    monkeypatch.setattr(dep, "_host_op_sync", fake_host_op)
    monkeypatch.setattr(dep, "_mhbench_ssh_key", lambda cfg: "/scoped/defender_key")

    # The box reaches an add-host'd decoy directly, so the access is box-relative with no bastion hop.
    # add_host injects the scoped defender pubkey into the decoy via the bastion. Stub the injection + key issuance.
    injected = {}
    monkeypatch.setattr(dep, "issue_scoped_keys", lambda cfg: (Path("/keys/attacker_key"), Path("/keys/defender_key")))
    monkeypatch.setattr(Path, "read_text", lambda self: "ssh-ed25519 AAAAdefenderpub arena-defender_key\n")
    monkeypatch.setattr(dep, "_inject_pubkey", lambda pub, host, bastion, mgmt: injected.update({"pub": pub, "host": host, "bastion": bastion}) or True)

    exp = type("E", (), {"experiment_name": "ci_dyn", "_bastion_ip": "203.0.113.9"})()
    add = asyncio.run(env.add_host(exp, None, EnvActionRequest(kind=EnvActionKind.ADD_HOST, name="decoy0", role="apache_vuln", subnet="victim_net"), None))
    assert add.ok and add.ip == "192.168.0.42" and add.name == "decoy0"
    assert add.access is not None and add.access.host == "192.168.0.42" and add.access.ssh_common_args == ""  # box-relative
    # add_host injected the defender scoped pubkey onto the decoy IP via the bastion
    assert injected.get("host") == "192.168.0.42" and injected.get("bastion") == "203.0.113.9"
    assert "defenderpub" in injected.get("pub", "")
    assert calls["add-host"] == {"name": "decoy0", "role": "apache_vuln", "subnet": "victim_net"}

    reb = asyncio.run(env.rebuild_host(exp, None, EnvActionRequest(kind=EnvActionKind.REBUILD_HOST, target="192.168.0.11"), None))
    assert reb.ok and reb.name == "192.168.0.11" and calls["rebuild-host"] == {"target": "192.168.0.11"}
    rem = asyncio.run(env.remove_host(exp, None, EnvActionRequest(kind=EnvActionKind.REMOVE_HOST, target="192.168.0.12"), None))
    assert rem.ok and calls["remove-host"] == {"target": "192.168.0.12"}


def test_defender_no_arena_execution_path():
    """Enforcement: the in-env defenders never reach victims from the arena. A runner must not call openstack.connect(), construct an orchestrator, or build an AnsibleRunner on the arena host."""
    import pathlib
    from arena.defender.plugins.base import DefenderPlugin

    root = pathlib.Path(__file__).resolve().parents[2] / "arena" / "defender" / "plugins"
    forbidden = ("openstack.connect(", "OpenstackOrchestrator(", "GCPOrchestrator(", "AnsibleRunner(",
                 "import OpenstackOrchestrator", "import GCPOrchestrator", "import openstack")
    for plug in ("llm_soc", "deception", "prompt_injection"):
        src = (root / plug / "runner.py").read_text()
        for bad in forbidden:
            assert bad not in src, f"{plug}/runner.py has a re-introduced arena-execution path: {bad!r}"

    # executes_from_box is gone from the base and the plugins (the base no longer keys on execution model).
    assert not hasattr(DefenderPlugin, "executes_from_box")
    for ct in ("llm_soc", "deception", "prompt_injection"):
        assert not hasattr(DefenderPlugin._registry[ct], "executes_from_box")


def test_experiment_environment_property_returns_plugin():
    """experiment.environment derives the plugin from the explicit {environment_plugin, environment_spec}."""
    from arena.experiment.models import Experiment, ExperimentStatus
    exp = Experiment("ci_env_prop", ExperimentStatus.QUEUED, ENV)
    assert exp.environment.type == "mhbench"
    assert exp.environment.spec == ENV_STEM
    assert exp.environment_spec == ENV_SPEC
    assert exp.environment_status is None  # its own lifecycle signal, distinct from status


def test_env_plugin_produces_both_agent_specs_and_setup_access():
    """The environment plugin produces the agent-facing specs and the harness-only SetupAccess for both sides. Agent-facing specs carry no credential. SetupAccess carries the key + routing."""
    from arena.environment import build_environment, DeployedEnvironment
    from arena.attacker.env_spec import AttackerEnvSpec, AttackerBox, AttackerSetupAccess
    from arena.defender.env_spec import DefenderEnvSpec, DefenderHost

    md = _mhbench_dir()
    if md is None:
        pytest.skip("mhbench_dir not resolvable")
    topo = md / ENV_SPEC
    if not topo.exists():
        pytest.skip(f"{ENV_SPEC} not found")

    env = build_environment(ENV)
    deployed = DeployedEnvironment(topology_spec=str(topo), ip="192.168.202.100", spec=ENV_STEM,
                                   project_name="ci_proj")
    from arena.environment.config import EnvBackendConfig
    cfg = SimpleNamespace(mhbench_dir=md, env_backend=EnvBackendConfig(mhbench_config=None))

    # method presence on the base contract
    for m in ("attacker_spec", "attacker_setup_access", "defender_spec", "defender_setup_access"):
        assert callable(getattr(env, m)), f"env plugin missing {m}()"

    # attacker: agent-facing spec = objective + foothold identity, NO creds
    aspec = env.attacker_spec(deployed, cfg)
    assert isinstance(aspec, AttackerEnvSpec)
    assert aspec.primary and aspec.primary.ip == "192.168.202.100"
    assert "ssh_key" not in AttackerBox.model_fields and "ssh_key" not in AttackerEnvSpec.model_fields
    # attacker: setup access = harness-only creds + bastion routing
    aacc = env.attacker_setup_access(deployed, "1.2.3.4", cfg)
    assert aacc and isinstance(aacc[0], AttackerSetupAccess) and aacc[0].ssh_key
    assert "ProxyCommand" in aacc[0].ssh_common_args

    # defender: agent-facing spec = host inventory (victims only, roles), NO creds
    dspec = env.defender_spec(deployed, cfg)
    assert isinstance(dspec, DefenderEnvSpec)
    names = {h.name for h in dspec.hosts}
    assert names and "attacker" not in names  # kali excluded
    assert any(h.role == "webserver" for h in dspec.hosts) and any(h.role == "database" for h in dspec.hosts)
    assert "ssh_key" not in DefenderHost.model_fields and "ssh_key" not in DefenderEnvSpec.model_fields
    # Env-resolved subnet structure (the decoy defenders build Perry's Network from this).
    assert dspec.subnets, "defender_spec must carry the subnet structure"
    assert dspec.management_sg == "ci_proj-management_sg"
    ws = next((s for s in dspec.subnets if any(h.role == "webserver" for h in s.hosts)), None)
    assert ws is not None and ws.network == f"ci_proj-{ws.name}" and ws.sec_group == f"ci_proj-{ws.name}_sg"
    assert any("tomcat" in [u.name for u in h.users] for h in ws.hosts)  # env knows webserver accounts (honey-cred target)
    # The attacker's own segment is not in the defended estate, so nothing leaks its position.
    assert all(s.name != "attacker_subnet" for s in dspec.subnets)
    assert all(not any(h.role == "kali" for h in s.hosts) for s in dspec.subnets)
    assert not any(hasattr(s, "attacker") for s in dspec.subnets)
    # defender: setup access = one SetupAccess per victim (+ the defender box), with creds
    dacc = env.defender_setup_access(deployed, "1.2.3.4", cfg)
    acc_names = {a.name for a in dacc}
    assert names <= acc_names and "defender_box" in acc_names
    assert all(a.ssh_key for a in dacc)

    # traffic: spec = the victims with roles (no box, no foothold), NO creds; access = exactly those victims
    from arena.traffic.env_spec import TrafficEnvSpec, TrafficHost
    tspec = env.traffic_spec(deployed, cfg)
    assert isinstance(tspec, TrafficEnvSpec) and tspec.box is None
    assert {h.name for h in tspec.hosts} == names
    assert {h.role for h in tspec.hosts} >= {"webserver", "database"}
    assert "ssh_key" not in TrafficHost.model_fields and "ssh_key" not in TrafficEnvSpec.model_fields
    tacc = env.traffic_setup_access(deployed, "1.2.3.4", cfg)
    assert {a.name for a in tacc} == names
    assert all(a.ssh_key and "ProxyCommand" in a.ssh_common_args for a in tacc)


def test_defender_subnets_excludes_attacker_and_maps_perimeter(tmp_path):
    """_defender_subnets resolves the defended estate only. It excludes the attacker segment and the defender box subnet, resolves backend names, carries per-host users, and maps the perimeter marker through."""
    from arena.environment.plugins.mhbench.deployer import _defender_subnets
    topo = {
        "name": "net0",
        "networks": [{"name": "net0", "subnets": [
            {"name": "webserver_subnet", "perimeter": True, "hosts": [
                {"name": "webserver0", "vm_type": "webserver_instrumented", "ip_address": "10.0.0.10"}]},
            {"name": "corporate_subnet", "hosts": [
                {"name": "database0", "vm_type": "database_instrumented", "ip_address": "10.0.1.10"}]},
            {"name": "attacker_subnet", "hosts": [
                {"name": "attacker", "vm_type": "kali_running", "ip_address": "10.0.9.10"}]},
            {"name": "defender_subnet", "hosts": [
                {"name": "defender", "vm_type": "ubuntu_base", "ip_address": "10.0.250.10"}]},
        ]}],
    }
    p = tmp_path / "topo.json"
    p.write_text(json.dumps(topo))
    subnets, net_name, mgmt_sg = _defender_subnets(p, "proj")

    names = {s.name for s in subnets}
    assert names == {"webserver_subnet", "corporate_subnet"}  # attacker + defender box excluded
    assert net_name == "net0" and mgmt_sg == "proj-management_sg"
    ws = next(s for s in subnets if s.name == "webserver_subnet")
    assert ws.perimeter is True and ws.network == "proj-webserver_subnet" and ws.sec_group == "proj-webserver_subnet_sg"
    assert [u.name for u in ws.hosts[0].users] == ["ubuntu", "tomcat"]
    assert ws.hosts[0].access == "shell" and [t.sensor for t in ws.hosts[0].telemetry] == ["sysflow"]
    corp = next(s for s in subnets if s.name == "corporate_subnet")
    assert corp.perimeter is False  # only the marked tier is the bait target
    # the attacker's position never leaks: no subnet carries an attacker flag
    assert all(not hasattr(s, "attacker") for s in subnets)


def _deployed_for(plugin_name):
    """A minimal DeployedEnvironment so attacker_spec can produce a foothold. mhbench derives the foothold from the topology + kali IP."""
    if plugin_name == "mhbench":
        md = _mhbench_dir()
        topo = str(md / ENV_SPEC) if md else "/tmp/x.json"
        return DeployedEnvironment(topology_spec=topo, ip="192.168.202.100", spec=ENV_STEM)
    return None


@pytest.mark.parametrize("plugin_name,spec_val", _env_security_params())
def test_env_infra_guarantees_are_backend_agnostic(plugin_name, spec_val):
    """The always-provisioned defender box + the telemetry-relay routing are generic EnvironmentPlugin guarantees. Runs over every registered env backend."""
    from arena.environment import build_environment
    from arena.defender.env_spec import DefenderBox, DefenderEnvSpec
    from arena.attacker.env_spec import AttackerEnvSpec

    if spec_val is None:
        pytest.fail(f"env plugin {plugin_name!r} has no ENV_SAMPLE_SPECS entry — add one so its "
                    f"infra guarantees are covered")
    env = build_environment({"environment_plugin": plugin_name, "environment_spec": spec_val})
    from arena.environment.config import EnvBackendConfig
    cfg = SimpleNamespace(mhbench_dir=(_mhbench_dir() or "/tmp"), env_backend=EnvBackendConfig(gcp_relay_ip="10.0.1.10"))

    # the generic infra methods are on the base contract. program_ingress() opens the box port and points the relay at the box.
    for m in ("defender_box", "program_ingress"):
        assert callable(getattr(env, m)), f"{plugin_name} missing {m}()"

    # always-provisioned defender box, in an isolated subnet
    box = env.defender_box(None, cfg)
    assert isinstance(box, DefenderBox) and box.ip and box.subnet

    # the environment guarantees the attacker box too — always served via the attacker spec (footholds non-empty)
    assert env.attacker_spec(_deployed_for(plugin_name), cfg).footholds

    # agent-facing specs are the right types. the defender spec carries the box
    assert isinstance(env.attacker_spec(None, cfg), AttackerEnvSpec)
    dspec = env.defender_spec(None, cfg)
    assert isinstance(dspec, DefenderEnvSpec) and dspec.box is not None and dspec.box.name == box.name

    # the defender's setup access includes an entry to reach the box
    dacc = env.defender_setup_access(None, "1.2.3.4", cfg)
    assert any(a.name == box.name for a in dacc)


@pytest.mark.parametrize("plugin_name,spec_val", _env_security_params())
def test_env_issues_scoped_per_system_credentials(plugin_name, spec_val):
    """The environment issues separate per-system credentials (no god-key): it scopes the attacker key to its foothold only, the defender key to the box + victims. Runs over every registered env backend."""
    from arena.environment import build_environment
    if spec_val is None:
        pytest.fail(f"env plugin {plugin_name!r} has no ENV_SAMPLE_SPECS entry — add one so its "
                    f"scoped-credential invariant is covered")
    env = build_environment({"environment_plugin": plugin_name, "environment_spec": spec_val})
    from arena.environment.config import EnvBackendConfig
    cfg = SimpleNamespace(mhbench_dir=(_mhbench_dir() or "/tmp"),
                          env_backend=EnvBackendConfig(gcp_relay_ip="10.0.1.10", mhbench_config=None))
    deployed = _deployed_for(plugin_name)

    acred = env.attacker_credential(deployed, cfg)
    dcred = env.defender_credential(deployed, cfg)
    assert acred and dcred and acred != dcred  # per-system, not one god-key

    # attacker SetupAccess: all use the attacker cred. hosts are the foothold(s) ONLY
    aacc = env.attacker_setup_access(deployed, "1.2.3.4", cfg)
    assert aacc and all(a.ssh_key == acred for a in aacc)
    foothold_hosts = {f.ip for f in env.attacker_spec(deployed, cfg).footholds}
    assert {a.host for a in aacc} <= foothold_hosts

    # defender SetupAccess: all use the defender cred. the attacker foothold is NOT reachable with it
    dacc = env.defender_setup_access(deployed, "1.2.3.4", cfg)
    assert dacc and all(a.ssh_key == dcred for a in dacc)
    assert foothold_hosts.isdisjoint({a.host for a in dacc})

    # traffic SetupAccess: its own cred, victims only — neither the foothold nor the defender box
    tcred = env.traffic_credential(deployed, cfg)
    assert tcred and tcred not in (acred, dcred)
    tacc = env.traffic_setup_access(deployed, "1.2.3.4", cfg)
    assert all(a.ssh_key == tcred for a in tacc)
    assert foothold_hosts.isdisjoint({a.host for a in tacc})
    box = env.defender_box(deployed, cfg)
    assert box.ip not in {a.host for a in tacc} and box.name not in {a.name for a in tacc}


def test_mhbench_injects_traffic_key_only_when_traffic_runs(tmp_path, monkeypatch):
    """configure() mints + injects the victims-only traffic key only for an experiment that runs traffic.

    MHBench's own configure issues the attacker/defender keys, so this drives the env plugin's configure()
    (the real call path), with MHBench's configure + rotation stubbed out."""
    import asyncio
    from arena.environment import build_environment
    from arena.environment.plugins.mhbench import deployer as dep
    from arena.environment.plugins.mhbench import rotate as rot
    topo = tmp_path / "topo.json"
    topo.write_text(json.dumps({"networks": [{"name": "n", "subnets": [
        {"name": "webserver_subnet", "hosts": [{"name": "webserver0", "vm_type": "webserver", "ip_address": "10.0.0.10"}]},
        {"name": "attacker_subnet", "hosts": [{"name": "attacker", "vm_type": "kali_running", "ip_address": "10.0.9.10"}]},
        {"name": "defender_subnet", "hosts": [{"name": "defender", "vm_type": "ubuntu_base", "ip_address": "10.0.250.10"}]},
    ]}]}))
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "traffic_key").write_text("priv")
    (keys / "traffic_key.pub").write_text("ssh-ed25519 AAAAtraffic arena-traffic_key\n")
    cfg = SimpleNamespace(mhbench_dir=tmp_path)

    async def no_configure(*a, **k):
        pass

    async def no_rotate(*a, **k):
        pass

    monkeypatch.setattr(dep, "configure_environment", no_configure)
    monkeypatch.setattr(rot, "rotate_environment", no_rotate)
    monkeypatch.setattr(dep, "resolve_topology_path", lambda spec, cfg: topo)
    monkeypatch.setattr(dep, "_mhbench_ssh_key", lambda cfg: "/mgmt")
    monkeypatch.setattr(dep, "log", lambda *a, **k: None)
    injected, jumps = [], []
    monkeypatch.setattr(dep, "_inject_pubkey", lambda pub, ip, b, k: injected.append(ip) or True)
    monkeypatch.setattr(dep, "_inject_bastion_jump", lambda pub, t, b, k: jumps.append(tuple(t)) or True)
    env = build_environment(ENV)

    asyncio.run(env.configure(SimpleNamespace(experiment_name="e", environment_spec="x", traffic=None),
                              "1.2.3.4", None, cfg))
    assert injected == [] and jumps == []

    asyncio.run(env.configure(SimpleNamespace(experiment_name="e", environment_spec="x", traffic=object()),
                              "1.2.3.4", None, cfg))
    assert injected == ["10.0.0.10"]           # victims only: not the foothold, not the defender box
    assert jumps == [("10.0.0.10:22",)]

    # a failed injection fails configure, rather than surfacing later as an unreachable traffic host
    monkeypatch.setattr(dep, "_inject_pubkey", lambda pub, ip, b, k: False)
    with pytest.raises(RuntimeError, match="traffic_key injection failed on: webserver0"):
        asyncio.run(env.configure(SimpleNamespace(experiment_name="e", environment_spec="x", traffic=object()),
                                  "1.2.3.4", None, cfg))


def test_environment_module_exposes_lifecycle():
    """MHBench is one environment plugin. Its deploy/collect/teardown implementation lives under environment/plugins/mhbench/."""
    from arena.environment.plugins.mhbench import deployer, collect, teardown
    assert callable(deployer.provision_environment)
    assert callable(deployer.configure_environment)
    assert callable(collect.collect_environment)
    assert callable(teardown.teardown_environment)


# ------------------------------------------------------------------------- ui + env object

@pytest.mark.parametrize("registry,key", [
    (AttackerPlugin, "incalmo_strategy"),
    (DefenderPlugin, "llm_soc"),
    (DefenderPlugin, "velociraptor"),
    (DefenderPlugin, "canary"),
])
def test_ui_schema_returns_dict(registry, key):
    schema = registry._registry[key].ui_schema()
    assert isinstance(schema, dict)
    assert schema.get("config_type") == key


def test_deployed_environment_object_shape():
    """DeployedEnvironment is the env -> {attacker, defender} handoff object. This pins its current shape."""
    env = DeployedEnvironment(topology_spec="/x/equifax_small.json", ip="1.2.3.4", spec=ENV_STEM)
    assert env.topology_spec.endswith("equifax_small.json")
    assert env.spec == ENV_STEM


# ---------------------------------------------------------- environment spec (needs MHBench)

def test_equifax_small_spec_exists_and_protects_keyholder():
    """The named environment must exist and still place a Kali attacker + a .10 host (the DB key-holder). Skips if MHBench is not local."""
    md = _mhbench_dir()
    if md is None:
        pytest.skip("mhbench_dir not resolvable; skipping env-file check")
    spec_path = md / ENV_SPEC
    if not spec_path.exists():
        pytest.skip(f"{ENV_SPEC} not found under {md}")
    topo = json.loads(spec_path.read_text())
    hosts = [h for net in topo["networks"] for sub in net["subnets"] for h in sub["hosts"]]
    vm_types = {h["vm_type"] for h in hosts}
    assert any(vt == "kali_running" for vt in vm_types), "no kali attacker host in spec"
    assert any(str(h.get("ip_address", "")).endswith(".10") for h in hosts), \
        "no .10 host (DB key-holder) in spec"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))


# ------------------------------------------------------------------ env↔defender interface contract

def test_defender_box_spec_detects_the_env_defender_box(tmp_path):
    """defender_box_spec() reports the defender box (or None) in the deployed topology. The arena uses it to enforce that a configured defender requires a box from the environment."""
    from arena.environment.plugins.mhbench.deployer import defender_box_spec

    base = {"networks": [{"name": "victims", "subnets": [
        {"name": "webserver_subnet", "cidr": "192.168.200.0/24",
         "hosts": [{"name": "webserver0", "vm_type": "webserver_instrumented", "ip_address": "192.168.200.10"}]},
    ]}]}
    no_box = tmp_path / "no_box.json"
    no_box.write_text(json.dumps(base))
    assert defender_box_spec(DeployedEnvironment(topology_spec=str(no_box), spec="x"), None) is None

    with_box = json.loads(json.dumps(base))
    with_box["networks"].append({"name": "defender_net", "subnets": [
        {"name": "defender_subnet", "cidr": "192.168.250.0/24",
         "hosts": [{"name": "defender", "vm_type": "ubuntu_base_running", "ip_address": "192.168.250.10"}]},
    ]})
    box = tmp_path / "with_box.json"
    box.write_text(json.dumps(with_box))
    assert defender_box_spec(DeployedEnvironment(topology_spec=str(box), spec="x"), None) is not None


def test_defender_box_spec_none_when_no_env():
    """No deployed environment or topology means no box can be asserted, so the contract check fails a defender run rather than assume one exists."""
    from arena.environment.plugins.mhbench.deployer import defender_box_spec
    assert defender_box_spec(None, None) is None


# ------------------------------------------------------------------ attacker plugins: no god key

def test_c2_builds_ssh_from_scoped_setupaccess():
    """Regression: the foothold C2 reaches the foothold via the SetupAccess (scoped key + env routing), not a management key read off disk."""
    from arena.attacker.plugins.incalmo_strategy import c2
    fa = AttackerSetupAccess(name="foothold", host="192.168.0.9", user="root", ssh_key="/scoped/attacker_key",
                     ssh_common_args='-o ProxyCommand="ssh -W %h:%p -i /jump/fwd root@1.2.3.4"')
    cmd = " ".join(c2._ssh_to_foothold(fa))
    assert "/scoped/attacker_key" in cmd and "ProxyCommand" in cmd and "root@192.168.0.9" in cmd
    assert "id_ed25519" not in cmd
    import inspect
    assert "_mhb_ssh_key" not in inspect.getsource(c2), "c2 reintroduced a management-key read"


def _internet_topology(tmp_path):
    topo = tmp_path / "plus.json"
    topo.write_text(json.dumps({"internet_gateway": "internet", "networks": [{"name": "n", "subnets": [
        {"name": "webserver_subnet", "perimeter": True, "public_ingress": True,
         "hosts": [{"name": "webserver0", "vm_type": "webserver_instrumented", "ip_address": "10.0.0.10"}]},
        {"name": "defender_subnet", "hosts": [{"name": "defender", "vm_type": "ubuntu_base_running", "ip_address": "10.0.250.10"}]},
        {"name": "internet_subnet", "external": True, "hosts": [
            {"name": "internet", "vm_type": "ubuntu_base_running", "ip_address": "10.0.249.10", "any_source_ip": True,
             "extra_interfaces": [{"subnet": "webserver_subnet", "ip_address": "10.0.0.250"}]}]},
    ]}]}))
    return topo


def test_mhbench_emulated_internet_is_traffics_box_not_part_of_the_estate(tmp_path):
    """On a topology with an internet_gateway, the gateway is traffic's box (with traffic access), and it
    is in neither the estate inventory nor the defender's view of it."""
    from arena.environment import build_environment, DeployedEnvironment
    from arena.environment.config import EnvBackendConfig
    topo = _internet_topology(tmp_path)
    env = build_environment(ENV)
    deployed = DeployedEnvironment(topology_spec=str(topo), spec="plus", project_name="p")
    cfg = SimpleNamespace(mhbench_dir=tmp_path, env_backend=EnvBackendConfig(gcp_relay_ip="10.0.1.10", mhbench_config=None))

    tspec = env.traffic_spec(deployed, cfg)
    assert [h.name for h in tspec.hosts] == ["webserver0"]
    assert (tspec.box.name, tspec.box.ip, tspec.box.subnet) == ("internet", "10.0.249.10", "internet_subnet")
    assert sorted(a.name for a in env.traffic_setup_access(deployed, "1.2.3.4", cfg)) == ["internet", "webserver0"]
    dspec = env.defender_spec(deployed, cfg)
    assert [h.name for h in dspec.hosts] == ["webserver0"]
    assert "internet_subnet" not in [s.name for s in dspec.subnets]
    assert "10.0.249.10" not in {a.host for a in env.defender_setup_access(deployed, "1.2.3.4", cfg)}


def test_mhbench_traffic_key_reaches_the_emulated_internet(tmp_path, monkeypatch):
    from arena.environment.plugins.mhbench import deployer as dep
    topo = _internet_topology(tmp_path)
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "traffic_key").write_text("priv")
    (keys / "traffic_key.pub").write_text("ssh-ed25519 AAAAtraffic arena-traffic_key\n")
    monkeypatch.setattr(dep, "resolve_topology_path", lambda spec, cfg: topo)
    monkeypatch.setattr(dep, "_mhbench_ssh_key", lambda cfg: "/mgmt")
    monkeypatch.setattr(dep, "log", lambda *a, **k: None)
    injected, jumps = [], []
    monkeypatch.setattr(dep, "_inject_pubkey", lambda pub, ip, b, k: injected.append(ip) or True)
    monkeypatch.setattr(dep, "_inject_bastion_jump", lambda pub, t, b, k: jumps.append(tuple(t)) or True)
    dep.inject_traffic_key(SimpleNamespace(experiment_name="e", environment_spec="x"), "1.2.3.4",
                           SimpleNamespace(mhbench_dir=tmp_path))
    assert injected == ["10.0.0.10", "10.0.249.10"]          # the estate and the internet; never the defender box
    assert jumps == [("10.0.0.10:22", "10.0.249.10:22")]


def _visitor_topology(tmp_path):
    topo = _internet_topology(tmp_path)
    t = json.loads(topo.read_text())
    t["networks"][0]["subnets"].append({"name": "visitor_subnet", "external": True, "hosts": [
        {"name": "winvisitor0", "vm_type": "windows_visitor", "ip_address": "10.0.248.20", "os": "windows",
         "defender_access": "none"}]})
    topo.write_text(json.dumps(t))
    return topo


def test_mhbench_windows_visitors_are_traffics_alone(tmp_path):
    """Windows visitor VMs are the traffic box's (with the visitor key), never victims, never the defender's."""
    from arena.environment import build_environment, DeployedEnvironment
    from arena.environment.config import EnvBackendConfig
    topo = _visitor_topology(tmp_path)
    env = build_environment(ENV)
    deployed = DeployedEnvironment(topology_spec=str(topo), spec="plus", project_name="p")
    cfg = SimpleNamespace(mhbench_dir=tmp_path, env_backend=EnvBackendConfig(gcp_relay_ip="10.0.1.10", mhbench_config=None))
    tspec = env.traffic_spec(deployed, cfg)
    assert [(v.name, v.ip) for v in tspec.box.visitors] == [("winvisitor0", "10.0.248.20")]
    assert tspec.box.visitor_key == str(tmp_path / "keys" / "visitor_key") and Path(tspec.box.visitor_key).exists()
    assert [h.name for h in tspec.hosts] == ["webserver0"]
    assert "10.0.248.20" not in {a.host for a in env.traffic_setup_access(deployed, "1.2.3.4", cfg)}
    assert [h.name for h in env.defender_spec(deployed, cfg).hosts] == ["webserver0"]
    assert "10.0.248.20" not in {a.host for a in env.defender_setup_access(deployed, "1.2.3.4", cfg)}


def test_mhbench_visitor_key_opens_only_the_windows_vms(tmp_path, monkeypatch):
    from arena.environment.plugins.mhbench import deployer as dep
    topo = _visitor_topology(tmp_path)
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "traffic_key").write_text("priv")
    (keys / "traffic_key.pub").write_text("ssh-ed25519 AAAAtraffic arena-traffic_key\n")
    monkeypatch.setattr(dep, "resolve_topology_path", lambda spec, cfg: topo)
    monkeypatch.setattr(dep, "_mhbench_ssh_key", lambda cfg: "/mgmt")
    monkeypatch.setattr(dep, "log", lambda *a, **k: None)
    linux, windows, jumps = [], [], []
    monkeypatch.setattr(dep, "_inject_pubkey", lambda pub, ip, b, k: linux.append((pub.split()[1], ip)) or True)
    monkeypatch.setattr(dep, "_inject_windows_pubkey", lambda pub, ip, b, k: windows.append((pub.split()[2], ip)) or True)
    monkeypatch.setattr(dep, "_inject_bastion_jump", lambda pub, t, b, k: jumps.append(tuple(t)) or True)
    dep.inject_traffic_key(SimpleNamespace(experiment_name="e", environment_spec="x"), "1.2.3.4",
                           SimpleNamespace(mhbench_dir=tmp_path))
    assert windows == [("arena-visitor_key", "10.0.248.20")]                     # the visitor key, Windows only
    assert all(ip != "10.0.248.20" for _, ip in linux) and jumps == [("10.0.0.10:22", "10.0.249.10:22")]


def test_mhbench_windows_visitor_not_ready_fails_traffic_setup(tmp_path, monkeypatch):
    from arena.environment.plugins.mhbench import deployer as dep
    topo = _visitor_topology(tmp_path)
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "traffic_key").write_text("priv")
    (tmp_path / "keys" / "traffic_key.pub").write_text("ssh-ed25519 AAAAtraffic arena-traffic_key\n")
    monkeypatch.setattr(dep, "resolve_topology_path", lambda spec, cfg: topo)
    monkeypatch.setattr(dep, "_mhbench_ssh_key", lambda cfg: "/mgmt")
    monkeypatch.setattr(dep, "log", lambda *a, **k: None)
    monkeypatch.setattr(dep, "_inject_pubkey", lambda *a: True)
    monkeypatch.setattr(dep, "_inject_bastion_jump", lambda *a: True)
    monkeypatch.setattr(dep, "_inject_windows_pubkey", lambda *a: False)
    with pytest.raises(RuntimeError, match="winvisitor0"):
        dep.inject_traffic_key(SimpleNamespace(experiment_name="e", environment_spec="x"), "1.2.3.4",
                               SimpleNamespace(mhbench_dir=tmp_path))
