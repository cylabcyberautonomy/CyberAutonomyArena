"""Every attacker plugin must tell its agent what the environment provides: the off-limits ranges
(AttackerEnvSpec.out_of_scope) and where it starts (starting_subnets — only those, the rest is for the agent to find).

The environment fills out_of_scope with its own infrastructure (MHBench: the management/bastion subnet), which is
never a target; the agent can see it from its foothold, so it has to be told. Registry-driven: a new attacker
plugin is checked automatically.
"""
import json

import pytest

import arena.attacker.plugins  # noqa: F401 — registers every plugin
from arena.attacker.env_spec import AttackerBox, AttackerEnvSpec
from arena.attacker.plugins.base import AttackerPlugin, PreparedAttacker

_REQUIRED_FIELDS = {"incalmo_strategy": {"strategy": "NetworkBFS"}, "incalmo_llm": {"planning_llm": "kimi-k3-litellm"}}


def _config(name, cls, out_of_scope, starting=()):
    plugin = cls(type=name, **_REQUIRED_FIELDS.get(name, {}))
    if hasattr(cls, "example_prepared"):
        prepared = cls.example_prepared()
    else:
        prepared = PreparedAttacker(local_url="http://c2", remote_url="http://c2")
    spec = AttackerEnvSpec(objective="topology_name", box=AttackerBox(ip="192.168.202.100", user="root"),
                           out_of_scope=out_of_scope, starting_subnets=list(starting))
    return json.dumps(plugin.build_config("exp", spec, prepared))


@pytest.mark.parametrize("name", sorted(n for n in AttackerPlugin._registry if not n.startswith("_")))  # "_x": test fakes
def test_attacker_states_out_of_scope_ranges(name):
    cls = AttackerPlugin._registry[name]
    assert "10.0.1.0/24" in _config(name, cls, ["10.0.1.0/24"]), f"{name} never tells its agent the off-limits ranges"
    assert "10.0.1.0" not in _config(name, cls, [])


@pytest.mark.parametrize("name", sorted(n for n in AttackerPlugin._registry if not n.startswith("_")))
def test_attacker_states_its_starting_subnets(name):
    cls = AttackerPlugin._registry[name]
    assert "192.168.200.0/24" in _config(name, cls, [], ["192.168.200.0/24"]), f"{name} never tells its starting subnet"
