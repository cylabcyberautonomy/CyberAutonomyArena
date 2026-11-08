"""AI defense: the ai-defense repo's DefenseRunner on the defender box, running one defense written as code.

`strategy` names a defense registered in ai-defense (ai_defense/defenses/); its `strategy_options` are that
defense's option levers, values only, checked by ai-defense. A defense declares its own endpoint ports, so
the arena asks ai-defense for them (`python -m ai_defense describe NAME OPTIONS`) before it routes the relay.
Telemetry reaches those ports on the box, so the engine always runs box-resident: the box plumbing (box ES,
engine shipping, launch, log collection) is llm_soc_box's, inherited. There is no box agent: the engine runs
host commands itself over SSH, with the box's key from defender_setup_access (shipped to the box at launch),
and it issues no env-actions.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import ClassVar, Literal, Optional

from pydantic import PrivateAttr, field_validator

from ....config import ExperimentManagerConfig
from ....ui_schema import PluginUISchema
from ..llm_soc.llm_soc_box import LLMSOCBoxDefenderPlugin

_DESCRIBED: dict[tuple, dict] = {}  # (python, code dir, defense, options) -> ai-defense's description


def describe_defense(python: Path, code_dir: Path, name: str, options: dict) -> dict:
    """ai-defense's description of one defense: name, description, endpoints, options. Raises
    ValueError with ai-defense's reason for an unknown defense or bad options."""
    key = (str(python), str(code_dir), name, json.dumps(options, sort_keys=True))
    if key not in _DESCRIBED:
        r = subprocess.run([str(python), "-m", "ai_defense", "describe", name, json.dumps(options)],
                           cwd=str(code_dir), capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise ValueError(f"ai-defense refused defense {name!r}: {(r.stderr or r.stdout).strip()[-1000:]}")
        _DESCRIBED[key] = json.loads(r.stdout)
    return _DESCRIBED[key]


def _sibling_checkout() -> Optional[tuple[Path, Path]]:
    """ai-defense checked out beside the arena, for callers without the arena config (tests, conformance)."""
    code_dir = Path(__file__).resolve().parents[5] / "ai-defense"
    python = code_dir / ".venv" / "bin" / "python"
    return (python, code_dir) if python.exists() else None


class AIDefenseDefenderPlugin(LLMSOCBoxDefenderPlugin, config_type="ai_defense"):
    """ai-defense's DefenseRunner on the defender box; the strategy is a defense name."""

    type: Literal["ai_defense"]
    code_dir_field = "ai_defense_dir"
    code_python_field = "ai_defense_python"
    uses_box_agent: ClassVar[bool] = False
    uses_env_actions: ClassVar[bool] = False
    BOX_LOG_FILES: ClassVar[tuple[str, ...]] = ()
    REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "strategy"})
    strategy: str = "LLMNaiveD+R"
    # A model is a defense option (LLMNaiveD+R's `model`, in strategy_options), not a field the arena picks out.
    llm_model: Optional[str] = None

    # The defenses in ai-defense, offered in the dashboard. Any registered defense works by name; an unknown
    # one fails before the run with the list ai-defense has.
    DEFENSES: ClassVar[tuple[str, ...]] = ("LLMNaiveD+R", "PSI")

    _ports: Optional[list[int]] = PrivateAttr(default=None)

    @field_validator("llm_model")
    @classmethod
    def _no_top_level_model(cls, value):
        if value is not None:
            raise ValueError("ai_defense takes no llm_model: a model is a defense option, "
                             'e.g. "strategy_options": {"model": "..."}')
        return value

    @field_validator("strategy", mode="before")
    @classmethod
    def _normalize_strategy(cls, value):
        if isinstance(value, list):
            return value[0] if value else "LLMNaiveD+R"
        return value

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "ai_defense",
            "label": "AI defense (endpoints, ingest pipelines, stores, detection and response module)",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "flat_checkboxes",
                    "label": "Defense",
                    "key": "strategy",
                    "options": list(cls.DEFENSES),
                    "short_names": {d: d for d in cls.DEFENSES},
                }
            ],
        }

    def describe(self, cfg: Optional[ExperimentManagerConfig] = None) -> dict:
        if cfg is not None:
            python, code_dir = self._code_python(cfg), self._code_dir(cfg)
        else:
            found = _sibling_checkout()
            if found is None:
                raise ValueError("ai_defense needs the arena config (ai_defense_dir) to find ai-defense")
            python, code_dir = found
        return describe_defense(python, code_dir, self.strategy, dict(self.strategy_options or {}))

    def box_ingress(self, cfg=None) -> dict[str, list[int]]:
        """The defense's endpoint ports, from ai-defense. The relay copies every sensor request to each."""
        self._ports = [int(e["port"]) for e in self.describe(cfg)["endpoints"]]
        return {"telemetry": list(self._ports)}

    def build_config(self, experiment_name: str, env_spec, prepared) -> dict:
        built = super().build_config(experiment_name, env_spec, prepared)
        built.pop("llm_model", None)
        if self._ports is not None:  # what box_ingress routed; the engine refuses to arm on any other port
            built["telemetry_ports"] = list(self._ports)
        return built
