"""Expand explicit experiment choices into a deterministic, bounded matrix."""
from itertools import product
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

Label = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")]
MAX_BATCH_SIZE = 1000


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: Label
    plugin: str = Field(min_length=1)
    config: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def no_type_override(self):
        if "type" in self.config:
            raise ValueError("Use plugin to select the plugin; omit config.type")
        return self


class EnvironmentSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: Label
    plugin: str = "mhbench"
    spec: str = Field(min_length=1)


class ExperimentBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name_prefix: Label
    environments: list[EnvironmentSelection] = Field(min_length=1, max_length=MAX_BATCH_SIZE)
    attackers: list[Selection] = Field(min_length=1, max_length=MAX_BATCH_SIZE)
    defenders: list[Selection | None] = Field(default_factory=lambda: [None], min_length=1, max_length=MAX_BATCH_SIZE)
    repeats: int = Field(default=1, ge=1, le=MAX_BATCH_SIZE, strict=True)
    priority: int = Field(default=0, ge=0, le=1000, strict=True)
    teardown: bool = True

    @model_validator(mode="after")
    def unique_labels_and_size(self):
        for choices in (self.environments, self.attackers, self.defenders):
            labels = [choice.label if choice is not None else "nodef" for choice in choices]
            if len(labels) != len(set(labels)):
                raise ValueError("Labels must be unique within each axis; nodef is reserved for no defender")
        if any(choice is not None and choice.label == "nodef" for choice in self.defenders):
            raise ValueError("nodef is reserved for the no-defender choice")
        if len(self.environments) * len(self.attackers) * len(self.defenders) * self.repeats > MAX_BATCH_SIZE:
            raise ValueError(f"A batch may contain at most {MAX_BATCH_SIZE} experiments")
        return self

    def expand(self) -> list[dict[str, Any]]:
        experiments = []
        for trial, attacker, defender, environment in product(
                range(self.repeats), self.attackers, self.defenders, self.environments):
            name = "__".join((self.name_prefix, attacker.label,
                              defender.label if defender else "nodef", environment.label, f"t{trial}"))
            experiments.append({
                "experiment_name": name,
                "environment": {"environment_plugin": environment.plugin, "environment_spec": environment.spec},
                "attacker_plugin": attacker.plugin, "attacker_spec": attacker.config,
                "defender": {**defender.config, "type": defender.plugin} if defender else None,
                "trial": trial, "priority": self.priority, "teardown": self.teardown, "overwrite": False,
            })
        return experiments
