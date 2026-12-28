import asyncio
import json
import os
from pathlib import Path
import tempfile
from datetime import datetime, timezone
from typing import List, Optional

from .models import Experiment, _json_default
from ..experiment_log import register_output_root


class Registry:
    """Experiment state with atomic persistence for cleanup after a manager restart."""

    def __init__(self, path: Optional[str] = None) -> None:
        self._store: dict[str, Experiment] = {}
        self._lock = asyncio.Lock()
        self._path = Path(path) if path else None
        if self._path and self._path.exists():
            import yaml
            records = yaml.safe_load(self._path.read_text()) or []
            for metadata in records:
                experiment = Experiment.from_metadata(metadata)
                self._store[experiment.experiment_name] = experiment
                register_output_root(experiment.experiment_name, metadata["experiment"].get("output_dir"))

    def _persist(self):
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=self._path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                json.dump([experiment.metadata for experiment in self._store.values()],
                          stream, default=_json_default)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, self._path)
            finally:
                temporary.unlink(missing_ok=True)

    def load(self) -> List[Experiment]:
        return list(self._store.values())

    async def add(self, experiment: Experiment) -> None:
        async with self._lock:
            if experiment.experiment_name in self._store:
                raise ValueError(f"Experiment '{experiment.experiment_name}' already exists")
            self._store[experiment.experiment_name] = experiment
            self._persist()

    async def add_many(self, experiments: List[Experiment]) -> None:
        """Persist a new batch together, restoring memory if persistence fails."""
        async with self._lock:
            names = [experiment.experiment_name for experiment in experiments]
            if len(set(names)) != len(names) or any(name in self._store for name in names):
                raise ValueError("Batch experiment names must be unique and must not already exist")
            previous = dict(self._store)
            self._store.update((experiment.experiment_name, experiment) for experiment in experiments)
            try:
                self._persist()
            except BaseException:
                self._store = previous
                raise

    async def update(self, experiment: Experiment) -> None:
        async with self._lock:
            if experiment.experiment_name not in self._store:
                raise KeyError(f"Experiment '{experiment.experiment_name}' not found")
            experiment.updated_at = datetime.now(timezone.utc)
            self._store[experiment.experiment_name] = experiment
            self._persist()

    async def remove(self, experiment_name: str) -> None:
        async with self._lock:
            self._store.pop(experiment_name, None)
            self._persist()

    async def clear(self) -> None:
        async with self._lock:
            self._store.clear()
            self._persist()

    def get(self, experiment_name: str) -> Experiment:
        return self._store[experiment_name]
