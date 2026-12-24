"""Talk to an already-running manager without owning its lifecycle."""
import asyncio
import json
from typing import Any
from urllib.parse import quote, urlsplit

import aiohttp

from ..composition import HydraSubmission
from ..submitter import SUBMITTER_HEADER, current_submitter
from .batch import ExperimentBatch


class ManagerError(RuntimeError):
    def __init__(self, status: int, detail: Any):
        self.status, self.detail = status, detail
        super().__init__(f"Arena manager returned HTTP {status}: {detail}")


class ManagerUnavailable(RuntimeError):
    pass


class ArenaClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8000", timeout: float = 60):
        parsed = urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError("ARENA_API_URL must be an HTTP(S) base URL without a query or fragment")
        self.base_url, self.timeout = base_url.rstrip("/"), timeout

    async def request(self, method: str, path: str, *, body=None, params=None, headers=None):
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.request(method, self.base_url + path, json=body,
                                           params=params, headers=headers, allow_redirects=False) as response:
                    text = await response.text()
                    try:
                        result = json.loads(text)
                    except ValueError as error:
                        raise ManagerUnavailable("Arena manager returned an unreadable response") from error
                    if not 200 <= response.status < 300:
                        raise ManagerError(response.status, result.get("detail", result) if isinstance(result, dict) else result)
                    return result
        except (aiohttp.ClientError, TimeoutError) as error:
            raise ManagerUnavailable(
                "Arena manager connection failed. Check its URL and status; a write may have reached it. "
                "Inspect experiment status before retrying a write."
            ) from error

    @staticmethod
    async def _submitter():
        """Read for each submission, so a changed gcloud login applies without a restart."""
        return {SUBMITTER_HEADER: await asyncio.to_thread(current_submitter)}

    async def plan(self, batch: ExperimentBatch):
        experiments = batch.expand()
        await self.request("POST", "/experiments/validate", body=experiments)
        existing = {e["experiment_name"] for e in await self.request("GET", "/experiments")}
        conflicts = [e["experiment_name"] for e in experiments if e["experiment_name"] in existing]
        return {"count": len(experiments), "conflicts": conflicts, "experiments": experiments}

    async def submit(self, batch: ExperimentBatch):
        submitter = await self._submitter()
        plan = await self.plan(batch)
        if plan["conflicts"]:
            raise ValueError(f"Experiment names already exist; use a new name_prefix: {plan['conflicts']}")
        outcomes = []
        halted = False
        for experiment in plan["experiments"]:
            name = experiment["experiment_name"]
            if halted:
                outcomes.append({"experiment_name": name, "outcome": "not_attempted"})
                continue
            try:
                result = await self.request("POST", "/experiments", body=experiment, headers=submitter)
                outcomes.append({"experiment_name": name, "outcome": "submitted", "result": result})
            except ManagerError as error:
                outcome = "rejected" if 400 <= error.status < 500 else "unknown"
                outcomes.append({"experiment_name": name, "outcome": outcome, "http_status": error.status,
                                 "detail": error.detail})
                halted = not 400 <= error.status < 500
            except ManagerUnavailable as error:
                outcomes.append({"experiment_name": name, "outcome": "unknown", "detail": str(error)})
                halted = True
        counts = {state: sum(item["outcome"] == state for item in outcomes)
                  for state in ("submitted", "rejected", "unknown", "not_attempted")}
        return {"count": plan["count"], "counts": counts, "outcomes": outcomes}

    @staticmethod
    def _files_body(experiments: list[HydraSubmission]):
        return {"experiments": [item.model_dump(mode="json") for item in experiments]}

    async def validate_files(self, experiments: list[HydraSubmission]):
        """Preview experiment files on the manager's machine and report names already registered."""
        preview = await self.request("POST", "/experiments/batch/validate", body=self._files_body(experiments))
        names = [item["config"]["experiment"]["experiment_name"] for item in preview["experiments"]]
        existing = {e["experiment_name"] for e in await self.request("GET", "/experiments")}
        return {**preview, "count": len(names), "conflicts": [name for name in names if name in existing]}

    async def submit_files(self, experiments: list[HydraSubmission]):
        """Queue every file or none of them; the manager validates the whole batch first."""
        submitter = await self._submitter()
        try:
            result = await self.request("POST", "/experiments/batch", body=self._files_body(experiments),
                                        headers=submitter)
        except ManagerError as error:
            if error.status < 500:
                raise
            raise ManagerUnavailable(
                f"{error}. The outcome is uncertain; list experiments before retrying this batch.") from error
        return {"count": len(result["experiments"]), **result}

    async def experiment(self, name: str):
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            raise ValueError("Supply one experiment name")
        return await self.request("GET", "/experiments/" + quote(name, safe=""))
