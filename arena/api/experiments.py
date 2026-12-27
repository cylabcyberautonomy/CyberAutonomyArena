"""Experiment HTTP endpoints; lifecycle work belongs to ExperimentManager."""
import asyncio
from typing import Annotated

from fastapi import APIRouter, HTTPException
from pydantic import Discriminator, Tag, ValidationError

from ..experiment import ExperimentSpecs
from .dependencies import Manager, Submitter
from ..composition import (
    HydraSubmission, HydraBatchSubmission, HydraBatchFile,
    compose_experiment, compose_batch, batch_preview,
)

router = APIRouter()


def _accepted(experiment):
    """What the client needs to know about an experiment that was just queued."""
    answer = {"experiment_name": experiment.experiment_name, "status": experiment.status}
    if experiment.lease_seconds:
        answer["lease_expires_at"] = experiment.lease_expires_at
    return answer


def _submission_format(data):
    """Pick the one format to check, so a mistake is not reported against the other format as well."""
    if isinstance(data, dict):
        return "file" if "config" in data and "experiment_name" not in data else "direct"
    return "file" if isinstance(data, HydraSubmission) else "direct"


Submission = Annotated[
    Annotated[HydraSubmission, Tag("file")] | Annotated[ExperimentSpecs, Tag("direct")],
    Discriminator(_submission_format)]


@router.post("/experiments", status_code=201)
async def add_experiment(data: Submission, manager: Manager, submitted_by: Submitter):
    return _accepted(await manager.submit(data, submitted_by=submitted_by))


@router.post("/experiments/validate")
async def validate_experiment(data: HydraSubmission | list[dict], manager: Manager):
    """Preview one experiment file, or check a list of direct specifications. Nothing is queued."""
    from ..experiment.errors import InvalidExperiment
    if isinstance(data, list):
        return await asyncio.to_thread(_validate_specifications, data, manager.cfg)
    try:
        result = await asyncio.to_thread(compose_experiment, data, manager.cfg)
        return result.preview()
    except ValueError as error:
        raise InvalidExperiment(str(error)) from error


def _validate_specifications(payloads, cfg):
    """Apply submission's own checks to every specification without registering any of them."""
    if not 1 <= len(payloads) <= 1000:
        raise HTTPException(status_code=422, detail="Supply between 1 and 1000 experiment specifications")
    errors = []
    names = set()
    for index, payload in enumerate(payloads):
        try:
            experiment = ExperimentSpecs.model_validate(payload)
            if experiment.experiment_name in names:
                errors.append({"index": index, "detail": "Duplicate experiment name in batch"})
            names.add(experiment.experiment_name)
            experiment.resolve_plugins(cfg)
        except ValidationError as error:
            errors.append({"index": index, "errors": error.errors(include_input=False, include_context=False)})
        except ValueError as error:
            errors.append({"index": index, "detail": str(error)})
    if errors:
        raise HTTPException(status_code=422, detail=errors)
    return {"valid": True, "count": len(payloads)}


async def _batch_submission(data):
    if isinstance(data, HydraBatchFile):
        from ..experiment.errors import InvalidExperiment
        try:
            return await asyncio.to_thread(HydraBatchSubmission.load, data.batch)
        except ValueError as error:
            raise InvalidExperiment(str(error)) from error
    return data


@router.post("/experiments/batch", status_code=201)
async def add_batch(data: HydraBatchSubmission | HydraBatchFile, manager: Manager, submitted_by: Submitter):
    experiments = await manager.submit_batch(await _batch_submission(data), submitted_by=submitted_by)
    return {"experiments": [_accepted(experiment) for experiment in experiments]}


@router.post("/experiments/batch/validate")
async def validate_batch(data: HydraBatchSubmission | HydraBatchFile, manager: Manager):
    from ..experiment.errors import InvalidExperiment
    submission = await _batch_submission(data)
    try:
        return batch_preview(await asyncio.to_thread(compose_batch, submission, manager.cfg))
    except ValueError as error:
        raise InvalidExperiment(str(error)) from error


@router.post("/experiments/{experiment_name}/priority")
async def set_priority(experiment_name: str, body: dict, manager: Manager):
    try:
        priority = max(0, min(1000, int(body.get("priority"))))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail='body must be {"priority": <int>}')
    waiting = await manager.set_priority(experiment_name, priority)
    return {"experiment_name": experiment_name, "priority": priority, "requeued": waiting}


@router.post("/experiments/{experiment_name}/lease")
async def renew_lease(experiment_name: str, manager: Manager):
    experiment = await manager.leases.renew(experiment_name)
    return {"experiment_name": experiment_name, "status": experiment.status,
            "lease_expires_at": experiment.lease_expires_at}


@router.get("/experiments")
async def list_experiments(manager: Manager):
    return [experiment.flat() for experiment in manager.list()]


@router.get("/experiments/{experiment_name}")
async def get_experiment(experiment_name: str, manager: Manager):
    return manager.get(experiment_name).flat()


@router.delete("/experiments/{experiment_name}")
async def delete_experiment(experiment_name: str, manager: Manager):
    manager.get(experiment_name)
    await manager.cancel(experiment_name)
    if any(e.experiment_name == experiment_name for e in manager.list()):
        raise HTTPException(status_code=503, detail="Experiment cleanup is incomplete; inspect its error and retry deletion")
    return {"experiment_name": experiment_name, "status": "cancelled"}
