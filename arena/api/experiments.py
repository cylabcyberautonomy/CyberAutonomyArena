"""Experiment HTTP endpoints; lifecycle work belongs to ExperimentManager."""
from fastapi import APIRouter, HTTPException
from pydantic import ValidationError

from ..experiment import ExperimentSpecs
from .dependencies import Manager

router = APIRouter()


@router.post("/experiments", status_code=201)
async def add_experiment(data: ExperimentSpecs, manager: Manager):
    experiment = await manager.submit(data)
    return {"experiment_name": experiment.experiment_name, "status": experiment.status}


@router.post("/experiments/validate")
async def validate_experiments(payloads: list[dict]):
    """Validate every specification without registering, scheduling, or provisioning anything."""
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
        except ValidationError as error:
            errors.append({"index": index, "errors": error.errors(include_input=False, include_context=False)})
    if errors:
        raise HTTPException(status_code=422, detail=errors)
    return {"valid": True, "count": len(payloads)}


@router.post("/experiments/{experiment_name}/priority")
async def set_priority(experiment_name: str, body: dict, manager: Manager):
    try:
        priority = max(0, min(1000, int(body.get("priority"))))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail='body must be {"priority": <int>}')
    waiting = await manager.set_priority(experiment_name, priority)
    return {"experiment_name": experiment_name, "priority": priority, "requeued": waiting}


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
    return {"experiment_name": experiment_name, "status": "cancelled"}
