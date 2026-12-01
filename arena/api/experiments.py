"""Experiment HTTP endpoints; lifecycle work belongs to ExperimentManager."""
from fastapi import APIRouter, HTTPException

from ..experiment import ExperimentSpecs
from .dependencies import Manager

router = APIRouter()


@router.post("/experiments", status_code=201)
async def add_experiment(data: ExperimentSpecs, manager: Manager):
    experiment = await manager.submit(data)
    return {"experiment_name": experiment.experiment_name, "status": experiment.status}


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
    if any(e.experiment_name == experiment_name for e in manager.list()):
        raise HTTPException(status_code=503, detail="Experiment cleanup is incomplete; inspect its error and retry deletion")
    return {"experiment_name": experiment_name, "status": "cancelled"}
