"""Resolve the manager belonging to the application serving this request."""
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from ..experiment.manager import ExperimentManager
from ..submitter import LoginCheckUnavailable, verified_submitter


def get_manager(request: Request) -> ExperimentManager:
    return request.app.state.manager


def get_submitter(request: Request) -> str:
    """The person whose gcloud login came with the request. Every route that queues experiments needs it."""
    try:
        return verified_submitter(request.headers.get("authorization"))
    except LoginCheckUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error), headers={"WWW-Authenticate": "Bearer"}) from error


Manager = Annotated[ExperimentManager, Depends(get_manager)]
Submitter = Annotated[str, Depends(get_submitter)]
