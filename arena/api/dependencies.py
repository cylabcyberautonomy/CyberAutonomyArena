"""Resolve the manager belonging to the application serving this request."""
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from ..experiment.manager import ExperimentManager
from ..submitter import SUBMITTER_HEADER, normalize_submitter


def get_manager(request: Request) -> ExperimentManager:
    return request.app.state.manager


def get_submitter(request: Request) -> str:
    try:
        return normalize_submitter(request.headers.get(SUBMITTER_HEADER))
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


Manager = Annotated[ExperimentManager, Depends(get_manager)]
Submitter = Annotated[str, Depends(get_submitter)]
