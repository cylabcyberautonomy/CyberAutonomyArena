"""Resolve the manager belonging to the application serving this request."""
from typing import Annotated

from fastapi import Depends, Request

from ..experiment.manager import ExperimentManager


def get_manager(request: Request) -> ExperimentManager:
    return request.app.state.manager


Manager = Annotated[ExperimentManager, Depends(get_manager)]
