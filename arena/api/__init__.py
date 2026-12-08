"""Compose API routers and translate domain failures to HTTP responses."""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..experiment.errors import (
    ExperimentError, ExperimentConflict, ExperimentNotFound, InvalidExperiment, OutputArchiveError,
)
from .experiments import router as experiments_router
from .plugins import router as plugins_router

router = APIRouter()
router.include_router(plugins_router)
router.include_router(experiments_router)


async def experiment_error_handler(request: Request, error: ExperimentError):
    codes = {ExperimentConflict: 409, ExperimentNotFound: 404,
             InvalidExperiment: 422, OutputArchiveError: 500}
    return JSONResponse(status_code=codes[type(error)], content={"detail": str(error)})
