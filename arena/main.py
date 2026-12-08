"""Assemble the Arena application and own its startup/shutdown lifespan."""
from contextlib import asynccontextmanager
import logging
import os

from fastapi import FastAPI

from .api import router, experiment_error_handler
from .config import ExperimentManagerConfig
from .experiment.errors import ExperimentError
from .experiment.manager import ExperimentManager


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger(__name__).warning(
        "arena starting (config=%s)", os.environ.get("EXPERIMENT_MANAGER_CONFIG", "<default config.yaml>"))
    manager = ExperimentManager(ExperimentManagerConfig.load())
    await manager.start()
    app.state.manager = manager
    try:
        yield
    finally:
        await manager.close()


def create_app() -> FastAPI:
    app = FastAPI(title="Experiment Manager", lifespan=lifespan)
    app.add_exception_handler(ExperimentError, experiment_error_handler)
    app.include_router(router)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("arena.main:app", reload=True)
