"""Explicit manager lifecycle operations, separate from experiment teardown."""
from fastapi import APIRouter

from .dependencies import Manager

router = APIRouter()


@router.get("/manager")
async def get_manager(manager: Manager):
    return manager.manager_status()


@router.post("/manager/teardown")
async def teardown_manager(manager: Manager):
    return await manager.teardown_manager()
