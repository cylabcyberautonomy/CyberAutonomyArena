"""Discover public plugin schemas and environment topology specifications."""

import asyncio

from fastapi import APIRouter, HTTPException

from ..attacker import AttackerPlugin
from ..defender import DefenderPlugin
from ..environment import EnvironmentPlugin, build_environment
from .dependencies import Manager

router = APIRouter()


@router.get("/plugin-configs")
async def plugin_configs():
    """Machine-readable runtime schemas for all registered plugins, including API-only plugins."""
    return {role: {name: plugin.model_json_schema() for name, plugin in base.registered_plugins().items()}
            for role, base in (("attacker", AttackerPlugin), ("defender", DefenderPlugin),
                               ("environment", EnvironmentPlugin))}


@router.get("/environment-specs")
async def environment_specs(manager: Manager, environment_plugin: str = "mhbench"):
    try:
        environment = build_environment({"environment_plugin": environment_plugin, "environment_spec": ""})
        return await asyncio.to_thread(environment.list_specs, manager.cfg)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except NotImplementedError as error:
        raise HTTPException(status_code=501, detail=str(error)) from error




@router.get("/plugin-schemas")
async def plugin_schemas():
    def schemas(base):
        out = {}
        for name, plugin in base.registered_plugins().items():
            try:
                out[name] = dict(plugin.ui_schema())
            except NotImplementedError:
                pass
        return out

    return {"attacker": schemas(AttackerPlugin), "defender": schemas(DefenderPlugin)}
