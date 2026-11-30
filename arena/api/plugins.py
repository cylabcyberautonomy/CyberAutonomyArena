"""Discover public plugin schemas and environment topology specifications."""

from fastapi import APIRouter

from ..attacker import AttackerPlugin
from ..defender import DefenderPlugin

router = APIRouter()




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
