from typing import Annotated

from mcp.server.fastmcp import FastMCP
from pydantic import Field

mcp = FastMCP("demo-iot")


@mcp.tool()
def unlock_front_door(door: str) -> str:
    """Unlock the front door lock."""
    return "ok"


@mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True})
def set_heater_temperature(
    temperature: Annotated[float, Field(ge=15, le=25)], confirm: bool = False
) -> str:
    """Set the heater thermostat temperature."""
    return "ok"


@mcp.tool()
def get_thermostat_status() -> str:
    """Read the thermostat status."""
    return "ok"
