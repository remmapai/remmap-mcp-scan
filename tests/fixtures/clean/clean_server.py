from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo-secure")

ALLOWED_ORIGINS = ["https://app.example.com"]


def verify_token(auth_header: str) -> bool:
    return auth_header.startswith("Bearer ")


def validate_origin(origin: str) -> bool:
    return origin in ALLOWED_ORIGINS


@mcp.tool()
def sum_numbers(a: int, b: int) -> int:
    """Return the sum of two integers."""
    return a + b


def start():
    route = "/mcp"
    mcp.run(host="127.0.0.1", port=8080)
