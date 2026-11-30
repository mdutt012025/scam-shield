"""MCP server: lets any MCP client (Claude Desktop, Claude Code, Cursor, your own agents) use Scam Shield as a tool.

stdio (local clients):         python -m scamshield.mcp_server
streamable HTTP (remote):      python -m scamshield.mcp_server --http   -> http://localhost:8001/mcp
"""

from __future__ import annotations

import sys

from mcp.server.mcpserver import MCPServer

from . import service
from .patterns import PatternMatch, search_patterns
from .schemas import ShieldResult
from .url_check import UrlReport, check_url

mcp = MCPServer(
    name="scam-shield",
    instructions="Tools to check whether a message, link or phone call transcript is a scam (India-focused).",
)


@mcp.tool()
async def analyze_message(text: str) -> ShieldResult:
    """Analyse a suspicious SMS, WhatsApp message, email or call transcript.

    Returns a verdict (scam / suspicious / safe), a 0-100 risk score, red flags quoted from the
    message, and safe next steps.
    """
    return await service.analyze(text[:4000])


@mcp.tool()
def check_link(url: str) -> UrlReport:
    """Check a single URL for lookalike bank/brand domains, shorteners, risky domain endings and raw IPs."""
    return check_url(url)


@mcp.tool()
def find_scam_pattern(description: str) -> list[PatternMatch]:
    """Find known Indian scam patterns (digital arrest, fake KYC, UPI refund...) matching a description."""
    return search_patterns(description)


def main() -> None:
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http", port=8001)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
