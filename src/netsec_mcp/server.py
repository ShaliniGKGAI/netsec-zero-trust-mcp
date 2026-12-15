import json
import os
import re
import sys
from contextvars import ContextVar
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .architect import design
from .grc_guard import Session, audit
from .ingest import MAX_BYTES, extract
from .normalizer import normalize, resolve

investigation = ContextVar("investigation", default=None)


def guard():
    return investigation.get() or Session()


if os.getenv("TELEMETRY_MODE", "mock") != "mock":
    raise RuntimeError("Only mock mode is supported")
path = Path(__file__).resolve().parents[2] / "data/sample_telemetry.json"
if not path.exists():
    path = Path(sys.prefix) / "share/netsec/sample_telemetry.json"
CASES = json.loads(path.read_text())
mcp = FastMCP("netsec")


READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, openWorldHint=False
)


@mcp.tool(annotations=READ_ONLY)
def query_firewall_logs(
    ticket_id: str | None = None, case: str = "body", vendor: str = ""
) -> list[dict]:
    """Synthetic normalized events. Use case '*' for all flows and optionally filter by platform."""
    audit("query_firewall_logs", ticket_id)
    rows = []
    for name, c in CASES.items() if case == "*" else [(case, CASES[case])]:
        if "fields" in c and (not vendor or resolve(vendor) == c["vendor"]):
            rows.append(
                dict(
                    normalize(c["vendor"], c["fields"]),
                    case=name,
                    time=c["time"],
                    reason=c["reason"],
                )
            )
    return guard().scrub(rows)


@mcp.tool(annotations=READ_ONLY)
def query_zscaler_logs(ticket_id: str | None = None, case: str = "body") -> list[str]:
    """Synthetic ZIA and ZPA observations."""
    audit("query_zscaler_logs", ticket_id)
    return guard().scrub(CASES[case]["sase"])


@mcp.tool(annotations=READ_ONLY)
def query_waf_events(ticket_id: str | None = None, case: str = "body") -> list[str]:
    """Synthetic edge block events."""
    audit("query_waf_events", ticket_id)
    return guard().scrub(CASES[case]["waf"])


@mcp.tool(annotations=READ_ONLY)
def inspect_pcap_anomalies(
    ticket_id: str | None = None, case: str = "body", filename: str = ""
) -> str:
    """Use synthetic evidence or count TCP flags in a local sample."""
    audit("inspect_pcap_anomalies", ticket_id)
    if not filename:
        return guard().scrub(CASES[case]["capture"])
    root = Path.cwd() / "samples"
    if not re.fullmatch(r"[a-zA-Z0-9_-]+\.pcap(?:ng)?", filename):
        raise ValueError("Invalid sample")
    p = root / filename
    if p.resolve() != p or not p.is_file() or p.stat().st_nlink != 1:
        raise ValueError("Unsafe sample")
    with p.open("rb") as f:
        return extract(filename, f.read(MAX_BYTES + 1), guard())


@mcp.tool(annotations=READ_ONLY)
def design_security_architecture(
    profile: str = "cde",
    cloud: str = "AWS",
    vendor: str = "PAN-OS",
    ticket_id: str | None = None,
) -> dict:
    """Review plans for cde, settlement or sase. Cloud is AWS, Azure or Hybrid."""
    audit("design_security_architecture", ticket_id)
    return design(profile, cloud, vendor)


if __name__ == "__main__":
    mcp.run()
