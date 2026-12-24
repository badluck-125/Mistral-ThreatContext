"""HTTP service exposing the ThreatContext IoC agent to the application tier.

The ThreatContext application tier (PHP today) POSTs its request here and gets
the agent's IoCReport back. Two request shapes are accepted:

- Identifier request (preferred): {"request_type": "ioc_guess",
  "cve_id": "CVE-2024-1234", "exploit_id": 4, "platform": "windows"}; the
  agent fetches the exploit and chooses the pertinent samples itself,
  through its read-only database tools.
- Full request (legacy): the complete RAG prompt with exploit_type,
  exploit_content, point_of_interest and sample inline.

Run inside the ThreatContext Docker stack:

    uv run --env-file .env uvicorn service:app --host 0.0.0.0 --port 8091
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from mistralai import agents

from main import agent
from threatcontext.models import IoCReport


class AnalyzeRequest(BaseModel):
    """One request from the ThreatContext application tier."""

    request_type: str = "ioc_guess"
    cve_id: str | None = None
    exploit_id: int | None = None
    platform: str | None = None
    exploit_type: str | None = None
    exploit_content: str | None = None
    point_of_interest: list[str] | None = None
    sample: list[Any] | None = None


app = FastAPI(title="threatcontext-ioc-agent", version="0.2.0")


@app.get("/health")
def health() -> dict[str, Any]:
    """Liveness probe for the Docker stack."""
    return {"status": "ok", "agent": agent.name, "model": agent.model}


@app.post("/analyze")
async def analyze(request: AnalyzeRequest) -> dict[str, Any]:
    """Run one agent turn and answer the IoC report, or a mapped error."""
    state = await agent.run(request.model_dump_json(exclude_none=True))
    match state:
        case agents.Completed(output=IoCReport() as report):
            return report.model_dump()
        case agents.Completed(output=agents.InvalidOutput() as invalid):
            raise HTTPException(
                status_code=502,
                detail=f"agent answered outside the IoC contract: {invalid.error}",
            )
        case _:
            raise HTTPException(status_code=502, detail=f"agent turn did not complete: {state}")
