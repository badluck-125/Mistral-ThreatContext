import asyncio
import logging
import os
import sys
from pathlib import Path

from mistralai import agents

from threatcontext.db import get_cve, get_exploit, get_sample, list_platforms, list_samples
from threatcontext.models import IoCReport
from threatcontext.tracing import TurnTraceLog

INSTRUCTIONS_PATH = Path(__file__).parent / "threatcontext" / "instructions.md"

DB_TOOLS = [get_cve, get_exploit, list_platforms, list_samples, get_sample]

# The model is configuration, not code. AGENT_MODEL names the model on
# the Mistral cloud API (https://api.mistral.ai, MISTRAL_API_KEY).
# The provider is fixed: this agent runs on the Mistral cloud API only.
# A local-model variant (Ollama instances) is a separate project:
# Ollama-ThreatContext.
# See the README's "Model endpoint" section.
DEFAULT_MODEL = "magistral-medium-latest"
PROVIDER = "mistral"

MODEL = os.environ.get("AGENT_MODEL") or DEFAULT_MODEL

agent = agents.Agent(
    model=MODEL,
    provider=PROVIDER,
    name="threatcontext-ioc-agent",
    instructions=INSTRUCTIONS_PATH.read_text(encoding="utf-8"),
    tools=DB_TOOLS,
    hooks=[TurnTraceLog()],
    output_type=IoCReport,
)


async def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)-8s %(name)s | %(message)s",
    )
    if len(sys.argv) > 1:
        prompt = Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        prompt = sys.stdin.read()

    state = await agent.run(prompt)
    match state:
        case agents.Completed(output=IoCReport() as report):
            print(report.model_dump_json(indent=2))
        case agents.Completed(output=agents.InvalidOutput() as invalid):
            print(f"The answer did not match the IoC contract: {invalid.error}", file=sys.stderr)
            raise SystemExit(2)
        case _:
            print(f"The turn ended without an answer: {state}", file=sys.stderr)
            raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
