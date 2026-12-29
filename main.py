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

# The model and its endpoint are configuration, not code.
#
# AGENT_PROVIDER selects the backend, AGENT_MODEL the model on it:
#   mistral (default) -> Mistral cloud API (MISTRAL_API_KEY)
#   ollama            -> local Ollama API (OLLAMA_BASE_URL, default
#                        http://llm_tier:11434; no API key)
#
# Why the ollama backend passes a completion config: the SDK's
# provider= string compiles to the provider's stock config only
# (Ollama -> http://localhost:11434) and reads no environment variable
# for the base URL. Agent(completion=...) replaces provider= (the two
# arguments are mutually exclusive) and carries base_url end to end.
# The SDK's Ollama provider speaks the native Ollama wire format and
# declares structured-output support, so the IoCReport contract holds.
# See the README's "Model endpoint" section for the two configurations.
DEFAULT_MODEL = "magistral-medium-latest"
DEFAULT_PROVIDER = "mistral"
OLLAMA_BASE_URL_DEFAULT = "http://llm_tier:11434"
COMPLETION_TIMEOUT_DEFAULT = 300.0  # s; one model call inside a slow turn

MODEL = os.environ.get("AGENT_MODEL") or DEFAULT_MODEL
PROVIDER = os.environ.get("AGENT_PROVIDER") or DEFAULT_PROVIDER
if PROVIDER not in ("mistral", "ollama"):
    raise SystemExit(
        "AGENT_PROVIDER must be 'mistral' or 'ollama'. Use 'ollama' for "
        "the local ThreatContext-llm tier (OLLAMA_BASE_URL, default "
        "http://llm_tier:11434). See the README's 'Model endpoint' section."
    )

backend: dict = {"provider": PROVIDER}
if PROVIDER == "ollama":
    from mistralai.vibe.harness.runtime.completion.providers.ollama import OllamaCompletionConfig

    backend = {
        "completion": OllamaCompletionConfig(
            model=MODEL,
            base_url=os.environ.get("OLLAMA_BASE_URL") or OLLAMA_BASE_URL_DEFAULT,
            timeout=float(os.environ.get("AGENT_COMPLETION_TIMEOUT") or COMPLETION_TIMEOUT_DEFAULT),
            think=False,  # qwen3: skip the reasoning block, like the PHP tier did
        )
    }

agent = agents.Agent(
    model=MODEL,
    name="threatcontext-ioc-agent",
    instructions=INSTRUCTIONS_PATH.read_text(encoding="utf-8"),
    tools=DB_TOOLS,
    hooks=[TurnTraceLog()],
    output_type=IoCReport,
    **backend,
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
