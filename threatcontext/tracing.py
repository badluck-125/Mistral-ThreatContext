"""Trace logging: one log line per model call and per tool call of every turn.

The hook attaches to the agent (main.py) and writes through Python
logging to stdout, so the trace lands wherever the agent runs:

    docker logs -f ThreatContext-agent                     # ThreatContext stack
    uv run --env-file .env python main.py request.json     # CLI

LOG_LEVEL sets the verbosity (default INFO; DEBUG adds the model's
reasoning blocks). The hook never changes the agent's behaviour: every
point returns None, which continues unchanged.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from pydantic import Field

from mistralai import agents

log = logging.getLogger(__name__)

CLIP = 400


def clip(value: Any, limit: int = CLIP) -> str:
    """One line, limited length: the shape of every trace message."""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, default=repr)
        except (TypeError, ValueError):
            value = repr(value)
    value = " ".join(value.split())
    return value if len(value) <= limit else value[: limit - 3] + "..."


class TurnTraceLog(agents.Hook):
    """Log the model calls, the tool calls and the answers of each turn."""

    # tool_call_id -> pre_tool_call time, to measure each call's duration
    starts: dict[str, float] = Field(default_factory=dict)

    async def pre_agent_turn(self, ctx, turn) -> None:
        texts = [getattr(block, "text", "") for block in turn.user_content]
        request = " ".join(text for text in texts if text) or turn.user_content
        log.info("TURN start | request=%s", clip(request))

    async def post_llm_call(self, ctx, reply) -> None:
        calls = [f"{call.name}({clip(call.arguments, 160)})" for call in reply.tool_calls]
        log.info(
            "LLM reply | finish=%s | text=%s | tool_calls=%s | usage=%s",
            reply.finish_reason,
            clip(reply.text) or "''",
            calls if calls else "[]",
            clip(reply.usage) if reply.usage is not None else "unreported",
        )
        if reply.reasoning:
            log.debug("LLM reasoning | %s", clip(reply.reasoning, 2000))

    async def pre_tool_call(self, ctx, call) -> None:
        self.starts[call.tool_call_id] = time.monotonic()
        log.info("TOOL start | %s(%s)", call.tool_name, clip(call.arguments, 200))

    async def post_tool_call(self, ctx, result) -> None:
        started = self.starts.pop(result.tool_call_id, None)
        duration = f"{time.monotonic() - started:.3f}s" if started is not None else "?"
        if result.error is not None or getattr(result.tool_result, "is_error", False):
            reason = (
                result.error.message if result.error is not None else result.tool_result
            )
            log.warning(
                "TOOL error | %s(%s) | %s | %s",
                result.tool_name,
                clip(result.arguments, 200),
                duration,
                clip(reason),
            )
            return
        log.info(
            "TOOL done | %s | %s | result=%s",
            result.tool_name,
            duration,
            clip(result.tool_result),
        )

    async def post_agent_turn(self, ctx, answer) -> None:
        log.info("TURN done | finish=%s | answer=%s", answer.finish_reason, clip(answer.text, 2000))
