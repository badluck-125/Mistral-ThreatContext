"""Offline tests for the trace-logging hook: fake points, caplog."""

import logging
from types import SimpleNamespace

import pytest

from threatcontext.tracing import TurnTraceLog, clip


@pytest.fixture
def trace(caplog):
    hook = TurnTraceLog()
    logger = logging.getLogger("threatcontext.tracing")
    logger.setLevel(logging.INFO)  # at_level does not apply it reliably under pytest 9
    caplog.at_level(logging.INFO, logger="threatcontext.tracing")  # handler level + capture window
    yield hook, caplog
    logger.setLevel(logging.NOTSET)


async def test_hook_logs_a_tool_call(trace):
    hook, caplog = trace
    call = SimpleNamespace(
        tool_call_id="c1", tool_name="list_samples", arguments={"platform": "windows"}
    )
    result = SimpleNamespace(
        tool_call_id="c1",
        tool_name="list_samples",
        arguments={"platform": "windows"},
        error=None,
        tool_result=SimpleNamespace(is_error=False, samples=[]),
    )
    await hook.pre_tool_call(None, call)
    await hook.post_tool_call(None, result)

    text = caplog.text
    assert "TOOL start" in text
    assert "list_samples" in text
    assert "TOOL done" in text
    assert "result=" in text
    assert hook.starts == {}  # the start marker is consumed


async def test_hook_logs_a_failing_tool_call(trace):
    hook, caplog = trace
    error = SimpleNamespace(code="tool_returned_error", message="No sample 123 in the database.")
    result = SimpleNamespace(
        tool_call_id="c1",
        tool_name="get_sample",
        arguments={"sample_id": 123},
        error=error,
        tool_result=SimpleNamespace(is_error=True),
    )
    await hook.post_tool_call(None, result)

    text = caplog.text
    assert "TOOL error" in text
    assert "get_sample" in text
    assert "No sample 123" in text


async def test_hook_logs_model_replies(trace):
    hook, caplog = trace
    reply = SimpleNamespace(
        text="",
        tool_calls=(SimpleNamespace(name="get_exploit", arguments={"exploit_id": 4}),),
        reasoning="step by step...",
        finish_reason="tool_call",
        usage=None,
    )
    await hook.post_llm_call(None, reply)

    text = caplog.text
    assert "LLM reply" in text
    assert "get_exploit" in text
    assert "tool_call" in text
    assert "LLM reasoning" not in text  # reasoning is DEBUG, caplog is at INFO


async def test_hook_logs_turn_boundaries(trace):
    hook, caplog = trace
    turn = SimpleNamespace(
        turn_id="t1",
        user_content=[SimpleNamespace(text='{"request_type": "ioc_guess"}')],
    )
    answer = SimpleNamespace(
        text='{"ioc_found": []}',
        tool_calls=(),
        reasoning="",
        finish_reason="stop",
        usage=None,
    )
    await hook.pre_agent_turn(None, turn)
    await hook.post_agent_turn(None, answer)

    text = caplog.text
    assert "TURN start" in text
    assert "ioc_guess" in text
    assert "TURN done" in text


def test_clip_shortens_long_values():
    assert len(clip("x" * 5000)) == 400
    assert clip({"a": 1}) == '{"a": 1}'
    assert clip("line\nbroken  value") == "line broken value"
