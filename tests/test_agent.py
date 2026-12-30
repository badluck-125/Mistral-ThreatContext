import importlib

import pytest
from mistralai import agents

import main as main_module
from main import DB_TOOLS, INSTRUCTIONS_PATH, agent
from threatcontext.models import IoC, IoCReport


@pytest.fixture(autouse=True)
def no_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.delenv("MISTRAL_CLIENT_API_KEY", raising=False)


async def test_valid_reply_parses_into_ioc_report() -> None:
    model = agents.testing.ScriptedModel(
        [
            agents.testing.reply(
                '{"ioc_found": [{"ioc_type": "ipv4-addr", "ioc_content": "51.75.31.248"},'
                ' {"ioc_type": "url", "ioc_content": "https://51.75.31.248/agentZxdF8"}]}'
            )
        ]
    )

    state = await agent.override(model=model).run('{"request_type": "ioc_guess"}')

    assert isinstance(state, agents.Completed), state
    assert state.output == IoCReport(
        ioc_found=[
            IoC(ioc_type="ipv4-addr", ioc_content="51.75.31.248"),
            IoC(ioc_type="url", ioc_content="https://51.75.31.248/agentZxdF8"),
        ]
    )
    assert state.tool_calls == ()
    model.assert_consumed()


async def test_empty_ioc_found_parses() -> None:
    model = agents.testing.ScriptedModel([agents.testing.reply('{"ioc_found": []}')])

    state = await agent.override(model=model).run('{"request_type": "ioc_guess"}')

    assert isinstance(state, agents.Completed), state
    assert state.output == IoCReport(ioc_found=[])
    model.assert_consumed()


async def test_unknown_ioc_type_is_rejected() -> None:
    model = agents.testing.ScriptedModel(
        [agents.testing.reply('{"ioc_found": [{"ioc_type": "banana", "ioc_content": "x"}]}')]
    )

    state = await agent.override(model=model).run('{"request_type": "ioc_guess"}')

    assert isinstance(state, agents.Completed), state
    assert isinstance(state.output, agents.InvalidOutput)
    model.assert_consumed()


async def test_every_stix_type_in_instructions_is_accepted() -> None:
    valid_types = list(IoC.model_fields["ioc_type"].annotation.__args__)
    for ioc_type in valid_types:
        model = agents.testing.ScriptedModel(
            [agents.testing.reply(f'{{"ioc_found": [{{"ioc_type": "{ioc_type}", "ioc_content": "x"}}]}}')]
        )
        state = await agent.override(model=model).run('{"request_type": "ioc_guess"}')
        assert isinstance(state, agents.Completed), state
        assert isinstance(state.output, IoCReport), (ioc_type, state.output)
        model.assert_consumed()


def test_instructions_carry_the_threatcontext_contract() -> None:
    instructions = INSTRUCTIONS_PATH.read_text(encoding="utf-8")
    assert "ioc_guess" in instructions
    assert "Never execute the exploit content code" in instructions
    assert "a sample never displays the use of" in instructions
    assert '"ioc_found"' in instructions
    for ioc_type in IoC.model_fields["ioc_type"].annotation.__args__:
        assert ioc_type in instructions


def test_instructions_carry_the_tool_workflow() -> None:
    instructions = INSTRUCTIONS_PATH.read_text(encoding="utf-8")
    for tool_name in ("get_cve", "get_exploit", "list_platforms", "list_samples", "get_sample"):
        assert tool_name in instructions, tool_name
    # The platform value is the entry point to the sample catalogue.
    assert "platform" in instructions


def test_agent_configuration() -> None:
    assert agent.model == "magistral-medium-latest"
    assert agent.name == "threatcontext-ioc-agent"


def test_agent_has_database_tools() -> None:
    # The Agent object does not expose its tools publicly, so verify the list
    # that main.py passes to agents.Agent(tools=...): same source of truth,
    # no dependency on SDK internals.
    assert len(DB_TOOLS) == 5
    tools_repr = " ".join(
        " ".join(part for part in (getattr(tool, "__name__", None), str(tool)) if part)
        for tool in DB_TOOLS
    )
    for name in ("get_cve", "get_exploit", "list_platforms", "list_samples", "get_sample"):
        assert name in tools_repr, (name, tools_repr)


def test_model_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_MODEL", "mistral-small-latest")
    try:
        reloaded = importlib.reload(main_module)
        assert reloaded.MODEL == "mistral-small-latest"
        assert reloaded.PROVIDER == "mistral"
        assert reloaded.agent.model == "mistral-small-latest"
    finally:
        monkeypatch.delenv("AGENT_MODEL", raising=False)
        importlib.reload(main_module)


def test_provider_is_fixed_mistral(monkeypatch: pytest.MonkeyPatch) -> None:
    # The provider is not configurable: this agent runs on the Mistral
    # cloud API only (a local Ollama variant is a separate project).
    # AGENT_PROVIDER is not read anymore, whatever it holds.
    monkeypatch.setenv("AGENT_PROVIDER", "ollama")
    try:
        reloaded = importlib.reload(main_module)
        assert reloaded.PROVIDER == "mistral"
    finally:
        monkeypatch.delenv("AGENT_PROVIDER", raising=False)
        importlib.reload(main_module)
