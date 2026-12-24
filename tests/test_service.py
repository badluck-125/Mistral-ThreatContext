"""Offline tests for the HTTP service: scripted model, no API key, no database."""

import pytest
from fastapi.testclient import TestClient
from mistralai import agents

import main
import service


@pytest.fixture(autouse=True)
def no_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.delenv("MISTRAL_CLIENT_API_KEY", raising=False)


def test_health() -> None:
    client = TestClient(service.app)
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["agent"] == "threatcontext-ioc-agent"
    assert body["model"] == "magistral-medium-latest"


def test_analyze_returns_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    model = agents.testing.ScriptedModel(
        [
            agents.testing.reply(
                '{"ioc_found": [{"ioc_type": "ipv4-addr", "ioc_content": "51.75.31.248"}]}'
            )
        ]
    )
    monkeypatch.setattr(service, "agent", main.agent.override(model=model))
    client = TestClient(service.app)
    response = client.post(
        "/analyze",
        json={"request_type": "ioc_guess", "cve_id": "CVE-2024-1234", "exploit_id": 4, "platform": "windows"},
    )
    assert response.status_code == 200
    assert response.json() == {"ioc_found": [{"ioc_type": "ipv4-addr", "ioc_content": "51.75.31.248"}]}
    model.assert_consumed()


def test_analyze_invalid_output_maps_to_502(monkeypatch: pytest.MonkeyPatch) -> None:
    model = agents.testing.ScriptedModel(
        [agents.testing.reply('{"ioc_found": [{"ioc_type": "banana", "ioc_content": "x"}]}')]
    )
    monkeypatch.setattr(service, "agent", main.agent.override(model=model))
    client = TestClient(service.app)
    response = client.post("/analyze", json={"request_type": "ioc_guess"})
    assert response.status_code == 502
