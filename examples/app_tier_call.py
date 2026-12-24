"""How the ThreatContext application tier calls the agent service.

The agent runs as a local service inside the ThreatContext Docker stack (only
there is the database tier reachable), and the request shrinks to identifiers:
the agent fetches the exploit and chooses the pertinent log samples itself,
through its read-only database tools.

This is exactly what the PHP /ioc-request endpoint does: POST the request JSON
to http://agent_tier:8091/analyze and read the {"ioc_found": [...]} answer.
"""

import json
import urllib.request

AGENT_SERVICE_URL = "http://localhost:8091/analyze"  # agent_tier:8091 from inside the stack


def analyze(request: dict) -> dict:
    """Send one request to the agent service and return its IoC report."""
    payload = json.dumps(request).encode("utf-8")
    http_request = urllib.request.Request(
        AGENT_SERVICE_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    # A turn with tool calls can take a while: generous timeout.
    with urllib.request.urlopen(http_request, timeout=120) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> None:
    request = {
        "request_type": "ioc_guess",
        "cve_id": "CVE-2024-1234",
        "exploit_id": 4,
        "platform": "windows",
    }
    report = analyze(request)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
