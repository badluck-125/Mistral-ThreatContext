"""Run the ThreatContext IoC agent live over the evaluation cases.

Requires MISTRAL_API_KEY (pay-as-you-go active on the workspace) and, for a
deployed agent, the deployment to be live. Scores each case by set comparison
of (ioc_type, normalized ioc_content) against the expected IoCs.

Objectives (see evaluation/README section of the project README):
- schema conformance: 100% of cases answer with a valid IoCReport
- average F1 over all cases: at least 0.8
- every trap case: F1 at least 0.7

Usage:
  uv run --env-file .env python scripts/run_eval.py [--deployed]
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from mistralai import agents

from threatcontext.models import IoCReport

CASES_PATH = Path(__file__).parent.parent / "evaluation" / "test_cases.json"
AGENT_NAME = "threatcontext-ioc-agent"


def normalize(content: str) -> str:
    return content.strip().strip("/").lower()


def to_set(report: IoCReport) -> set[tuple[str, str]]:
    return {(ioc.ioc_type, normalize(ioc.ioc_content)) for ioc in report.ioc_found}


def f1(found: set[tuple[str, str]], expected: set[tuple[str, str]]) -> float:
    if not found and not expected:
        return 1.0
    if not found or not expected:
        return 0.0
    overlap = len(found & expected)
    precision = overlap / len(found)
    recall = overlap / len(expected)
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


async def run_case(case: dict, deployed: bool) -> tuple[dict, IoCReport | None, str | None]:
    prompt = json.dumps({k: case[k] for k in ("request_type", "exploit_type", "exploit_content", "point_of_interest", "sample")})
    if deployed:
        agent = agents.Agent.load_from(agent_name=AGENT_NAME)
        state = await agent.run(prompt, output_type=IoCReport)
    else:
        from main import agent

        state = await agent.run(prompt)
    match state:
        case agents.Completed(output=IoCReport() as report):
            return case, report, None
        case agents.Completed(output=agents.InvalidOutput(error=error)):
            return case, None, f"invalid output: {error}"
        case _:
            return case, None, f"no answer: {state}"


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deployed", action="store_true", help="call the deployed agent instead of the local one")
    args = parser.parse_args()

    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    results = await asyncio.gather(*(run_case(case, args.deployed) for case in cases))

    schema_failures = 0
    scores: list[tuple[dict, float]] = []
    for case, report, error in results:
        if report is None:
            schema_failures += 1
            print(f"[FAIL ] {case['id']}: {error}")
            scores.append((case, 0.0))
            continue
        expected_set = {(i["ioc_type"], normalize(i["ioc_content"])) for i in case["expected"]}
        score = f1(to_set(report), expected_set)
        scores.append((case, score))
        missing = expected_set - to_set(report)
        invented = to_set(report) - expected_set
        flag = "TRAP " if case["trap"] else "case "
        detail = []
        if missing:
            detail.append(f"missing={sorted(missing)}")
        if invented:
            detail.append(f"invented={sorted(invented)}")
        print(f"[{flag}] {case['id']}: F1={score:.2f}{' ' + '; '.join(detail) if detail else ''}")

    average = sum(score for _, score in scores) / len(scores)
    worst_trap = min((score for case, score in scores if case["trap"]), default=1.0)
    print("\n--- objectives ---")
    print(f"schema conformance: {len(cases) - schema_failures}/{len(cases)} valid (objective: {len(cases)}/{len(cases)})")
    print(f"average F1: {average:.3f} (objective: >= 0.8)")
    print(f"worst trap F1: {worst_trap:.3f} (objective: >= 0.7)")
    ok = schema_failures == 0 and average >= 0.8 and worst_trap >= 0.7
    print(f"verdict: {'PASS' if ok else 'FAIL'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    asyncio.run(main())
