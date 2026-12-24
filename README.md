# threatcontext-ioc-agent

ThreatContext IoC analyst agent, built with the [Mistral Agents SDK](https://docs.mistral.ai/studio/agents/overview).

The agent receives one message per run: the ThreatContext application tier's RAG prompt, a JSON
object with `request_type`, `exploit_type`, `exploit_content` and optionally `point_of_interest`
and `sample`. It reasons over the exploit code (which it never executes) and the normal-behaviour
log samples, and answers with exactly:

```json
{"ioc_found": [{"ioc_type": "ipv4-addr", "ioc_content": "51.75.31.248"}]}
```

`ioc_type` is constrained to the 18 STIX 2.1 cyber-observable types listed in
[`threatcontext/instructions.md`](threatcontext/instructions.md): the answer is validated against
that schema before it reaches the caller. The agent's system prompt is the ThreatContext model
file, kept verbatim in `threatcontext/instructions.md`.

## Project layout

| Path | Role |
| --- | --- |
| `main.py` | The `agent` (model `magistral-medium-latest`, structured output) and a CLI runner |
| `threatcontext/instructions.md` | The ThreatContext model file, used verbatim as the system prompt |
| `threatcontext/models.py` | `IoCReport`/`IoC` Pydantic models enforcing the answer contract |
| `examples/app_tier_call.py` | How the application tier calls the deployed agent |
| `tests/test_agent.py` | Offline tests (scripted model, no API key, no cost) |
| `evaluation/test_cases.json` | 20 evaluation cases, 10 of them traps |
| `scripts/run_eval.py` | Live evaluation runner and its pass/fail verdict |

## Local use

```bash
uv sync
uv run pytest                                   # offline tests, no API key needed
uv run --env-file .env python main.py prompt.json   # one RAG prompt, JSON on stdout
uv run --env-file .env agents chat              # chat with the agent
```

Set `MISTRAL_API_KEY` in `.env` (never commit it). A model call also needs API pay-as-you-go
active on the workspace.

## Deploy to Mistral Cloud (managed)

`agents deploy` registers the agent as a managed workflow and Mistral runs the worker; you keep
nothing running. It deploys the pushed commit, so push first, and it needs an API key whose user
has a workspace role with Workflows access (Developer or Workspace Contributor):

```bash
git push
uv run --env-file .env agents deploy
```

The managed worker authenticates as the deployment's service account: no API key is bound as a
secret. The deployment requires pay-as-you-go (or Enterprise) on the organization.

## Call it from the application tier

The old transport, `POST https://api.mistral.ai/v1/agents/completions`, is the deprecated hosted
Agents API and cannot reach an SDK-deployed agent. The RAG prompt itself is unchanged; only the
call differs. See [`examples/app_tier_call.py`](examples/app_tier_call.py):

```python
agent = agents.Agent.load_from(agent_name="threatcontext-ioc-agent")
state = await agent.run(json.dumps(rag_prompt), output_type=IoCReport)
```

`state.output` is an `IoCReport` (Pydantic model), or `agents.InvalidOutput` if the answer ever
fell outside the contract.

## Interacting through Vibe

Once the agent is deployed, any Vibe session that has your `MISTRAL_API_KEY` can reach it by
name — ask Vibe for example to *"send this RAG prompt to threatcontext-ioc-agent and show the
IoCs"*, and it runs `examples/app_tier_call.py`-style code for you. Other ways in:

- `uv run --env-file .env agents chat threatcontext-ioc-agent`: a terminal chat whose sessions
  run on Mistral against the deployed agent.
- The `Try the agent` link `agents deploy` prints: a Vibe Code Web chat with the agent.
- `uv run --env-file .env agents logs threatcontext-ioc-agent --follow`: the deployed agent's logs.

## Evaluation

`evaluation/test_cases.json` holds 20 cases built from the model file's worked example and the
riskiest failures (samples reported as IoCs, invented indicators, wrong `ioc_type`, unknown
`request_type`). Objectives: 100% schema conformance, average F1 at least 0.8, every trap case at
least 0.7. Run it against the live model or the deployed agent:

```bash
uv run --env-file .env python scripts/run_eval.py            # local agent
uv run --env-file .env python scripts/run_eval.py --deployed # deployed agent
```

Run it once before considering the agent live, and again after any change to
`threatcontext/instructions.md` or the model.
