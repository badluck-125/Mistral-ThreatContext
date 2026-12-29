# threatcontext-ioc-agent

ThreatContext IoC analyst agent, built with the [Mistral Agents SDK](https://docs.mistral.ai/studio/agents/overview).

The agent analyzes one request per run. Two request shapes are accepted:

- **Identifier request** (preferred): the application tier sends only `request_type`, `cve_id`,
  `exploit_id` and `platform`. The agent fetches the exploit and chooses the pertinent log
  samples itself, through **read-only tools** that query the ThreatContext database tier
  (`tab_cve`, `tab_exploit`, `tab_sample`).
- **Full request** (legacy): the complete RAG prompt with `exploit_type`, `exploit_content`
  and optionally `point_of_interest` and `sample` inline; the tools are not needed.

Either way it reasons over the exploit code (which it never executes) and the normal-behaviour
log samples, and answers with exactly:

```json
{"ioc_found": [{"ioc_type": "ipv4-addr", "ioc_content": "51.75.31.248"}]}
```

`ioc_type` is constrained to the 18 STIX 2.1 cyber-observable types listed in
[`threatcontext/instructions.md`](threatcontext/instructions.md): the answer is validated against
that schema before it reaches the caller.

## Project layout

| Path | Role |
| --- | --- |
| `main.py` | The `agent` (env-configurable model/provider, DB tools, trace hook, structured output) and a CLI runner |
| `threatcontext/instructions.md` | The ThreatContext system prompt, including the tool workflow |
| `threatcontext/models.py` | `IoCReport`/`IoC` Pydantic models enforcing the answer contract |
| `threatcontext/db.py` | Read-only tools over the ThreatContext database (psycopg) |
| `threatcontext/tracing.py` | `TurnTraceLog` hook: one log line per model call and tool call |
| `service.py` | HTTP service (`POST /analyze`, `GET /health`) for the application tier |
| `examples/app_tier_call.py` | How the application tier calls the agent service |
| `tests/` | Offline tests (scripted model, fake database, no API key, no cost) |
| `evaluation/test_cases.json` | 20 evaluation cases, 10 of them traps |
| `scripts/run_eval.py` | Live evaluation runner and its pass/fail verdict |

## Dependencies: refresh uv.lock once

`pyproject.toml` gained `psycopg[binary]` (database tools), `fastapi` and `uvicorn`
(the HTTP service). After pulling, regenerate the lock file before anything frozen runs
(`uv sync --frozen`, the Docker build):

```bash
uv lock
```

## Local use

```bash
uv sync
uv run pytest                                        # offline tests, no API key, no database needed
uv run --env-file .env python main.py prompt.json    # one request, JSON on stdout
uv run --env-file .env agents chat                   # chat with the agent
```

Set `MISTRAL_API_KEY` in `.env` (never commit it) when `AGENT_PROVIDER` is `mistral` (the default);
the local Ollama configuration of the section below needs no API key. A Mistral model call also
needs API pay-as-you-go active on the workspace. The database tools additionally need the
variables of the section below (or `THREATCONTEXT_DB_DSN`).

## Model endpoint: Mistral cloud, or a local Ollama instance

The model calls are made by the SDK's built-in completion providers, not by this code: no URL
lives in the repo. `AGENT_PROVIDER` and `AGENT_MODEL` select them, and the variables to set
depend on which backend you want:

| Variable | Mistral cloud (`mistral`, default) | Local Ollama (`ollama`) |
| --- | --- | --- |
| `AGENT_PROVIDER` | `mistral` (or unset) | `ollama` |
| `AGENT_MODEL` | `magistral-medium-latest` (default) | the model Ollama serves, e.g. `threatcontext-analyst` |
| `MISTRAL_API_KEY` | required (pay-as-you-go on the workspace) | unused |
| `OLLAMA_BASE_URL` | unused | optional, default `http://llm_tier:11434` |
| `AGENT_COMPLETION_TIMEOUT` | unused (SDK default) | optional, per-call timeout in seconds, default `300` |

Two configurations:

1. **Mistral AI cloud (default).** `AGENT_PROVIDER=mistral` (or unset) with `MISTRAL_API_KEY`;
   the SDK calls `https://api.mistral.ai`.
2. **Local Ollama instance** (the ThreatContext-llm tier): `AGENT_PROVIDER=ollama`,
   `AGENT_MODEL` set to the model your Ollama serves, and `OLLAMA_BASE_URL` only if it is not
   reachable at `http://llm_tier:11434`. No API key is needed.

Technical note: the `ollama` backend is wired through
`Agent(completion=OllamaCompletionConfig(...))`, not through the bare `provider="ollama"` string.
The string form compiles to the SDK's stock Ollama config (`http://localhost:11434`) and reads no
environment variable for the base URL; the explicit config carries `base_url` end to end. It also
sets `think=False` (the qwen3 reasoning block is skipped, as the PHP tier did) and a generous
per-call timeout (`AGENT_COMPLETION_TIMEOUT`, default 300 s).

`GET /health` answers with the active `model` and `provider`, so a wrong endpoint fails
fast and visibly.

**Quality caveat for configuration 2:** the agent relies on tool calling and on the strict
structured-output contract (`IoCReport`). A small local model (7-8B) often fails the schema
(`InvalidOutput`, mapped to 502) or chooses poor samples; expect pertinence well below
`magistral-medium-latest`. Test with a full inline request first, then through the pipeline,
and check `docker logs` for the tool calls it makes.

## Run it inside the ThreatContext stack

The identifier request shape needs the agent where the database tier is reachable: run it as the
`agent_tier` service below, and have the application tier POST to `http://agent_tier:8091/analyze`.

Add to the ThreatContext `docker-compose.yaml`:

```yaml
  agent_tier:
    container_name: ThreatContext-agent
    build:
      context: ../Mistral-ThreatContext
    command: ["uvicorn", "service:app", "--host", "0.0.0.0", "--port", "8091"]
    environment:
      MISTRAL_API_KEY: ${MISTRAL_API_KEY}
      POSTGRES_HOST: database_tier
      POSTGRES_PORT: "5432"
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      # LOG_LEVEL: "DEBUG"                      # adds the model's reasoning blocks
      # --- local Ollama instance (ThreatContext-llm tier), alternative to MISTRAL_API_KEY:
      # AGENT_PROVIDER: "ollama"
      # AGENT_MODEL: "threatcontext-analyst"
      # OLLAMA_BASE_URL: "http://llm_tier:11434"   # default, set only if different
    ports:
      - "8091:8091"
    networks:
      - threatcontextLan
```

Database connection settings (same names as the ThreatContext stack): `POSTGRES_HOST`
(default `database_tier`), `POSTGRES_PORT` (default 5432), `POSTGRES_DB`, `POSTGRES_USER`,
`POSTGRES_PASSWORD`; or a full libpq DSN in `THREATCONTEXT_DB_DSN`.

Build the image only after `uv lock` was regenerated: the Dockerfile installs with
`uv sync --frozen`. An agent turn with tool calls can take a while: give the calling side a
generous timeout (the example uses 120 s).

## Logging: watch the tool and model calls

Every turn is traced, whichever backend ran it: one log line per model call (reply text,
requested tool calls, token usage), one per tool call (arguments, duration, result digest or
error), one at each turn boundary (request, final answer), plus the service's REQUEST and
RESPONSE lines. The trace is written to stdout with Python logging, so inside the ThreatContext
stack it lands in the container log:

```bash
docker logs -f ThreatContext-agent
```

`LOG_LEVEL` (default INFO; DEBUG adds the model's reasoning blocks) sets the verbosity. The hook
(`threatcontext/tracing.py`, attached in `main.py`) never changes the agent's behaviour: it
only observes. Typical output of an identifier request:

```text
2026-12-25 19:40:12 INFO threatcontext.service | REQUEST | {"request_type":"ioc_guess","cve_id":"CVE-2024-1234","exploit_id":4,"platform":"windows"}
2026-12-25 19:40:12 INFO threatcontext.tracing | TURN start | request={"request_type": "ioc_guess", ...}
2026-12-25 19:40:16 INFO threatcontext.tracing | LLM reply | finish=tool_call | text='' | tool_calls=['get_exploit({"exploit_id": 4})'] | usage=...
2026-12-25 19:40:16 INFO threatcontext.tracing | TOOL start | get_exploit({"exploit_id": 4})
2026-12-25 19:40:16 INFO threatcontext.tracing | TOOL done | get_exploit | 0.015s | result={"exploit_id": 4, "exploit_type": "local", ...}
2026-12-25 19:40:21 INFO threatcontext.tracing | LLM reply | finish=tool_call | text='' | tool_calls=['list_samples({"platform": "windows"})'] | usage=...
2026-12-25 19:40:21 INFO threatcontext.tracing | TOOL done | list_samples | 0.012s | result={"platform": "windows", "samples": [...], ...}
2026-12-25 19:40:52 INFO threatcontext.tracing | TURN done | finish=stop | answer={"ioc_found": [...]}
2026-12-25 19:40:52 INFO threatcontext.service | RESPONSE | 200 | 4 ioc(s) | 40.1s
```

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

**Caveat:** the managed worker cannot reach your local database tier, so the database tools only
work where the agent runs inside your stack (the `agent_tier` service above). A deployed agent
serves full inline requests only.

## Call it from the application tier

POST the request JSON to the agent service and read the `IoCReport` JSON back; see
[`examples/app_tier_call.py`](examples/app_tier_call.py):

```python
request = {"request_type": "ioc_guess", "cve_id": "CVE-2024-1234", "exploit_id": 4, "platform": "windows"}
report = analyze(request)   # -> {"ioc_found": [...]}
```

A schema violation or an incomplete turn maps to HTTP 502 with the reason in the body.

## Interacting through Vibe

Once the agent is deployed, any Vibe session that has your `MISTRAL_API_KEY` can reach it by
name: ask Vibe for example to *"send this RAG prompt to threatcontext-ioc-agent and show the
IoCs"*, and it runs `examples/app_tier_call.py`-style code for you. Other ways in:

- `uv run --env-file .env agents chat threatcontext-ioc-agent`: a terminal chat whose sessions
  run on Mistral against the deployed agent.
- The `Try the agent` link `agents deploy` prints: a Vibe Code Web chat with the agent.
- `uv run --env-file .env agents logs threatcontext-ioc-agent --follow`: the deployed agent's logs.

## Evaluation

`evaluation/test_cases.json` holds 20 cases built from the model file's worked example and the
riskiest failures (samples reported as IoCs, invented indicators, wrong `ioc_type`, unknown
`request_type`). Objectives: 100% schema conformance, average F1 at least 0.8, every trap case
at least 0.7. Run it against the live model or the deployed agent:

```bash
uv run --env-file .env python scripts/run_eval.py            # local agent
uv run --env-file .env python scripts/run_eval.py --deployed # deployed agent
```

Run it once before considering the agent live, and again after any change to
`threatcontext/instructions.md` or the model.
