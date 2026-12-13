# Meko Integration Guide

## Current status (read this first)

This prototype is **not connected to Meko**. At build time we had no Meko
account, API key, or MCP endpoint, and we did not register for one as part
of producing this code. The default context layer is therefore a local
**MOCK** (`LocalMockMekoAdapter`, provider label `MOCK_LOCAL_SQLITE`,
`is_mock=True` in every result). It implements the same four context-layer
concepts so the agent logic, demo and tests are real — only the backend is
a stand-in. Nothing in this repository should be presented as "running on
Meko" until the steps below are completed with real credentials.

## Concept mapping

| Agent need | Adapter method | Meko concept |
|---|---|---|
| Find prior attacks matching this event's fingerprints | `context_search(signal_keys)` | Context search over shared memory |
| Remember a flagged attack's signals for future victims | `remember_memory(kind, fingerprint, event_id, session_id, metadata)` | Memory (persistent, cross-session) |
| Ground explanations in curated fraud patterns | `add_knowledge(topic, content)`, `search_knowledge(keywords)` | Knowledge base |
| Audit every decision | `record_trace(trace)`, `get_traces(limit)` | Traces |

Signal kinds written to memory: `script_template`, `recipient_account`
(salted hash only), `domain_family`, `domain`, `amount_bucket`.

## Step 1 — Get Meko access

Apply through the official ContextCon / Meko channels (hackathon page or
Meko's site) and obtain, per their documentation:

- an API base URL (REST) and/or MCP server endpoint,
- an API key / access token,
- a project or namespace identifier, if applicable.

Do not commit credentials to the repository. Use environment variables or
your platform's secret store.

## Step 2 — Configure environment variables

```bash
export FRAUD_CONTEXT_BACKEND=meko
export MEKO_API_URL="https://<endpoint-from-meko-docs>"
export MEKO_API_KEY="<secret-from-meko>"
export MEKO_PROJECT="<project-or-namespace-id>"   # if required
export FRAUD_AGENT_HASH_SALT="<long-random-secret>"  # account-hash salt
```

With `FRAUD_CONTEXT_BACKEND=meko`, `build_adapter()` constructs
`RealMekoAdapter`, which raises `MekoNotConfigured` if `MEKO_API_URL` or
`MEKO_API_KEY` is missing — by design, so a misconfiguration can never
silently fall back to fake memory.

## Step 3 — Confirm endpoint paths against official Meko docs

`RealMekoAdapter._request` isolates all HTTP calls. Current placeholder
REST mapping (confirm/adjust in that one class; agent code is untouched):

| Method | Placeholder path | Payload |
|---|---|---|
| `context_search` | `POST /v1/context/search` | `{"signal_keys": {...}}` → `{"hits": [...]}` |
| `remember_memory` | `POST /v1/memory` | kind, fingerprint, event_id, session_id, metadata |
| `add_knowledge` | `POST /v1/knowledge` | topic, content |
| `search_knowledge` | `POST /v1/knowledge/search` | `{"keywords": [...]}` → `{"hits": [...]}` |
| `record_trace` | `POST /v1/traces` | full trace JSON |
| `get_traces` | `GET /v1/traces?limit=N` | → `{"traces": [...]}` |

Auth header: `Authorization: Bearer $MEKO_API_KEY`, plus
`X-Meko-Project: $MEKO_PROJECT` when set. Adjust header names to the
official docs if they differ.

Expected `context_search` hit shape (same as the mock returns, so scoring
and explanations work unchanged):

```json
{
  "kind": "script_template",
  "fingerprint": "<hash>",
  "first_seen": "2027-01-01T00:00:00Z",
  "last_seen": "2027-01-02T00:00:00Z",
  "sightings": 3,
  "event_ids": ["evt-001"],
  "session_ids": ["session-A1"],
  "metadata": {"decision": "REVIEW", "score": 57}
}
```

If Meko returns a different shape, adapt it inside `RealMekoAdapter`
(normalise to the shape above) — do not change `FraudAgent`.

## Step 4 — MCP alternative

If Meko access is provided as an MCP server rather than REST, register it
in your MCP client configuration, for example (fill in the real values
from Meko's documentation — the placeholders below are illustrative, not
real endpoints):

```json
{
  "mcpServers": {
    "meko": {
      "url": "https://<meko-mcp-endpoint-from-docs>",
      "headers": { "Authorization": "Bearer ${MEKO_API_KEY}" }
    }
  }
}
```

Then implement the four adapter methods as calls to the corresponding Meko
MCP tools (context search / memory / knowledge / traces) in a new
`MekoMcpAdapter` class with `provider="MEKO"`, `is_mock=False`, and select
it in `build_adapter()`. The `ContextLayerAdapter` protocol is the contract;
`FraudAgent`, demo and tests need no changes.

## Step 5 — Verify the switch

```bash
export FRAUD_CONTEXT_BACKEND=meko   # + MEKO_* vars from Step 2
python3 demo.py
```

Success criteria:

- Demo output shows `Context : MEKO` (no MOCK label) and explanations end
  with `Context layer: Meko.`
- Act 1 still scores REVIEW, Act 2 still BLOCKs as a repeat offender —
  now recognised through Meko memory instead of the local file.
- Decision traces are visible in Meko (traces view/API) after the run.
- Re-running the demo in a fresh process still recognises the attacker,
  proving cross-session persistence in Meko rather than local state.

Then run the unit tests (they use the mock explicitly and must keep
passing): `python3 -m unittest discover -s tests -v`.

## Migration notes

- **Seed knowledge:** on first Meko connection, call `add_knowledge` for the
  four seeded fraud patterns (see `_SEED_KNOWLEDGE` in
  `fraud_agent/meko_adapter.py`) so explanations stay grounded.
- **Salt management:** keep `FRAUD_AGENT_HASH_SALT` stable across all agents
  that share memory, or account hashes will not match. Treat it as a secret;
  rotating it requires re-hashing strategy planning.
- **What Meko adds beyond the mock:** shared memory across agents and
  organisations, semantic context search (catch paraphrased scripts),
  managed knowledge/traces, and scale — exactly the "share signals" half of
  the theme that a single SQLite file cannot provide.
