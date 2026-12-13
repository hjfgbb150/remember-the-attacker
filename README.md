# Remember the Attacker — Agentic Fraud Detection with Shared Memory

**ContextCon Theme 03: Agentic Fraud Detection**
*Share signals. Connect the dots. Remember past attacks. Explain every decision.*

Fraudsters reuse the same script, recipient account and lookalike domains
against victim after victim — but most fraud filters are stateless and judge
every message in isolation, so victim #2 gets no protection from what
happened to victim #1. This agent gives fraud detection a **shared,
persistent memory**: privacy-preserving fingerprints of every flagged attack
are stored in a context layer, searched before scoring the next event, and
every decision is recorded as a fully explainable trace.

> **Honesty note on Meko:** this prototype is **not yet connected to Meko**.
> No Meko access was available while building it, so the context layer runs
> on a clearly labelled local **MOCK** (`MOCK_LOCAL_SQLITE`) that implements
> the same four concepts — `context_search`, `memory`, `knowledge`,
> `traces`. The agent code is backend-agnostic; switching to Meko is an
> environment-variable change. See [MEKO_INTEGRATION.md](MEKO_INTEGRATION.md).

> **Data note:** all events, names, accounts, amounts and domains in this
> repository are **synthetic**. Raw recipient account numbers are never
> stored — only salted HMAC-SHA256 hashes.

## Quick start

Requirements: Python 3.12+, standard library only. No dependencies to install.

```bash
# Three-act demo: first attack -> second victim -> memory-based block
python3 demo.py

# Run the test suite (12 tests)
python3 -m unittest discover -s tests -v

# Evaluate a single event JSON, with memory persisting across invocations
python3 -m fraud_agent --db fraud_memory.sqlite3 analyze event.json
python3 -m fraud_agent --db fraud_memory.sqlite3 history
```

Example `event.json` (synthetic):

```json
{
  "event_id": "evt-001",
  "session_id": "session-A1",
  "victim_id": "victim-A",
  "channel": "sms",
  "message": "Dear Mr. Carter, this is the bank security team. Urgent: act now within 30 minutes. Do not tell anyone. Wire transfer $4,900 to the safe account.",
  "amount": 4900,
  "currency": "USD",
  "recipient_account": "SYNTH-ACC-8842-1107",
  "url": "https://secure-bank-verify1.xyz/login"
}
```

## Demo (what you will see)

`python3 demo.py` runs three acts with a fresh memory database:

1. **Act 1 — First attack.** Victim A gets a bank-impersonation message.
   Score **57/100 → REVIEW**: suspicious, but a stateless filter cannot be
   confident. The script fingerprint, recipient-account hash and domain
   family are written to shared memory.
2. **Act 2 — Second victim.** New session, new victim, new channel, changed
   name/amount, rotated domain (`secure-bank-verify1.xyz` →
   `secure-bank-verify2.top`), same recipient account. A brand-new agent
   instance recognises the repeat offender purely from persisted memory.
3. **Act 3 — Interception.** Score **100/100 → BLOCK**, with a trace naming
   the prior attack (`evt-001`), every rule's points and evidence, and the
   knowledge-base grounding. Nothing is a black box.

A narrated video walkthrough is in `demo_video.mp4` (script:
[DEMO_SCRIPT.md](DEMO_SCRIPT.md)).

## Architecture

```
                        ┌────────────────────────────────────────────┐
  synthetic event       │              FraudAgent                    │
  (message, amount, ───►│  1. extract features                       │
   account, URL)        │     · script template fingerprint          │
                        │     · salted account hash (never raw)      │
                        │     · domain features + family key         │
                        │     · amount pattern                       │
                        │  2. context_search shared memory           │
                        │  3. transparent rule scoring (explained)   │
                        │  4. ALLOW / REVIEW / BLOCK                 │
                        └───────┬───────────────────────┬────────────┘
                                │ remember signals      │ record trace
                                ▼                       ▼
                        ┌────────────────────────────────────────────┐
                        │     ContextLayerAdapter (pluggable)        │
                        │  context_search · memory · knowledge ·     │
                        │  traces                                    │
                        ├──────────────────────┬─────────────────────┤
                        │  MOCK_LOCAL_SQLITE   │  MEKO (real)        │
                        │  (default, labelled) │  env-configured,    │
                        │                      │  see MEKO_          │
                        │                      │  INTEGRATION.md     │
                        └──────────────────────┴─────────────────────┘
```

Details: [ARCHITECTURE.md](ARCHITECTURE.md).

## How scoring works

Every point comes from a named, inspectable rule (see `fraud_agent/agent.py`):

| Signal | Points | Source |
|---|---:|---|
| Authority impersonation / payment instruction | +10 each | current event |
| Credential (OTP/password) request | +14 | current event |
| Urgency / secrecy | +6 each | current event |
| Threat | +8 | current event |
| Domain flags (brand lookalike, suspicious TLD, IP host…) | up to +16 | current event |
| Round amount / just-under-threshold amount | +3 / +6 | current event |
| **Same script template seen before** | **+25** | **shared memory** |
| **Same recipient-account hash seen before** | **+20** | **shared memory** |
| **Same domain family seen before** | **+10** | **shared memory** |

Decision thresholds: `ALLOW < 30 ≤ REVIEW < 60 ≤ BLOCK`. Only flagged
(REVIEW/BLOCK) events seed shared memory, so benign traffic cannot poison
the signals. Knowledge-base entries ground the explanation but add no
points: *knowledge explains, evidence scores.*

## Project layout

```
fraud_agent/
  features.py       script/domain/account/amount feature extraction
  agent.py          scoring, decision, explanation, trace
  meko_adapter.py   ContextLayerAdapter + MOCK + real-Meko adapter
  __main__.py       CLI (analyze / history)
demo.py             three-act synthetic demo
tests/              unittest suite (12 tests)
README.md  ARCHITECTURE.md  MEKO_INTEGRATION.md  DEMO_SCRIPT.md
demo_video.mp4      narrated demo video (< 5 min)
```

## Privacy & safety design

- Recipient accounts are stored only as salted HMAC-SHA256 hashes
  (`FRAUD_AGENT_HASH_SALT`); a test verifies the raw value never reaches disk.
- Script templates replace names/numbers/URLs with placeholders before hashing.
- Benign (ALLOW) events do not write signals to shared memory.
- The mock is labelled `MOCK` in every result and explanation; the real
  Meko adapter refuses to run without credentials instead of faking data.

## Roadmap

- Connect the real Meko context layer (see MEKO_INTEGRATION.md) so memory,
  knowledge and traces are shared across agents/organisations, not one file.
- Semantic script similarity (embeddings via context search) alongside the
  exact template fingerprint, to catch paraphrased scripts.
- Signal-sharing protocol between institutions: hashes only, with
  sighting counts and decay, so one victim's report protects everyone.
- Analyst feedback loop: confirmed fraud raises signal weight; false
  positives decay it — with every change traced.
