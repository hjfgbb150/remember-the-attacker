# Architecture — Remember the Attacker

## Design goals (mapped to ContextCon Theme 03)

| Theme requirement | How this design answers it |
|---|---|
| Share signals | Every flagged event writes privacy-preserving fingerprints (script template, salted account hash, domain family) to a shared context layer that any session/agent instance can search. |
| Connect the dots | `context_search` runs **before** scoring, so a new event is evaluated in the context of all prior attacks, across victims, sessions and channels. |
| Remember past attacks | Signals persist across processes (SQLite in the mock; Meko in production). A brand-new agent instance still recognises a repeat offender — proven by test and demo Act 2. |
| Explain every decision | Scoring is a transparent rule list. Each decision trace contains every contribution (rule id, points, evidence, source, prior event ids), memory hits, knowledge grounding, and a plain-language explanation. |

## Components

### 1. Feature extraction (`fraud_agent/features.py`)

Pure functions, standard library only.

- **Script template fingerprint.** The message is normalised (names, numbers,
  amounts, URLs, emails → placeholders; stopwords removed), then hashed over
  sorted word trigrams. The same scam script personalised for two victims
  produces the *same* fingerprint. A transparent lexicon also detects signal
  categories: authority impersonation, urgency, secrecy, payment
  instruction, credential request, threat — each with matched phrases as
  evidence.
- **Recipient account hash.** Salted HMAC-SHA256 (`FRAUD_AGENT_HASH_SALT`).
  Formatting-insensitive (`SYNTH-ACC-8842-1107` ≡ `synth acc 88421107`), and
  the raw number is never persisted (verified by test).
- **Domain features.** Host parsing, suspicious TLD, URL shortener, IP host,
  punycode, brand-in-subdomain/lookalike, hyphen/digit-heavy hosts, plus a
  **domain family key** (letter-only stem) so rotated domains such as
  `secure-bank-verify1.xyz` and `secure-bank-verify2.top` map to the same
  attacker infrastructure family.
- **Amount pattern.** Round amounts and just-under-threshold amounts
  (e.g. 4,900 just under 5,000), plus a coarse amount bucket.

### 2. Fraud agent (`fraud_agent/agent.py`)

Pipeline per event:

1. Extract features.
2. `context_search` the shared memory for prior sightings of each
   fingerprint. Hits referencing only the current event are excluded, so an
   event never incriminates itself.
3. Score with transparent weights (script/domain/amount rules for the
   current event; larger weights for shared-memory repeats: script +25,
   account +20, domain family +10, with a small capped bonus for prolific
   attackers). Domain-flag contribution is capped so one URL cannot dominate.
4. Decide `ALLOW (<30) / REVIEW (30–59) / BLOCK (≥60)`.
5. Build the explanation: verdict line, repeat-offender summary naming prior
   event ids, every contribution sorted by points, knowledge-base grounding,
   and the context-layer label (MOCK vs Meko).
6. If flagged (REVIEW/BLOCK), `remember_memory` each signal; always
   `record_trace` the full decision. Benign events write no signals, which
   prevents memory poisoning by normal traffic.

### 3. Context layer adapter (`fraud_agent/meko_adapter.py`)

`ContextLayerAdapter` is the pluggable interface, deliberately shaped around
Meko's context-layer concepts:

```python
context_search(signal_keys) -> prior signal records
remember_memory(kind, fingerprint, event_id, session_id, metadata)
add_knowledge(topic, content) / search_knowledge(keywords)
record_trace(trace) / get_traces(limit)
```

Two implementations:

- **`LocalMockMekoAdapter`** (`provider="MOCK_LOCAL_SQLITE"`, `is_mock=True`):
  SQLite tables `signals`, `knowledge`, `traces`. Persists across sessions —
  that persistence is the core of the demo — but it is a local stand-in and
  is labelled MOCK in every result and explanation.
- **`RealMekoAdapter`** (`provider="MEKO"`, `is_mock=False`): REST client
  skeleton using only `urllib`. It **refuses to construct** without
  `MEKO_API_URL` + `MEKO_API_KEY`, so it can never silently serve fake data.
  Endpoint paths must be confirmed against official Meko documentation once
  access is granted; they are isolated in one `_request` method. This class
  has not been tested against the live Meko service.

Backend selection is by environment: `FRAUD_CONTEXT_BACKEND=mock|meko`
(default `mock`). Agent code does not change between backends.

## Data model (mock)

- `signals(kind, fingerprint, first_seen, last_seen, sightings, event_ids,
  session_ids, metadata)` — primary key `(kind, fingerprint)`.
- `knowledge(topic, content)` — seeded with four fraud-pattern entries
  (authority impersonation, payment instruction, secrecy, credential
  request); extendable via `add_knowledge`.
- `traces(trace_id, created_at, event_id, decision, score, payload)` — full
  JSON decision trace for audit.

## Threats, limits, and honest boundaries

- **Paraphrased scripts** defeat exact template fingerprints. Mitigation in
  the roadmap: semantic similarity through Meko context search, keeping the
  exact fingerprint as the high-precision signal.
- **Account rotation** (new mule account per victim) weakens the account
  signal; script + domain-family memory still connect the attacks.
- **Memory poisoning / false positives:** only flagged events seed memory,
  and every signal carries sighting counts and provenance event ids so an
  analyst can audit or revoke it. Production needs decay + feedback loops.
- **Rule weights are hand-tuned for the demo**, not learned from labelled
  data. They are deliberately inspectable; a production system would
  calibrate them and keep the explanation layer.
- **Privacy:** hashes only for accounts; templates strip personalisation.
  Cross-organisation sharing still needs governance (consent, retention,
  salt/key management) beyond this prototype's scope.
- **Meko status:** not connected yet — see MEKO_INTEGRATION.md. Nothing in
  this repo claims otherwise.

## Testing

`python3 -m unittest discover -s tests -v` — 12 tests covering template
fingerprint invariance, account hashing, domain family rotation, amount
patterns, first-attack REVIEW, **cross-session repeat-offender BLOCK with a
fresh agent instance**, benign ALLOW without memory poisoning, trace
completeness (contributions sum to score, repeat-offender explanation,
persistence), raw-account non-persistence, mock labelling, real-adapter
credential refusal, and knowledge grounding.
