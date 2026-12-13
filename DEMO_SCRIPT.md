# Demo Video Script — Remember the Attacker

Target length: under 5 minutes (narration ≈ 580 words).
All data shown is synthetic. The context layer in the demo is the labelled
local MOCK, not Meko (see MEKO_INTEGRATION.md).

## Narration

### Scene 1 — Title / problem
Fraudsters do not attack once. They reuse the same script, the same
recipient account, and the same lookalike domains against victim after
victim. But most fraud filters are stateless. They judge every message in
isolation, so the second victim gets no protection from what happened to
the first. Remember the Attacker changes that. It gives a fraud agent a
shared, persistent memory.

### Scene 2 — Four rules
Our agent follows four rules from the ContextCon fraud theme. Share
signals, so one victim's attack protects everyone else. Connect the dots
across sessions, channels, and victims. Remember past attacks, even when
the attacker rotates domains or changes amounts. And explain every
decision, point by point, so a human reviewer can audit exactly why
something was blocked.

### Scene 3 — Architecture
Here is the architecture. An event enters with a message, an amount, a
recipient account, and a link. The agent extracts privacy-preserving
fingerprints: a script template hash, a salted account hash, a domain
family, and an amount pattern. Those fingerprints are searched against the
shared context layer, scored by transparent rules, and stored with a
complete decision trace.

### Scene 4 — Act 1: first attack
Act one. Victim A receives a message impersonating a bank security team.
The account is suspended, they must act within thirty minutes, tell no
one, and wire four thousand nine hundred dollars to a safe account. On its
own, this scores fifty-seven out of one hundred: suspicious enough for
review, but not yet a confident block.

### Scene 5 — Memory write
That is the moment memory matters. The agent stores the script fingerprint,
the hashed recipient account, and the domain family in shared memory. The
raw account number is never stored. Only salted hashes are kept, so signals
can be shared without sharing sensitive data. The decision trace records
every rule, every point, and the knowledge behind it.

### Scene 6 — Act 2: second victim
Act two. A different victim, a new session, a different channel. The name
changed, the amount changed, and the domain rotated from verify one dot
xyz to verify two dot top. A stateless filter sees a brand-new event. Our
agent searches shared memory first, and the fingerprints light up: same
script, same account hash, same domain family.

### Scene 7 — Connect the dots / block
Now the dots connect. Shared memory adds twenty-five points for the
repeated script, twenty for the repeated recipient account, and ten for the
repeated domain family. The score reaches one hundred, and the transfer is
blocked before victim B loses anything. The attacker was remembered, even
though almost every surface detail changed.

### Scene 8 — Explain every decision
And the block is fully explainable. The trace names the prior attack it
matched, lists every contribution with its evidence, and grounds the
decision in a fraud knowledge base: real banks never ask customers to move
money to a safe account, and secrecy is used to isolate victims. No black
box, no unexplained score.

### Scene 9 — Meko adapter (honest status)
The context layer is pluggable. Today, this prototype runs on a clearly
labelled local mock, because we do not yet have Meko access, and we refuse
to pretend otherwise. The adapter already speaks in Meko concepts: context
search, memory, knowledge, and traces. With Meko credentials, the same
agent switches backends through environment variables, with no code changes
to the agent itself.

### Scene 10 — Close
Imagine this memory shared across banks, telcos, and platforms. The first
victim's report becomes everyone's shield, and repeat offenders run out of
fresh starts. Remember the Attacker: share signals, connect the dots,
remember past attacks, and explain every decision. Thank you for watching,
and we would love your feedback.

## On-screen notes

- Scene 4 shows the Act 1 event card and a 57/100 REVIEW gauge.
- Scene 6 shows both events side by side with changed fields highlighted.
- Scene 7 shows the memory graph connecting evt-001 → evt-002 and the
  100/100 BLOCK gauge.
- Scene 8 shows the decision trace contributions.
- Scene 9 shows the adapter diagram with the MOCK label visible.
- Subtitles are burned in; no watermark.
