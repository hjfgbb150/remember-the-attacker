"""Fraud detection agent: share signals, connect the dots, remember the
attacker, explain every decision.

Pipeline per event
------------------
1. Extract features (script template fingerprint, salted account hash,
   domain features, amount pattern). Raw account numbers are never stored.
2. context_search the shared memory layer for prior sightings of those
   fingerprints — this is what connects victim #2 to victim #1, across
   sessions and processes.
3. Score transparently: every point comes from a named rule with evidence.
4. Decide ALLOW / REVIEW / BLOCK, record a full decision trace, and
   remember the event's signals so the next victim is protected.

All input data in this prototype is synthetic.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .features import extract_features
from .meko_adapter import ContextLayerAdapter, LocalMockMekoAdapter, build_adapter

# Transparent rule weights. A single first-time attack lands in REVIEW;
# shared-memory repeat-offender evidence is what pushes it to BLOCK.
SCRIPT_WEIGHTS = {
    "authority_impersonation": 10,
    "urgency": 6,
    "secrecy": 6,
    "payment_instruction": 10,
    "credential_request": 14,
    "threat": 8,
}
DOMAIN_FLAG_WEIGHTS = {
    "ip_host": 12,
    "url_shortener": 6,
    "suspicious_tld": 6,
    "brand_in_subdomain": 8,
    "hyphen_heavy_host": 4,
    "digit_heavy_host": 4,
    "punycode_host": 8,
}
AMOUNT_FLAG_WEIGHTS = {"round_amount": 3, "just_under_threshold": 6}
MEMORY_WEIGHTS = {
    "script_template": 25,     # same scam script seen before
    "recipient_account": 20,   # same recipient account hash seen before
    "domain_family": 10,       # same attacker domain family
    "domain": 12,              # exact same domain
    "amount_bucket": 0,        # too coarse to score alone; recorded only
}
# Cap the total contribution of domain flags so one URL cannot dominate.
DOMAIN_FLAG_CAP = 16

REVIEW_THRESHOLD = 30
BLOCK_THRESHOLD = 60


@dataclass
class FraudEvent:
    """One synthetic message/transaction event to evaluate."""

    event_id: str
    session_id: str
    victim_id: str  # synthetic pseudonym, e.g. "victim-A"
    channel: str    # e.g. "sms", "email", "chat", "transfer"
    message: str
    amount: float | None = None
    currency: str = "USD"
    recipient_account: str | None = None  # synthetic; only its hash is kept
    url: str | None = None
    timestamp: str | None = None


@dataclass
class Contribution:
    rule_id: str
    points: int
    evidence: str
    source: str  # current_event | shared_memory | knowledge
    prior_event_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "points": self.points,
            "evidence": self.evidence,
            "source": self.source,
            "prior_event_ids": self.prior_event_ids,
        }


@dataclass
class Decision:
    trace_id: str
    event_id: str
    session_id: str
    victim_id: str
    score: int
    decision: str  # ALLOW | REVIEW | BLOCK
    contributions: list[Contribution]
    memory_hits: list[dict[str, Any]]
    explanation: list[str]
    features: dict[str, Any]
    context_provider: str
    context_is_mock: bool
    created_at: str

    @property
    def is_repeat_offender(self) -> bool:
        return any(c.source == "shared_memory" and c.points > 0
                   for c in self.contributions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "event_id": self.event_id,
            "session_id": self.session_id,
            "victim_id": self.victim_id,
            "score": self.score,
            "decision": self.decision,
            "is_repeat_offender": self.is_repeat_offender,
            "contributions": [c.to_dict() for c in self.contributions],
            "memory_hits": self.memory_hits,
            "explanation": self.explanation,
            "features": self.features,
            "context_provider": self.context_provider,
            "context_is_mock": self.context_is_mock,
            "created_at": self.created_at,
        }


class FraudAgent:
    """Agentic fraud detector over a pluggable context layer (Meko / mock)."""

    def __init__(self, adapter: ContextLayerAdapter | None = None,
                 db_path: str | Path = "fraud_memory.sqlite3"):
        self.adapter = adapter if adapter is not None else build_adapter(db_path)

    @classmethod
    def with_local_mock(cls, db_path: str | Path) -> "FraudAgent":
        return cls(adapter=LocalMockMekoAdapter(db_path))

    # -- main entry point -------------------------------------------------
    def evaluate(self, event: FraudEvent, remember: bool = True) -> Decision:
        features = extract_features(
            message=event.message,
            recipient_account=event.recipient_account,
            url=event.url,
            amount=event.amount,
            currency=event.currency,
        )
        contributions: list[Contribution] = []

        # 1) Script signals in the current message.
        for category, phrases in sorted(features.script_signals.items()):
            contributions.append(Contribution(
                rule_id=f"script.{category}",
                points=SCRIPT_WEIGHTS.get(category, 5),
                evidence=f"Message matches {category}: {', '.join(phrases[:3])}",
                source="current_event",
            ))

        # 2) Domain risk flags (capped).
        domain_points = 0
        if features.domain:
            for flag in features.domain.risk_flags():
                points = min(DOMAIN_FLAG_WEIGHTS.get(flag, 4),
                             DOMAIN_FLAG_CAP - domain_points)
                if points <= 0:
                    break
                domain_points += points
                contributions.append(Contribution(
                    rule_id=f"domain.{flag}",
                    points=points,
                    evidence=f"Link host {features.domain.host} flagged: {flag}",
                    source="current_event",
                ))

        # 3) Amount pattern.
        if features.amount:
            for flag in features.amount.risk_flags():
                contributions.append(Contribution(
                    rule_id=f"amount.{flag}",
                    points=AMOUNT_FLAG_WEIGHTS.get(flag, 3),
                    evidence=(f"Amount {features.amount.amount:g} "
                              f"{features.amount.currency} flagged: {flag}"),
                    source="current_event",
                ))

        # 4) Shared memory: has this attacker been seen before?
        #    Exclude hits that only reference this very event/session so an
        #    event never incriminates itself on re-evaluation.
        signal_keys = features.signal_keys()
        memory_hits = []
        for hit in self.adapter.context_search(signal_keys):
            prior_events = [e for e in hit.get("event_ids", [])
                            if e != event.event_id]
            if not prior_events:
                continue
            hit = {**hit, "prior_event_ids": prior_events}
            memory_hits.append(hit)
            points = MEMORY_WEIGHTS.get(hit["kind"], 0)
            if points > 0:
                # Extra sightings add a little, capped, so a prolific
                # attacker scores higher than a one-off repeat.
                bonus = min(2 * max(len(prior_events) - 1, 0), 6)
                contributions.append(Contribution(
                    rule_id=f"memory.{hit['kind']}_repeat",
                    points=points + bonus,
                    evidence=(
                        f"Shared memory: {hit['kind']} fingerprint seen in "
                        f"{len(prior_events)} prior event(s) "
                        f"({', '.join(prior_events)}), first seen "
                        f"{hit.get('first_seen', 'unknown')}"
                    ),
                    source="shared_memory",
                    prior_event_ids=prior_events,
                ))

        # 5) Knowledge base grounding for the explanation (no points:
        #    knowledge explains, evidence scores).
        knowledge = self.adapter.search_knowledge(
            sorted(features.script_signals.keys()))

        raw_score = sum(c.points for c in contributions)
        score = max(0, min(100, raw_score))
        if score >= BLOCK_THRESHOLD:
            verdict = "BLOCK"
        elif score >= REVIEW_THRESHOLD:
            verdict = "REVIEW"
        else:
            verdict = "ALLOW"

        explanation = self._explain(event, verdict, score, contributions,
                                    memory_hits, knowledge)

        decision = Decision(
            trace_id=str(uuid.uuid4()),
            event_id=event.event_id,
            session_id=event.session_id,
            victim_id=event.victim_id,
            score=score,
            decision=verdict,
            contributions=contributions,
            memory_hits=memory_hits,
            explanation=explanation,
            features=features.to_dict(),
            context_provider=self.adapter.provider,
            context_is_mock=self.adapter.is_mock,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

        # 6) Remember + trace. Only flagged events (REVIEW/BLOCK) seed the
        #    shared memory, so benign traffic does not poison the signals.
        if remember and verdict in ("REVIEW", "BLOCK"):
            for kind, fingerprint in signal_keys.items():
                self.adapter.remember_memory(
                    kind=kind, fingerprint=fingerprint,
                    event_id=event.event_id, session_id=event.session_id,
                    metadata={"decision": verdict, "score": score,
                              "channel": event.channel},
                )
        self.adapter.record_trace(decision.to_dict())
        return decision

    # -- explanation ------------------------------------------------------
    def _explain(self, event: FraudEvent, verdict: str, score: int,
                 contributions: list[Contribution],
                 memory_hits: list[dict[str, Any]],
                 knowledge: list[dict[str, Any]]) -> list[str]:
        lines = [
            f"Decision {verdict} with risk score {score}/100 "
            f"(REVIEW >= {REVIEW_THRESHOLD}, BLOCK >= {BLOCK_THRESHOLD})."
        ]
        repeat = [c for c in contributions if c.source == "shared_memory"]
        if repeat:
            kinds = ", ".join(sorted({c.rule_id.split('.')[1].replace('_repeat', '')
                                      for c in repeat}))
            priors = sorted({e for c in repeat for e in c.prior_event_ids})
            lines.append(
                f"REPEAT OFFENDER: shared memory connects this event to prior "
                f"attack(s) {', '.join(priors)} via matching {kinds} "
                f"fingerprint(s). The attacker was remembered across sessions."
            )
        for c in sorted(contributions, key=lambda c: -c.points):
            lines.append(f"+{c.points} [{c.rule_id}] {c.evidence}")
        for entry in knowledge:
            lines.append(f"Knowledge ({entry['topic']}): {entry['content']}")
        if self.adapter.is_mock:
            lines.append(
                "Context layer: MOCK_LOCAL_SQLITE (local stand-in, NOT Meko). "
                "Switch to Meko via MEKO_INTEGRATION.md after access is granted."
            )
        else:
            lines.append("Context layer: Meko.")
        return lines

    # -- introspection ----------------------------------------------------
    def decision_history(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.adapter.get_traces(limit=limit)
