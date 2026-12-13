#!/usr/bin/env python3
"""Three-act synthetic demo: Remember the Attacker.

Act 1  First attack on victim A -> flagged REVIEW, signals remembered.
Act 2  Same script, new session, victim B, rotated domain -> the shared
       memory recognises the repeat offender.
Act 3  Decision BLOCKED with a full explainable trace.

All names, accounts, amounts and domains are synthetic. The context layer
is the labelled local MOCK (not Meko); see MEKO_INTEGRATION.md.

Usage:  python3 demo.py [--db path] [--keep]
By default a fresh temporary database is used so the demo is repeatable.
"""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from fraud_agent import FraudAgent, FraudEvent

ATTACK_MESSAGE_A = (
    "Dear Mr. Carter, this is the bank security team. Official notice: your "
    "account has been suspended. Urgent: act now within 30 minutes. Do not "
    "tell anyone, keep this secret. Wire transfer $4,900 to the safe account "
    "to protect your money. Verify here: https://secure-bank-verify1.xyz/login"
)
# Same script, personalised differently, domain rotated, same recipient
# account, slightly different amount. A stateless filter sees a "new" event;
# shared memory sees the same attacker.
ATTACK_MESSAGE_B = (
    "Dear Mrs. Nguyen, this is the bank security team. Official notice: your "
    "account has been suspended. Urgent: act now within 45 minutes. Do not "
    "tell anyone, keep this secret. Wire transfer $4,800 to the safe account "
    "to protect your money. Verify here: https://secure-bank-verify2.top/login"
)
SYNTHETIC_ACCOUNT = "SYNTH-ACC-8842-1107"


def banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def show(decision) -> None:
    print(f"Decision : {decision.decision}   Risk score: {decision.score}/100"
          f"   Repeat offender: {decision.is_repeat_offender}")
    print(f"Context  : {decision.context_provider}"
          f"{'  (MOCK - not Meko)' if decision.context_is_mock else ''}")
    for line in decision.explanation:
        print(f"  {line}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=None, help="memory DB path")
    parser.add_argument("--json", action="store_true", help="also dump JSON traces")
    args = parser.parse_args()

    if args.db:
        db_path = args.db
    else:
        db_path = str(Path(tempfile.mkdtemp(prefix="fraud-demo-")) / "memory.sqlite3")
    print(f"Shared memory database: {db_path}")
    print("All data in this demo is synthetic.")

    agent = FraudAgent.with_local_mock(db_path)

    banner("ACT 1 - First attack (victim A, session 1)")
    print(ATTACK_MESSAGE_A)
    first = agent.evaluate(FraudEvent(
        event_id="evt-001", session_id="session-A1", victim_id="victim-A",
        channel="sms", message=ATTACK_MESSAGE_A, amount=4900, currency="USD",
        recipient_account=SYNTHETIC_ACCOUNT,
        url="https://secure-bank-verify1.xyz/login",
    ))
    show(first)
    print("\n-> Flagged for review. Script fingerprint, recipient-account hash")
    print("   and domain family are written to shared memory.")

    banner("ACT 2 - Second victim, same script, rotated domain (session 2)")
    print(ATTACK_MESSAGE_B)
    # A brand-new agent instance: nothing is carried in process memory.
    # Recognition must come from the persisted shared memory layer.
    agent2 = FraudAgent.with_local_mock(db_path)
    second = agent2.evaluate(FraudEvent(
        event_id="evt-002", session_id="session-B1", victim_id="victim-B",
        channel="chat", message=ATTACK_MESSAGE_B, amount=4800, currency="USD",
        recipient_account=SYNTHETIC_ACCOUNT,
        url="https://secure-bank-verify2.top/login",
    ))
    show(second)

    banner("ACT 3 - Interception and explanation")
    print(f"Act 1: {first.decision} ({first.score}/100)   "
          f"Act 2: {second.decision} ({second.score}/100)")
    print("The second attack was blocked because shared memory connected it")
    print("to the first: same script template, same recipient-account hash,")
    print("same domain family - even though the victim, session, amount and")
    print("exact domain all changed. Every point of the score is explained")
    print("above, and the full trace is persisted for audit.")

    history = agent2.decision_history()
    print(f"\nPersisted decision traces: {len(history)} "
          f"({', '.join(t['event_id'] + ':' + t['decision'] for t in reversed(history))})")
    if args.json:
        print(json.dumps(second.to_dict(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
