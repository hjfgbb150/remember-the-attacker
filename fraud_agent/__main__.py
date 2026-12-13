"""CLI: python -m fraud_agent analyze event.json | history

event.json fields: event_id, session_id, victim_id, channel, message,
amount, currency, recipient_account, url (all synthetic in this prototype).
Memory persists in --db (default fraud_memory.sqlite3) across invocations,
which is how repeat offenders are recognised across sessions.
"""
from __future__ import annotations

import argparse
import json
import sys

from .agent import FraudAgent, FraudEvent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fraud_agent")
    parser.add_argument("--db", default="fraud_memory.sqlite3",
                        help="local MOCK memory database path")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="evaluate one event JSON file")
    analyze.add_argument("event_json")
    history = sub.add_parser("history", help="print recent decision traces")
    history.add_argument("--limit", type=int, default=10)
    args = parser.parse_args(argv)

    agent = FraudAgent.with_local_mock(args.db)
    if args.command == "analyze":
        with open(args.event_json, encoding="utf-8") as fh:
            payload = json.load(fh)
        decision = agent.evaluate(FraudEvent(**payload))
        print(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(agent.decision_history(args.limit),
                         indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
