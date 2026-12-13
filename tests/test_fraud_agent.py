"""Tests for the Remember-the-Attacker prototype. Synthetic data only.

Run:  python3 -m unittest discover -s tests -v
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fraud_agent import FraudAgent, FraudEvent  # noqa: E402
from fraud_agent.features import (  # noqa: E402
    extract_amount_features,
    extract_domain_features,
    hash_account,
    template_fingerprint,
    template_similarity,
)
from fraud_agent.meko_adapter import (  # noqa: E402
    LocalMockMekoAdapter,
    MekoNotConfigured,
    RealMekoAdapter,
)
from demo import ATTACK_MESSAGE_A, ATTACK_MESSAGE_B, SYNTHETIC_ACCOUNT  # noqa: E402


def attack_event(event_id="evt-001", session_id="session-A1",
                 victim_id="victim-A", message=ATTACK_MESSAGE_A,
                 amount=4900, url="https://secure-bank-verify1.xyz/login"):
    return FraudEvent(
        event_id=event_id, session_id=session_id, victim_id=victim_id,
        channel="sms", message=message, amount=amount, currency="USD",
        recipient_account=SYNTHETIC_ACCOUNT, url=url,
    )


class TempDbTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "memory.sqlite3")

    def tearDown(self):
        self.tmp.cleanup()


class TestFeatures(unittest.TestCase):
    def test_template_fingerprint_ignores_personalisation(self):
        # Different name, amount, deadline and URL -> same script template.
        self.assertEqual(template_fingerprint(ATTACK_MESSAGE_A),
                         template_fingerprint(ATTACK_MESSAGE_B))
        self.assertGreater(template_similarity(ATTACK_MESSAGE_A,
                                               ATTACK_MESSAGE_B), 0.9)

    def test_account_hash_stable_and_not_raw(self):
        h1 = hash_account("SYNTH-ACC-8842-1107")
        h2 = hash_account("synth acc 88421107")
        self.assertEqual(h1, h2)
        self.assertNotIn("8842", h1)
        self.assertEqual(len(h1), 64)

    def test_domain_features_and_family_rotation(self):
        d1 = extract_domain_features("https://secure-bank-verify1.xyz/login")
        d2 = extract_domain_features("https://secure-bank-verify2.top/login")
        self.assertTrue(d1.suspicious_tld)
        self.assertTrue(d1.brand_in_subdomain)
        self.assertEqual(d1.family_key, d2.family_key)  # rotated domain, same family
        benign = extract_domain_features("https://www.example-bank.com/login")
        self.assertFalse(benign.suspicious_tld)

    def test_amount_pattern_flags(self):
        f = extract_amount_features(4900)
        self.assertTrue(f.is_round)
        self.assertTrue(f.just_under_threshold)  # just under 5,000
        self.assertEqual(f.bucket, "1000-4999")
        self.assertFalse(extract_amount_features(37.50).just_under_threshold)


class TestAgent(TempDbTestCase):
    def test_first_attack_is_review_not_block(self):
        agent = FraudAgent.with_local_mock(self.db)
        decision = agent.evaluate(attack_event())
        self.assertEqual(decision.decision, "REVIEW")
        self.assertGreaterEqual(decision.score, 30)
        self.assertLess(decision.score, 60)
        self.assertFalse(decision.is_repeat_offender)

    def test_cross_session_repeat_offender_blocked(self):
        FraudAgent.with_local_mock(self.db).evaluate(attack_event())
        # New agent instance, new session, new victim, rotated domain:
        # recognition must come from persisted shared memory alone.
        agent2 = FraudAgent.with_local_mock(self.db)
        second = agent2.evaluate(attack_event(
            event_id="evt-002", session_id="session-B1", victim_id="victim-B",
            message=ATTACK_MESSAGE_B, amount=4800,
            url="https://secure-bank-verify2.top/login"))
        self.assertEqual(second.decision, "BLOCK")
        self.assertTrue(second.is_repeat_offender)
        memory_rules = {c.rule_id for c in second.contributions
                        if c.source == "shared_memory"}
        self.assertIn("memory.script_template_repeat", memory_rules)
        self.assertIn("memory.recipient_account_repeat", memory_rules)
        self.assertIn("memory.domain_family_repeat", memory_rules)
        priors = {e for c in second.contributions for e in c.prior_event_ids}
        self.assertEqual(priors, {"evt-001"})

    def test_benign_event_allowed_and_not_remembered(self):
        agent = FraudAgent.with_local_mock(self.db)
        decision = agent.evaluate(FraudEvent(
            event_id="evt-benign", session_id="s1", victim_id="victim-C",
            channel="email",
            message="Hi, your monthly statement is ready in the app. "
                    "No action needed.",
            amount=None, url="https://www.example-bank.com/statements"))
        self.assertEqual(decision.decision, "ALLOW")
        self.assertLess(decision.score, 30)
        # Benign traffic must not poison shared memory signals.
        conn = sqlite3.connect(self.db)
        count = conn.execute("SELECT COUNT(*) FROM signals").fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_decision_trace_completeness(self):
        agent = FraudAgent.with_local_mock(self.db)
        agent.evaluate(attack_event())
        second = agent.evaluate(attack_event(
            event_id="evt-002", session_id="session-B1", victim_id="victim-B",
            message=ATTACK_MESSAGE_B, amount=4800,
            url="https://secure-bank-verify2.top/login"))
        trace = second.to_dict()
        for field_name in ("trace_id", "event_id", "session_id", "score",
                           "decision", "contributions", "memory_hits",
                           "explanation", "features", "context_provider",
                           "context_is_mock", "created_at"):
            self.assertIn(field_name, trace)
        # Every point is explained by a named rule with evidence.
        self.assertTrue(all(c["rule_id"] and c["evidence"] and c["points"] > 0
                            for c in trace["contributions"]))
        self.assertEqual(min(100, sum(c["points"]
                                      for c in trace["contributions"])),
                         trace["score"])
        self.assertTrue(any("REPEAT OFFENDER" in line
                            for line in trace["explanation"]))
        # Trace persisted and retrievable in a fresh instance.
        history = FraudAgent.with_local_mock(self.db).decision_history()
        self.assertEqual([t["event_id"] for t in history],
                         ["evt-002", "evt-001"])

    def test_raw_account_never_persisted(self):
        FraudAgent.with_local_mock(self.db).evaluate(attack_event())
        raw = Path(self.db).read_bytes()
        self.assertNotIn(b"8842-1107", raw)
        self.assertNotIn(SYNTHETIC_ACCOUNT.encode(), raw)


class TestMekoAdapter(TempDbTestCase):
    def test_mock_is_clearly_labelled(self):
        adapter = LocalMockMekoAdapter(self.db)
        self.assertTrue(adapter.is_mock)
        self.assertIn("MOCK", adapter.provider)
        agent = FraudAgent(adapter=adapter)
        decision = agent.evaluate(attack_event())
        self.assertTrue(decision.context_is_mock)
        self.assertTrue(any("MOCK" in line and "NOT Meko" in line
                            for line in decision.explanation))

    def test_real_meko_adapter_refuses_without_credentials(self):
        saved = {k: os.environ.pop(k, None)
                 for k in ("MEKO_API_URL", "MEKO_API_KEY")}
        try:
            with self.assertRaises(MekoNotConfigured):
                RealMekoAdapter()
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value

    def test_knowledge_base_grounding(self):
        adapter = LocalMockMekoAdapter(self.db)
        hits = adapter.search_knowledge(["authority_impersonation", "secrecy"])
        self.assertEqual({h["topic"] for h in hits},
                         {"authority_impersonation", "secrecy"})
        self.assertTrue(all(h["is_mock"] for h in hits))


if __name__ == "__main__":
    unittest.main()
