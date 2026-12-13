"""Remember the Attacker — agentic fraud detection with shared memory.

ContextCon Theme 03 prototype. Synthetic data only. The default context
layer is a clearly labelled local MOCK; see MEKO_INTEGRATION.md to switch
to Meko once access is granted.
"""
from .agent import Decision, FraudAgent, FraudEvent
from .features import extract_features, hash_account, template_fingerprint
from .meko_adapter import (
    LocalMockMekoAdapter,
    MekoNotConfigured,
    RealMekoAdapter,
    build_adapter,
)

__all__ = [
    "Decision",
    "FraudAgent",
    "FraudEvent",
    "LocalMockMekoAdapter",
    "MekoNotConfigured",
    "RealMekoAdapter",
    "build_adapter",
    "extract_features",
    "hash_account",
    "template_fingerprint",
]

__version__ = "0.1.0"
