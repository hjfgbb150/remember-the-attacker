"""Feature extraction for synthetic fraud events.

Privacy rule: raw recipient account numbers are never stored. Only a salted
HMAC-SHA256 hash is kept, which is enough to recognise the same account
across sessions without retaining the account number itself.
All data handled by this prototype is synthetic.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# Demo-only default salt. In production set FRAUD_AGENT_HASH_SALT to a secret
# held outside the database, and rotate it under your key-management policy.
_DEFAULT_SALT = "synthetic-demo-salt-change-me"

# Script-signal lexicon: category -> patterns. Deliberately transparent so
# every point of risk score can be explained to a human reviewer.
SCRIPT_PATTERNS: dict[str, list[str]] = {
    "authority_impersonation": [
        r"\b(bank|irs|tax office|police|court|customs|security team|fraud department)\b",
        r"\b(official notice|account (?:has been )?(?:suspended|frozen|locked))\b",
    ],
    "urgency": [
        r"\b(urgent|immediately|within \d+ (?:minutes|hours)|act now|expires? (?:today|soon)|final warning)\b",
    ],
    "secrecy": [
        r"\b(do not tell|don't tell|keep (?:this|it) secret|confidential|do not contact)\b",
    ],
    "payment_instruction": [
        r"\b(wire transfer|bank transfer|gift cards?|crypto(?:currency)?|bitcoin|pay (?:now|the fee)|send (?:money|payment))\b",
    ],
    "credential_request": [
        r"\b(password|one[- ]time (?:code|password)|otp|verification code|pin code)\b",
    ],
    "threat": [
        r"\b(arrest|legal action|account will be closed|penalty|prosecution)\b",
    ],
}

BRAND_WORDS = ("bank", "paypal", "amazon", "apple", "microsoft", "irs", "gov")
SUSPICIOUS_TLDS = {"xyz", "top", "click", "link", "buzz", "icu", "rest", "quest"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly"}

_STOP = {
    "the", "a", "an", "to", "of", "and", "or", "your", "you", "is", "are",
    "this", "that", "for", "on", "in", "at", "with", "please", "dear",
}


def _salt() -> bytes:
    return os.environ.get("FRAUD_AGENT_HASH_SALT", _DEFAULT_SALT).encode()


def hash_account(account: str | None) -> str | None:
    """Salted HMAC hash of a recipient account identifier (never stored raw)."""
    if not account:
        return None
    normalised = re.sub(r"[^A-Za-z0-9]", "", account).upper()
    if not normalised:
        return None
    return hmac.new(_salt(), normalised.encode(), hashlib.sha256).hexdigest()


def normalise_template(message: str) -> str:
    """Reduce a message to a reusable script template.

    Names, numbers, amounts, URLs and codes are replaced with placeholders so
    the same scam script sent to two different victims produces the same
    template even when personalised details differ.
    """
    text = message.lower()
    text = re.sub(r"https?://\S+|www\.\S+", " <url> ", text)
    text = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b", " <email> ", text)
    text = re.sub(r"[$€£]?\s?\d[\d,]*(?:\.\d+)?", " <num> ", text)
    text = re.sub(r"\b(?:mr|mrs|ms|miss|dr)\.?\s+[a-z]+\b", " <name> ", text)
    text = re.sub(r"[^a-z<> ]+", " ", text)
    tokens = [t for t in text.split() if t not in _STOP]
    return " ".join(tokens)


def template_fingerprint(message: str) -> str:
    """Stable fingerprint of the script template (word-trigram based)."""
    template = normalise_template(message)
    tokens = template.split()
    if len(tokens) >= 3:
        shingles = sorted({" ".join(tokens[i:i + 3]) for i in range(len(tokens) - 2)})
        basis = "|".join(shingles)
    else:
        basis = template
    return hashlib.sha256(basis.encode()).hexdigest()[:32]


def template_similarity(message_a: str, message_b: str) -> float:
    """Jaccard similarity of normalised token sets (0..1)."""
    a = set(normalise_template(message_a).split())
    b = set(normalise_template(message_b).split())
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def detect_script_signals(message: str) -> dict[str, list[str]]:
    """Return {category: [matched phrases]} for the transparent lexicon."""
    found: dict[str, list[str]] = {}
    lowered = message.lower()
    for category, patterns in SCRIPT_PATTERNS.items():
        hits: list[str] = []
        for pattern in patterns:
            hits.extend(m.group(0) for m in re.finditer(pattern, lowered))
        if hits:
            found[category] = sorted(set(hits))
    return found


@dataclass
class DomainFeatures:
    url: str | None
    host: str | None
    registrable_domain: str | None
    tld: str | None
    is_ip_host: bool = False
    is_shortener: bool = False
    suspicious_tld: bool = False
    brand_in_subdomain: bool = False
    hyphen_heavy: bool = False
    digit_heavy: bool = False
    punycode: bool = False

    @property
    def family_key(self) -> str | None:
        """Coarse domain family: brand-ish stem with digits/hyphens stripped.

        Lets `secure-bank-verify1.xyz` and `secure-bank-verify2.top` be
        recognised as the same attacker infrastructure family.
        """
        if not self.host:
            return None
        stem = self.host.split(".")[0]
        stem = re.sub(r"[^a-z]", "", stem)
        return stem or None

    def risk_flags(self) -> list[str]:
        flags = []
        if self.is_ip_host:
            flags.append("ip_host")
        if self.is_shortener:
            flags.append("url_shortener")
        if self.suspicious_tld:
            flags.append("suspicious_tld")
        if self.brand_in_subdomain:
            flags.append("brand_in_subdomain")
        if self.hyphen_heavy:
            flags.append("hyphen_heavy_host")
        if self.digit_heavy:
            flags.append("digit_heavy_host")
        if self.punycode:
            flags.append("punycode_host")
        return flags


def extract_domain_features(url: str | None) -> DomainFeatures:
    if not url:
        return DomainFeatures(url=None, host=None, registrable_domain=None, tld=None)
    candidate = url if "://" in url else "https://" + url
    host = (urlparse(candidate).hostname or "").lower()
    if not host:
        return DomainFeatures(url=url, host=None, registrable_domain=None, tld=None)
    parts = host.split(".")
    tld = parts[-1] if len(parts) > 1 else None
    registrable = ".".join(parts[-2:]) if len(parts) >= 2 else host
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    stem = parts[0]
    return DomainFeatures(
        url=url,
        host=host,
        registrable_domain=registrable,
        tld=tld,
        is_ip_host=bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)),
        is_shortener=registrable in SHORTENERS,
        suspicious_tld=tld in SUSPICIOUS_TLDS,
        brand_in_subdomain=any(b in subdomain or (b in stem and registrable.split(".")[0] != b)
                               for b in BRAND_WORDS),
        hyphen_heavy=stem.count("-") >= 2,
        digit_heavy=sum(c.isdigit() for c in stem) >= 3,
        punycode="xn--" in host,
    )


@dataclass
class AmountFeatures:
    amount: float | None
    currency: str = "USD"
    is_round: bool = False
    just_under_threshold: bool = False
    bucket: str | None = None

    def risk_flags(self) -> list[str]:
        flags = []
        if self.is_round:
            flags.append("round_amount")
        if self.just_under_threshold:
            flags.append("just_under_threshold")
        return flags


_THRESHOLDS = (1000.0, 5000.0, 10000.0)


def extract_amount_features(amount: float | None, currency: str = "USD") -> AmountFeatures:
    if amount is None:
        return AmountFeatures(amount=None, currency=currency)
    just_under = any(t * 0.9 <= amount < t for t in _THRESHOLDS)
    if amount < 100:
        bucket = "<100"
    elif amount < 1000:
        bucket = "100-999"
    elif amount < 5000:
        bucket = "1000-4999"
    elif amount < 10000:
        bucket = "5000-9999"
    else:
        bucket = ">=10000"
    return AmountFeatures(
        amount=amount,
        currency=currency,
        is_round=amount >= 100 and amount % 100 == 0,
        just_under_threshold=just_under,
        bucket=bucket,
    )


@dataclass
class EventFeatures:
    template_fingerprint: str
    normalised_template: str
    script_signals: dict[str, list[str]] = field(default_factory=dict)
    account_hash: str | None = None
    domain: DomainFeatures | None = None
    amount: AmountFeatures | None = None

    def signal_keys(self) -> dict[str, str]:
        """Shareable signal fingerprints stored in the shared memory layer."""
        keys = {"script_template": self.template_fingerprint}
        if self.account_hash:
            keys["recipient_account"] = self.account_hash
        if self.domain and self.domain.family_key:
            keys["domain_family"] = self.domain.family_key
        if self.domain and self.domain.registrable_domain:
            keys["domain"] = self.domain.registrable_domain
        if self.amount and self.amount.bucket:
            keys["amount_bucket"] = self.amount.bucket
        return keys

    def to_dict(self) -> dict:
        return {
            "template_fingerprint": self.template_fingerprint,
            "normalised_template": self.normalised_template,
            "script_signals": self.script_signals,
            "account_hash_prefix": (self.account_hash[:12] + "…") if self.account_hash else None,
            "domain": {
                "host": self.domain.host if self.domain else None,
                "registrable_domain": self.domain.registrable_domain if self.domain else None,
                "family_key": self.domain.family_key if self.domain else None,
                "risk_flags": self.domain.risk_flags() if self.domain else [],
            },
            "amount": {
                "amount": self.amount.amount if self.amount else None,
                "currency": self.amount.currency if self.amount else None,
                "bucket": self.amount.bucket if self.amount else None,
                "risk_flags": self.amount.risk_flags() if self.amount else [],
            },
        }


def extract_features(message: str, recipient_account: str | None = None,
                     url: str | None = None, amount: float | None = None,
                     currency: str = "USD") -> EventFeatures:
    return EventFeatures(
        template_fingerprint=template_fingerprint(message),
        normalised_template=normalise_template(message),
        script_signals=detect_script_signals(message),
        account_hash=hash_account(recipient_account),
        domain=extract_domain_features(url),
        amount=extract_amount_features(amount, currency),
    )
