"""Threat-intelligence enrichment — a deterministic offline reputation service.

In production this fans out to VirusTotal / GreyNoise / an internal TIP. Here it is a seeded
lookup table (using RFC 5737 documentation IPs and ``.example`` domains) plus a stable hash-based
score for unknown indicators, so enrichment is reproducible with no network and no keys.
"""

from __future__ import annotations

import hashlib

from soc.schemas import Ioc, IocVerdict

# Known-bad indicators (value -> reputation score 0..100).
_KNOWN_BAD: dict[str, int] = {
    "203.0.113.66": 95,
    "198.51.100.23": 88,
    "45.133.10.44": 92,  # note: 45.133.x is a real-world abuse-heavy range; used illustratively
    "evil-c2.example": 98,
    "phish-login.example": 90,
    "mega-exfil.example": 85,
    "e3b0c44298fc1c14": 97,  # short sample sha256 prefix, ransomware dropper
    "d41d8cd98f00b204": 91,
}

# Known-good indicators that should never trip a detection on their own.
_KNOWN_GOOD: dict[str, int] = {
    "8.8.8.8": 2,
    "1.1.1.1": 2,
    "update.microsoft.com": 3,
    "github.com": 2,
    "slack.com": 2,
}

_MALICIOUS_THRESHOLD = 70


def _stable_unknown_score(value: str) -> int:
    """A deterministic low-to-moderate score for indicators we've never seen (0..29)."""
    digest = hashlib.blake2b(value.encode(), digest_size=2).digest()
    return int.from_bytes(digest, "big") % 30


def lookup_ioc(ioc: Ioc) -> IocVerdict:
    key = ioc.value.lower()
    if key in _KNOWN_BAD:
        score = _KNOWN_BAD[key]
        return IocVerdict(ioc=ioc, malicious=True, score=score, source="tip", note="known-bad indicator")
    if key in _KNOWN_GOOD:
        return IocVerdict(ioc=ioc, malicious=False, score=_KNOWN_GOOD[key], source="allowlist", note="known-good")
    score = _stable_unknown_score(key)
    return IocVerdict(ioc=ioc, malicious=score >= _MALICIOUS_THRESHOLD, score=score, source="heuristic", note="no prior reputation")
