"""Similar-incident retrieval — offline embeddings over a small corpus of past incidents.

Analysts triage faster when they can see "we've seen this before." In production the corpus is
your incident history in pgvector; here it's a seeded set with dependency-light hashing-trick
embeddings so retrieval is deterministic and offline. The interface (embed + cosine + top-k) is
the same one a real vector store exposes.
"""

from __future__ import annotations

import math
import re

import numpy as np

DIM = 256

# Seeded "past incidents": (id, summary used for similarity).
_CORPUS: list[tuple[str, str]] = [
    ("INC-1042", "phishing email with malicious attachment led to user execution on a sales laptop"),
    ("INC-1067", "impossible travel sign-in from a foreign country on a valid account, later benign VPN"),
    ("INC-1091", "ransomware encrypting files and deleting shadow copies on a fileserver"),
    ("INC-1120", "powershell encoded command beaconing to a known command and control domain"),
    ("INC-1155", "brute force password spray against the vpn gateway from a hostile ip"),
    ("INC-1188", "data exfiltration large upload to external cloud storage from a build runner"),
    ("INC-1203", "mimikatz lsass credential dumping followed by lateral movement over rdp"),
]


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def embed(text: str) -> np.ndarray:
    vec = np.zeros(DIM, dtype=np.float64)
    for tok in _tokens(text):
        h = int.from_bytes(tok.encode(), "little", signed=False)
        vec[h % DIM] += 1.0
    norm = np.linalg.norm(vec)
    return vec / norm if norm else vec


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    return float(np.dot(a, b) / denom) if denom else 0.0


_CORPUS_VECS = [(cid, embed(summary)) for cid, summary in _CORPUS]


def similar_incidents(text: str, k: int = 3, threshold: float = 0.2) -> list[str]:
    q = embed(text)
    scored = [(cid, cosine(q, vec)) for cid, vec in _CORPUS_VECS]
    scored.sort(key=lambda x: x[1], reverse=True)
    return [cid for cid, score in scored[:k] if score >= threshold and not math.isnan(score)]
