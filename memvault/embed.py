"""Embeddings for recall.

`HashingEmbedder` runs locally with no model download or network call, so the
reference build works anywhere. It catches shared words and phrases, not deep
meaning. For production, plug in a real model by implementing `Embedder`
(any object with `dim` and `embed(text) -> list[float]`).
"""
from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

_WORD = re.compile(r"[a-z0-9]+")
_STOP = {
    "a", "an", "the", "is", "are", "was", "to", "of", "and", "or", "in", "on", "for",
    "with", "at", "by", "it", "be", "this", "that", "my", "i", "me", "we", "our", "what",
    "does", "do", "who", "how", "which",
}


class Embedder(Protocol):
    dim: int

    def embed(self, text: str) -> list[float]: ...


def _stem(w: str) -> str:
    for suf in ("ing", "ies", "es", "ed", "s"):
        if len(w) > len(suf) + 2 and w.endswith(suf):
            return w[: -len(suf)]
    return w


class HashingEmbedder:
    def __init__(self, dim: int = 512):
        self.dim = dim

    def _features(self, text: str) -> list[str]:
        words = [_stem(w) for w in _WORD.findall(text.lower()) if w not in _STOP]
        return words + [f"{a}_{b}" for a, b in zip(words, words[1:])]

    def embed(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for feat in self._features(text):
            h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "big")
            v[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))
