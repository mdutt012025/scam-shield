"""Small retrieval layer over a library of known scam patterns (BM25, no external services)."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from importlib import resources

from pydantic import BaseModel

TOKEN_RE = re.compile(r"[a-z0-9]+")
# Filler words (English and common Hinglish) carry no signal; without this, "you", "to", "on" alone
# made ordinary bank alerts "match" scam patterns and nudged the agent towards a scam verdict.
STOPWORDS = set(
    "a an the and or but if of to in on at by for from with as is are was were be been being it its this that "
    "these those you your yours i me my we our us he she they them their his her not no yes do does did done "
    "will would can could should shall may might must have has had am so than then there here what which who "
    "whom when where why how all any some just only also very more most into out up down over about after "
    "before now please dear hi hello sir madam "
    "hai hain ho hoga ka ki ke ko se me mein aap aapka aapki aapke tum tumhara hum ye yeh woh wo kya kar karo "
    "karein kare raha rahi rahe tha thi the bhi aur ya na nahi".split()
)


class Pattern(BaseModel):
    id: str
    name: str
    description: str
    keywords: str
    advice: str


class PatternMatch(BaseModel):
    id: str
    name: str
    description: str
    advice: str
    score: float


def _tokens(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS]


@lru_cache(maxsize=1)
def load_patterns() -> list[Pattern]:
    raw = resources.files("scamshield").joinpath("data/patterns.json").read_text(encoding="utf-8")
    return [Pattern(**p) for p in json.loads(raw)]


class _BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.4, b: float = 0.75):
        self.docs, self.k1, self.b = docs, k1, b
        self.avgdl = sum(map(len, docs)) / len(docs)
        df = Counter(t for d in docs for t in set(d))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.tf = [Counter(d) for d in docs]

    def scores(self, query: list[str]) -> list[float]:
        out = []
        for tf, d in zip(self.tf, self.docs, strict=True):
            s = 0.0
            for q in set(query):
                if q in tf:
                    f = tf[q]
                    s += self.idf[q] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * len(d) / self.avgdl))
            out.append(s)
        return out


@lru_cache(maxsize=1)
def _index() -> _BM25:
    # Keywords are repeated so they weigh more than the free-text description.
    return _BM25([_tokens(f"{p.name} {p.description} {p.keywords} {p.keywords}") for p in load_patterns()])


def search_patterns(text: str, top_k: int = 3, min_score: float = 3.0) -> list[PatternMatch]:
    pats = load_patterns()
    scored = sorted(zip(_index().scores(_tokens(text)), pats, strict=True), key=lambda x: x[0], reverse=True)
    return [
        PatternMatch(id=p.id, name=p.name, description=p.description, advice=p.advice, score=round(s, 2))
        for s, p in scored[:top_k]
        if s >= min_score
    ]
