"""Deterministic extractors. These are exposed to the agent as tools and used by the rules baseline."""

from __future__ import annotations

import re

from pydantic import BaseModel

URL_RE = re.compile(
    r"\b(?:https?://|www\.)[^\s<>\"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|info|xyz|top|online|site|club|live|link|co|me|io|app|shop|click|ly|gl)(?:/[^\s<>\"']*)?",
    re.I,
)
PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s-]?)?(?:\d[\s-]?){9,12}\d(?!\d)")
UPI_RE = re.compile(
    r"\b[a-z0-9._-]{2,}@(?:ok\w+|ybl|ibl|axl|paytm|upi|apl|ybl|sbi|icici|hdfcbank|axisbank|kotak|freecharge|jio)\b",
    re.I,
)
AMOUNT_RE = re.compile(r"(?:₹|rs\.?|inr)\s?[\d,]+(?:\.\d+)?|[\d,]+(?:\.\d+)?\s?(?:rupees|lakh|crore)", re.I)

OTP_ASK_RE = re.compile(
    r"(share|send|tell|give|forward|reply with|provide|bata(?:o|iye)|bhej(?:o|iye|en))\b[^.\n]{0,40}\b(otp|pin|cvv|password|code)"
    r"|\b(otp|pin|cvv)\b[^.\n]{0,30}\b(share|send|bata|bhej|tell|provide)",
    re.I,
)


# Entering a UPI PIN only ever sends money, so "enter your PIN to receive/claim" is always a trick,
# even though "enter OTP to log in" on its own is a normal instruction.
PIN_TO_RECEIVE_RE = re.compile(
    r"\b(enter|type|input|put|daal(?:o|iye|en)?)\b[^.\n]{0,30}\b(upi )?pin\b[^.\n]{0,40}"
    r"\b(receive|get|claim|accept|credit(?:ed)?|refund|cashback|paisa|paise)",
    re.I,
)

NEGATION_RE = re.compile(r"(do not|don't|dont|never|not to|mat|na kare[ny]?|kabhi na)\W+(?:\w+\W+){0,2}$", re.I)


def find_secret_code_asks(text: str) -> list[str]:
    """Return phrases that ask for an OTP/PIN, skipping warnings like 'never share your OTP'."""
    hits = []
    for m in [*OTP_ASK_RE.finditer(text), *PIN_TO_RECEIVE_RE.finditer(text)]:
        before = text[max(0, m.start() - 25) : m.start()]
        if NEGATION_RE.search(before) or re.match(r"(?i)\s*(not|never)\b", text[m.end() : m.end() + 6]):
            continue
        sentence = text[m.start() : m.end() + 60].split(".")[0]
        if re.search(r"(?i)deliver", sentence):  # "share OTP with the delivery agent" is a normal delivery check
            continue
        hits.append(m.group(0))
    return hits


def asks_for_secret_code(text: str) -> bool:
    return bool(find_secret_code_asks(text))


class Extracted(BaseModel):
    urls: list[str]
    phone_numbers: list[str]
    upi_ids: list[str]
    amounts: list[str]
    asks_for_secret_code: bool


def _dedupe(items: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for it in items:
        seen.setdefault(it.strip().rstrip(".,)"), None)
    return list(seen)


def extract_entities(text: str) -> Extracted:
    urls = _dedupe(URL_RE.findall(text))
    upis = _dedupe(UPI_RE.findall(text))
    # Phones: skip digit runs that are part of URLs or amounts.
    phones = []
    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 10 <= len(digits) <= 13:
            phones.append(m.group().strip())
    return Extracted(
        urls=urls,
        phone_numbers=_dedupe(phones),
        upi_ids=upis,
        amounts=_dedupe(AMOUNT_RE.findall(text)),
        asks_for_secret_code=asks_for_secret_code(text),
    )
