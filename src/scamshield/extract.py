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
        # "share OTP with the delivery agent / your driver to start the trip" is a normal in-person check
        if re.search(r"(?i)deliver|\b(driver|captain|rider|cab|ride|trip)\b", sentence):
            continue
        hits.append(m.group(0))
    return hits


def asks_for_secret_code(text: str) -> bool:
    return bool(find_secret_code_asks(text))


# Bank / UPI / card transaction alerts: a money movement word plus a masked account or card number.
TXN_RE = re.compile(r"\b(debited|credited|spent|withdrawn|deducted|transferred|txn|transaction)\b", re.I)
MASKED_ACCOUNT_RE = re.compile(
    r"\b(?:a/?c|acct|account|card)\b[^.\n]{0,20}?(?:[x*]+\d{3,6}|ending (?:with |in )?\d{4})|(?<!\w)[x*]{2,}\d{4}\b",
    re.I,
)
TOLL_FREE_RE = re.compile(r"(?<!\d)18[06]0[\s-]?\d{2,4}(?:[\s-]?\d{2,4})?(?!\d)")
WARNS_NOT_TO_SHARE_RE = re.compile(r"\b(never|do not|don't|dont|not to)\s+(?:\w+\s+){0,2}(share|disclose|tell)\b", re.I)
SECRET_WORD_RE = re.compile(r"\b(otp|pin|cvv|password)\b", re.I)


def is_transaction_alert(text: str) -> bool:
    return bool(TXN_RE.search(text) and MASKED_ACCOUNT_RE.search(text))


def is_toll_free(number: str) -> bool:
    return re.sub(r"\D", "", number).startswith(("1800", "1860"))


def genuine_signs(text: str) -> list[str]:
    """Things genuine bank/company messages typically contain. Context for the model, never proof on their own."""
    signs = []
    if is_transaction_alert(text):
        signs.append("reads like a bank/UPI transaction alert (money moved + masked account number)")
    if m := TOLL_FREE_RE.search(text):
        signs.append(f"gives a toll-free helpline ({m.group(0)}), not a personal mobile number")
    if WARNS_NOT_TO_SHARE_RE.search(text) and SECRET_WORD_RE.search(text):
        signs.append("warns you NOT to share your OTP/PIN")
    return signs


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
