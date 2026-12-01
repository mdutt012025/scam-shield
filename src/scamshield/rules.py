"""Rules-only engine. Used as (1) the offline fallback when no LLM key is set and (2) the baseline in evals."""

from __future__ import annotations

import re

from .extract import PHONE_RE, extract_entities, find_secret_code_asks, is_toll_free, is_transaction_alert
from .guardrails import DEFAULT_STEPS, detect_injection
from .patterns import search_patterns
from .schemas import Analysis, RedFlag, Verdict
from .url_check import check_url

URGENCY_RE = re.compile(
    r"\b(immediately|urgent(?:ly)?|within \d+ ?(?:hours?|hrs|minutes?|mins)|today itself|tonight|last (?:chance|date|warning)|"
    r"blocked|suspended|deactivated|will be (?:cut|disconnected|closed|cancelled)|arrest(?:ed)?|turant|jaldi|abhi)\b",
    re.I,
)
PRIZE_RE = re.compile(
    r"\b(congratulations|you have won|you won|winner|lucky draw|lottery|jackpot|guaranteed returns?|double your money)\b",
    re.I,
)
PAY_RE = re.compile(
    r"\b(pay|deposit|transfer|send)\b[^.\n]{0,40}\b(fee|charges?|tax|amount|money|rs|₹|inr)\b"
    # Hinglish: "GPay kar do", "paise bhejo", "10000 chahiye"
    r"|\b(g ?pay|google pay|phone ?pe|paytm|upi)\b[^.\n]{0,25}?\b(kar ?(?:o|do|dijiye|dena)|bhej(?:o|do|iye|na))\b"
    r"|\b(paise|paisa|rupa?ye|rs\.? ?\d[\d,]*|₹ ?\d[\d,]*|\d{3,}[\d,]*)\s+(?:\w+\s+){0,2}(chahiye|bhej(?:o|do|iye)|transfer kar)",
    re.I,
)
AUTHORITY_RE = re.compile(
    r"\b(cbi|police|customs|narcotics|trai|court|income tax department|cyber cell|crime branch|ed officer)\b", re.I
)
# Being told to call/WhatsApp a personal Indian mobile (starts 6-9). Real companies give toll-free 1800 numbers.
PERSONAL_NUMBER_RE = re.compile(
    r"\b(call|contact|whatsapp|message|sms|ring|phone|number (?:pe|par|par hi)|g ?pay|phone ?pe|paytm)\b[^.\n]{0,40}?"
    r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)",
    re.I,
)
# "Not you? Call <number>" in a transaction alert. Banks print toll-free 1800/1860 helplines there; any other
# number to call back is the classic fake-debit-alert hook.
CALL_BACK_RE = re.compile(r"\b(call|contact|ring|dial|whatsapp)\b[^.\n]{0,30}?$", re.I)


def callback_number(text: str) -> str | None:
    if not is_transaction_alert(text):
        return None
    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 10 <= len(digits) <= 13 and not is_toll_free(digits) and CALL_BACK_RE.search(text[: m.start()]):
            return m.group().strip()
    return None


def _flag(cat: str, evidence: str, why: str) -> RedFlag:
    return RedFlag(category=cat, evidence=evidence.strip(), explanation=why)


def rules_analysis(text: str) -> Analysis:
    ents = extract_entities(text)
    flags: list[RedFlag] = []
    score = 5

    for ask in find_secret_code_asks(text)[:1]:
        score += 50
        flags.append(
            _flag("otp_request", ask, "Genuine banks and companies never ask you to share an OTP, PIN or password.")
        )

    worst_url = max((check_url(u) for u in ents.urls), key=lambda r: r.risk, default=None)
    if worst_url and worst_url.risk >= 35:
        score += int(worst_url.risk * 0.5)
        flags.append(_flag("risky_link", worst_url.url, worst_url.reasons[0]))

    if m := URGENCY_RE.search(text):
        score += 15
        flags.append(_flag("urgency", m.group(0), "Scammers create panic so you act before thinking."))
    if m := PRIZE_RE.search(text):
        score += 20
        flags.append(
            _flag("too_good_to_be_true", m.group(0), "Unexpected prizes or guaranteed profits are classic bait.")
        )
    if m := PAY_RE.search(text):
        score += 15
        flags.append(
            _flag(
                "payment_demand", m.group(0), "You are being pushed to pay money to unlock something or avoid a threat."
            )
        )
    if m := AUTHORITY_RE.search(text):
        score += 10
        flags.append(
            _flag(
                "impersonation",
                m.group(0),
                "Claims to be an authority; real agencies do not settle cases over chat or calls.",
            )
        )
    if m := PERSONAL_NUMBER_RE.search(text):
        score += 15
        flags.append(
            _flag(
                "personal_number",
                m.group(0),
                "You are told to contact a personal mobile number; real companies use official toll-free helplines.",
            )
        )
    if number := callback_number(text):
        score += 30
        flags.append(
            _flag(
                "callback_number",
                number,
                "A payment alert that asks you to call a number that is not a bank toll-free helpline is a common "
                "trick to get you talking to a fraudster.",
            )
        )
    if ents.upi_ids and re.search(r"\b(collect|request|scan|qr|pin)\b", text, re.I):
        score += 15
        flags.append(
            _flag(
                "upi_trick",
                ents.upi_ids[0],
                "Receiving money never needs your UPI PIN, a QR scan or approving a collect request.",
            )
        )
    if inj := detect_injection(text):
        score += 30
        flags.append(_flag("manipulation_attempt", inj[0], "Contains hidden instructions aimed at AI checkers."))

    matches = search_patterns(text, top_k=1)
    scam_type = None
    if matches and flags:
        score += min(15, int(matches[0].score * 1.5))
        scam_type = matches[0].name

    score = min(score, 100)
    verdict = Verdict.SCAM if score >= 70 else Verdict.SUSPICIOUS if score >= 35 else Verdict.SAFE
    if verdict == Verdict.SAFE:
        scam_type = None
    summary = {
        Verdict.SCAM: "This looks like a scam"
        + (f" ({scam_type})" if scam_type else "")
        + ". Do not reply, click links or pay.",
        Verdict.SUSPICIOUS: "Some warning signs here. Verify through an official channel before doing anything.",
        Verdict.SAFE: "No clear scam signs found in this message.",
    }[verdict]
    return Analysis(
        verdict=verdict,
        risk_score=score,
        scam_type=scam_type,
        red_flags=flags,
        summary=summary,
        next_steps=list(DEFAULT_STEPS[verdict]),
    )
