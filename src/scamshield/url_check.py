"""Offline URL risk heuristics: lookalike brand domains, shorteners, risky TLDs, raw IPs, punycode.

No network calls, so it is fast, free and safe to run on hostile input. live_check.py adds the live lookups
(registry age, DNS, short-link target, Google Safe Browsing) on top of this.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from pydantic import BaseModel

# Official domains of brands scammers commonly impersonate in India.
# Keep this list current: banks are moving to the RBI-mandated ".bank.in" domains, add them as they go live.
OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "indiapost": {"indiapost.gov.in"},
    "incometax": {"incometax.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "uidai": {"uidai.gov.in"},
    "npci": {"npci.org.in"},
    "irctc": {"irctc.co.in"},
    "bses": {"bsesdelhi.com"},
}
TRUSTED_SUFFIXES = (".bank.in", ".gov.in", ".nic.in")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "goo.gl", "t.co", "ow.ly"}
RISKY_TLDS = {
    "xyz",
    "top",
    "online",
    "site",
    "club",
    "live",
    "link",
    "click",
    "shop",
    "info",
    "buzz",
    "icu",
    "cfd",
    "sbs",
}


class UrlReport(BaseModel):
    url: str
    domain: str
    risk: int  # 0-100
    reasons: list[str]
    # Filled in by the live checks (live_check.py); None when not checked or the lookup failed.
    live_checked: bool = False
    domain_age_days: int | None = None
    registered: bool | None = None
    resolves: bool | None = None
    expands_to: str | None = None
    safe_browsing_match: bool | None = None


def registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "gov", "org", "bank", "net", "ac"} and parts[-1] == "in":
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_url(url: str) -> UrlReport:
    raw = url if re.match(r"^[a-z]+://", url, re.I) else "http://" + url
    host = (urlparse(raw).hostname or "").lower()
    reasons: list[str] = []
    risk = 10

    if not host:
        return UrlReport(url=url, domain="", risk=50, reasons=["Could not parse a domain from this link."])

    reg = registered_domain(host)
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        risk += 50
        reasons.append("Link uses a raw IP address instead of a company website.")
    if host.startswith("xn--") or ".xn--" in host:
        risk += 40
        reasons.append("Domain uses punycode, often used to imitate real brand names.")
    if reg in SHORTENERS:
        risk += 35
        reasons.append("Link shortener hides the real destination.")
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        risk += 25
        reasons.append(f"Uncommon domain ending '.{host.rsplit('.', 1)[-1]}' often used by throwaway scam sites.")

    # Restricted registries: only RBI-verified banks get ".bank.in" and only government bodies get ".gov.in"/".nic.in",
    # so any host under them is genuine.
    if host.endswith(TRUSTED_SUFFIXES) or any(reg in off or host in off for off in OFFICIAL_DOMAINS.values()):
        return UrlReport(
            url=url, domain=host, risk=0, reasons=["Official website (bank, government or known brand domain)."]
        )

    # A brand counts only at the start or end of a label piece ("sbi-kyc", "onlinesbi"), not mid-word ("taxisbooking").
    pieces = [p for label in host.split(".") for p in label.split("-") if p]
    for brand, official in OFFICIAL_DOMAINS.items():
        if any(p.startswith(brand) or p.endswith(brand) for p in pieces):
            risk += 55
            reasons.append(
                f"Mentions '{brand.upper()}' but is not an official {brand.upper()} domain ({', '.join(sorted(official))})."
            )
            break

    if any(k in host for k in ("kyc", "verify", "update", "refund", "reward", "claim", "secure-login", "helpdesk")):
        risk += 20
        reasons.append("Domain contains bait words like 'kyc', 'verify', 'refund' or 'reward'.")
    if raw.lower().startswith("http://") and "://" in url:
        risk += 5
        reasons.append("Not using HTTPS.")
    if not reasons:
        reasons.append("No obvious red flags in the link itself, which does not prove it is safe.")
    return UrlReport(url=url, domain=host, risk=min(risk, 100), reasons=reasons)
