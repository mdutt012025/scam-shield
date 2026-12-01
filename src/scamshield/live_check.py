"""Live link reputation, checked when a message arrives. The link itself is never opened.

For each link, in parallel and within a few seconds:
  * domain age   the public domain registry (RDAP) says when the site was registered. Scam sites are
                 usually days or weeks old; real banks and government sites are years old.
  * exists       a DNS lookup: does the domain point anywhere at all?
  * short links  asks the shortener (bit.ly etc.) where the link points, without visiting the destination,
                 then checks that destination too. Only known shortener hosts are ever contacted.
  * Safe Browsing  Google's list of known phishing/malware links, if SAFE_BROWSING_API_KEY is set (free).

Every lookup is optional: on any error or timeout it is skipped and the offline checks still apply.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import ssl
import time
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx

from .url_check import SHORTENERS, UrlReport, check_url, registered_domain

log = logging.getLogger("scamshield")

TIMEOUT_S = float(os.getenv("SCAMSHIELD_LINK_TIMEOUT", "3"))
NEW_DAYS, YOUNG_DAYS, ESTABLISHED_DAYS = 30, 180, 3 * 365
_SSL = ssl.create_default_context()  # the OS certificate store, so it also works behind antivirus/proxy inspection
_domain_cache: dict[str, tuple[float, dict]] = {}
_CACHE_TTL_S = 24 * 3600


def enabled() -> bool:
    return os.getenv("SCAMSHIELD_LIVE_CHECKS", "1").lower() not in {"0", "false", "no", "off"}


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT_S, verify=_SSL, headers={"User-Agent": "scam-shield-link-check"})


async def rdap_registered(domain: str) -> datetime | None | bool:
    """Registration date; False if the registry has no such domain; None if unknown."""
    async with _client() as c:
        r = await c.get(
            f"https://rdap.org/domain/{domain}", follow_redirects=True, headers={"Accept": "application/rdap+json"}
        )
    if r.status_code == 404:
        return False
    if r.status_code != 200:
        return None
    for e in r.json().get("events", []):
        if e.get("eventAction") == "registration" and e.get("eventDate"):
            return datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
    return None


async def resolves(host: str) -> bool:
    loop = asyncio.get_running_loop()
    try:
        await loop.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False


async def expand_short_link(url: str) -> str | None:
    """Ask a known shortener where its link points (one request to the shortener, never to the destination)."""
    raw = url if "://" in url else "https://" + url
    if registered_domain((urlparse(raw).hostname or "").lower()) not in SHORTENERS:
        return None
    async with _client() as c:
        r = await c.head(raw.replace("http://", "https://", 1), follow_redirects=False)
    return r.headers.get("location") if r.is_redirect else None


async def safe_browsing(urls: list[str]) -> set[str]:
    key = os.getenv("SAFE_BROWSING_API_KEY")
    if not key or not urls:
        return set()
    body = {
        "client": {"clientId": "scam-shield", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    async with _client() as c:
        r = await c.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body)
    r.raise_for_status()
    return {m["threat"]["url"] for m in r.json().get("matches", [])}


async def _safely(coro, default=None):
    try:
        return await asyncio.wait_for(coro, TIMEOUT_S)
    except Exception as exc:  # network trouble must never break a check
        log.info("live link check skipped: %r", exc)
        return default


async def domain_facts(domain: str, host: str) -> dict:
    hit = _domain_cache.get(domain)
    if hit and time.monotonic() - hit[0] < _CACHE_TTL_S:
        return hit[1]
    registered, exists = await asyncio.gather(_safely(rdap_registered(domain)), _safely(resolves(host)))
    facts = {"registered": registered, "exists": exists}
    if registered is not None or exists is not None:  # don't cache a total failure
        _domain_cache[domain] = (time.monotonic(), facts)
    return facts


def _apply(report: UrlReport, facts: dict, flagged: bool) -> UrlReport:
    r = report.model_copy(deep=True)
    official = r.risk == 0
    if flagged:
        r.risk, r.safe_browsing_match = 100, True
        r.reasons.insert(0, "Google Safe Browsing lists this link as phishing or malware.")
    registered, exists = facts.get("registered"), facts.get("exists")
    if registered is False and exists is not False:
        # Some registries (e.g. ".us") answer "not found" even for live sites, so "not registered" only counts
        # when DNS agrees the domain does not exist.
        registered = None
    if registered is False:
        r.registered = False
        if not official:
            r.risk = min(100, r.risk + 30)
            r.reasons.append("This website address is not registered at all: the link is fake or already taken down.")
    elif isinstance(registered, datetime):
        days = (datetime.now(UTC) - registered).days
        r.registered, r.domain_age_days = True, days
        if not official:
            if days < NEW_DAYS:
                r.risk = min(100, r.risk + 45)
                r.reasons.append(f"Website was registered only {days} day(s) ago. Scam sites are usually brand new.")
            elif days < YOUNG_DAYS:
                r.risk = min(100, r.risk + 20)
                r.reasons.append(f"Website is only about {days // 30} month(s) old.")
            elif days >= ESTABLISHED_DAYS and r.risk <= 15:
                r.risk = 5
                r.reasons = [f"Established website, registered {days // 365} years ago, with no warning signs."]
    r.resolves = exists
    if exists is False and registered is not False and not official:
        r.risk = min(100, r.risk + 15)
        r.reasons.append("The website does not currently exist on the internet (no DNS record).")
    r.live_checked = True
    return r


async def check_url_live(url: str, flagged: set[str] | None = None) -> UrlReport:
    report = check_url(url)
    if not report.domain:
        return report
    target = await _safely(expand_short_link(url))
    if target:
        inner = await check_url_live(target, flagged)
        inner.reasons.insert(0, f"Short link that really goes to {inner.domain}.")
        inner.url, inner.expands_to = url, target
        inner.risk = max(inner.risk, 35)  # hiding the destination is itself a warning sign
        return inner
    facts = await domain_facts(registered_domain(report.domain), report.domain)
    return _apply(report, facts, bool(flagged and url in flagged))


async def check_urls_live(urls: list[str]) -> list[UrlReport]:
    """Offline + live checks for every link, in parallel. Falls back to offline checks if live checks are off."""
    if not urls:
        return []
    if not enabled():
        return [check_url(u) for u in urls]
    flagged = await _safely(safe_browsing(urls), default=set())
    return list(await asyncio.gather(*(check_url_live(u, flagged) for u in urls)))
