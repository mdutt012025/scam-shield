"""Live link checks with faked lookups: no network, deterministic."""

from datetime import UTC, datetime, timedelta

import pytest

from scamshield import live_check, service
from scamshield.url_check import check_url

AGES = {"licindia.in": 7000, "fresh-offers.in": 3, "lic-bonus.in": None}  # None = not registered


@pytest.fixture
def fake_lookups(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_LIVE_CHECKS", "1")
    monkeypatch.setattr(live_check, "_domain_cache", {})

    async def rdap(domain):
        if domain not in AGES:
            return None  # registry unknown / lookup failed
        days = AGES[domain]
        return False if days is None else datetime.now(UTC) - timedelta(days=days)

    async def resolves(host):
        return AGES.get(host.removeprefix("www.")) is not None

    async def expand(url):
        return "https://fresh-offers.in/claim" if "bit.ly" in url else None

    async def no_safe_browsing(urls):
        return set()

    monkeypatch.setattr(live_check, "rdap_registered", rdap)
    monkeypatch.setattr(live_check, "resolves", resolves)
    monkeypatch.setattr(live_check, "expand_short_link", expand)
    monkeypatch.setattr(live_check, "safe_browsing", no_safe_browsing)


@pytest.mark.anyio
async def test_unregistered_lookalike_and_brand_new_sites_are_risky(fake_lookups):
    fake, new = await live_check.check_urls_live(["http://lic-bonus.in/claim", "https://fresh-offers.in"])
    assert fake.live_checked and fake.registered is False and fake.risk >= 40
    assert new.domain_age_days == 3 and new.risk >= 50
    assert any("registered only 3 day" in r for r in new.reasons)


@pytest.mark.anyio
async def test_established_site_is_calm_and_government_sites_are_trusted(fake_lookups):
    old, gov = await live_check.check_urls_live(["https://licindia.in", "https://parivahan.gov.in/challan"])
    assert old.risk == 5 and old.domain_age_days == 7000
    assert gov.risk == 0  # .gov.in can only be registered by government bodies


@pytest.mark.anyio
async def test_short_link_is_judged_by_where_it_really_goes(fake_lookups):
    (r,) = await live_check.check_urls_live(["bit.ly/pmkisan-upd"])
    assert r.expands_to == "https://fresh-offers.in/claim"
    assert r.domain == "fresh-offers.in" and r.risk >= 50
    assert "really goes to fresh-offers.in" in r.reasons[0]


@pytest.mark.anyio
async def test_failed_lookups_fall_back_to_offline_checks(monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_LIVE_CHECKS", "1")
    monkeypatch.setattr(live_check, "_domain_cache", {})

    async def down(*_):
        raise OSError("network down")

    for name in ("rdap_registered", "resolves", "expand_short_link", "safe_browsing"):
        monkeypatch.setattr(live_check, name, down)
    (r,) = await live_check.check_urls_live(["http://sbi-kyc-update.xyz"])
    assert r.risk == check_url("http://sbi-kyc-update.xyz").risk and r.domain_age_days is None


@pytest.mark.anyio
async def test_fake_link_cannot_end_up_safe_even_if_the_rules_see_nothing(fake_lookups):
    # Polite wording, no urgency words: only the live check knows the site does not exist.
    res = await service.analyze(
        "Dear policyholder, view your LIC bonus statement at http://lic-bonus.in/claim", force_rules=True
    )
    assert res.analysis.verdict.value != "safe" and res.guardrails.raised_by_link_check
    assert any(f.evidence == "http://lic-bonus.in/claim" for f in res.analysis.red_flags)
