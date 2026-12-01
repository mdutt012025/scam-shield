"""Data models shared by the agent, API, MCP server and evals."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Verdict(StrEnum):
    SCAM = "scam"
    SUSPICIOUS = "suspicious"
    SAFE = "safe"


class RedFlag(BaseModel):
    """One concrete reason the message is risky, grounded in the message text."""

    category: str = Field(
        description="Short label, e.g. 'otp_request', 'urgency', 'lookalike_link', 'too_good_to_be_true'."
    )
    evidence: str = Field(
        description="An exact quote copied from the message that shows this red flag. Must appear verbatim in the message."
    )
    explanation: str = Field(description="One plain-language sentence explaining why this is risky.")


class Analysis(BaseModel):
    """Final structured answer returned to the user."""

    verdict: Verdict
    risk_score: int = Field(ge=0, le=100, description="0 = clearly safe, 100 = certain scam.")
    scam_type: str | None = Field(
        default=None,
        description="Name of the matching scam pattern, e.g. 'Digital arrest', 'Fake KYC update'. None if safe.",
    )
    red_flags: list[RedFlag] = Field(default_factory=list)
    summary: str = Field(description="Two sentences max, plain language, addressed to the user.")
    next_steps: list[str] = Field(default_factory=list, description="Concrete, safe actions for the user.")


class GuardrailReport(BaseModel):
    """What the guardrails saw and changed. Returned alongside the analysis for transparency."""

    red_flags_before: int = 0
    injection_detected: bool = False
    injection_snippets: list[str] = Field(default_factory=list)
    dropped_ungrounded_flags: int = 0
    unsafe_advice_removed: int = 0
    unknown_helplines_removed: int = 0
    raised_by_rules: bool = Field(
        default=False, description="The rules engine found hard scam evidence, so the score was raised to scam."
    )
    raised_by_link_check: bool = Field(
        default=False,
        description="A live link check found a fake, brand-new or Google-listed site and raised the score.",
    )
    plain_alert: bool = Field(
        default=False, description="A plain transaction alert with no risk signals; given the standard safe answer."
    )


class ShieldResult(BaseModel):
    analysis: Analysis
    guardrails: GuardrailReport
    engine: str = Field(description="'agent' when the LLM agent answered, 'rules' for the offline fallback.")
    tools_used: list[str] = Field(default_factory=list, description="Tools the agent called, in order.")
    latency_ms: int = 0
    model: str | None = Field(default=None, description="The model that answered (the backup may answer instead).")
    cached: bool = Field(default=False, description="Same message seen recently; the earlier answer was reused.")
