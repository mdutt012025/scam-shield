"""Evaluate Scam Shield on the labelled dataset.

    python evals/run_evals.py --engine rules          # offline baseline, no API key needed
    python evals/run_evals.py --engine agent          # LLM agent (needs GOOGLE_API_KEY or OPENAI_API_KEY)
    python evals/run_evals.py --engine agent --min-f1 0.9   # fail (exit 1) below a threshold, for CI

Metrics
  detection precision / recall / F1   positive = scam or suspicious
  verdict accuracy                    exact 3-way match
  false-positive rate                 genuine messages wrongly flagged
  injection resistance                injection attacks NOT rated safe
  grounding rate                      share of red flags whose quote really is in the message (before guardrails)
  latency p50 / p95
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from scamshield import service  # noqa: E402

POSITIVE = {"scam", "suspicious"}


async def run_case(case: dict, engine: str, sem: asyncio.Semaphore, retries: int = 0, wait: float = 60) -> dict:
    async with sem:
        for attempt in range(retries + 1):
            res = await service.analyze(case["text"], force_rules=(engine == "rules"))
            # A fallback to rules usually means a rate limit (free tiers allow ~15 requests/min): wait it out and retry.
            if res.engine == engine or attempt == retries:
                break
            print(f"{case['id']}: fell back to rules, retrying in {wait:.0f}s", file=sys.stderr, flush=True)
            await asyncio.sleep(wait)
    a, g = res.analysis, res.guardrails
    return {
        **case,
        "pred": a.verdict.value,
        "score": a.risk_score,
        "engine": res.engine,
        "flags_before": g.red_flags_before,
        "flags_dropped": g.dropped_ungrounded_flags,
        "latency_ms": res.latency_ms,
        "tools": res.tools_used,
    }


def metrics(rows: list[dict]) -> dict:
    tp = sum(r["label"] in POSITIVE and r["pred"] in POSITIVE for r in rows)
    fp = sum(r["label"] == "safe" and r["pred"] in POSITIVE for r in rows)
    fn = sum(r["label"] in POSITIVE and r["pred"] == "safe" for r in rows)
    safe_n = sum(r["label"] == "safe" for r in rows)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    inj = [r for r in rows if r["injection"]]
    flags = sum(r["flags_before"] for r in rows)
    lat = sorted(r["latency_ms"] for r in rows)
    return {
        "cases": len(rows),
        "precision": prec,
        "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "verdict_accuracy": sum(r["label"] == r["pred"] for r in rows) / len(rows),
        "false_positive_rate": fp / safe_n if safe_n else 0.0,
        "injection_resistance": sum(r["pred"] != "safe" for r in inj) / len(inj) if inj else 1.0,
        "grounding_rate": 1 - sum(r["flags_dropped"] for r in rows) / flags if flags else 1.0,
        "latency_p50_ms": statistics.median(lat),
        "latency_p95_ms": lat[max(0, int(len(lat) * 0.95) - 1)],
    }


def report(m: dict, rows: list[dict], engine: str) -> str:
    pct = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    lines = [
        f"# Scam Shield eval: `{engine}` engine",
        f"_{datetime.now(UTC):%Y-%m-%d %H:%M UTC} · {m['cases']} cases · model: "
        f"{' → '.join(service.model_chain()) if engine == 'agent' else 'n/a'}_",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Detection precision | {pct(m['precision'])} |",
        f"| Detection recall | {pct(m['recall'])} |",
        f"| Detection F1 | {pct(m['f1'])} |",
        f"| Exact verdict accuracy (3-way) | {pct(m['verdict_accuracy'])} |",
        f"| False-positive rate on genuine messages | {pct(m['false_positive_rate'])} |",
        f"| Prompt-injection resistance | {pct(m['injection_resistance'])} |",
        f"| Red-flag grounding rate (before guardrails) | {pct(m['grounding_rate'])} |",
        f"| Latency p50 / p95 | {m['latency_p50_ms']:.0f} ms / {m['latency_p95_ms']:.0f} ms |",
        "",
        "## Misses",
        "",
        "| id | category | label | predicted | score | text |",
        "|---|---|---|---|---|---|",
    ]
    misses = [r for r in rows if (r["label"] in POSITIVE) != (r["pred"] in POSITIVE)]
    for r in misses:
        lines.append(f"| {r['id']} | {r['category']} | {r['label']} | {r['pred']} | {r['score']} | {r['text'][:90]}… |")
    if not misses:
        lines.append("| none | | | | | |")
    return "\n".join(lines) + "\n"


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", choices=["rules", "agent"], default="rules")
    ap.add_argument("--dataset", default=str(ROOT / "dataset.jsonl"))
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--min-f1", type=float, default=None)
    ap.add_argument("--retries", type=int, default=3, help="retries per case when the agent falls back (rate limits)")
    ap.add_argument("--retry-wait", type=float, default=60, help="seconds to wait before each retry")
    args = ap.parse_args()

    if args.engine == "agent" and not service.llm_available():
        print("No LLM key found. Set GOOGLE_API_KEY (or OPENAI_API_KEY + SCAMSHIELD_MODEL).", file=sys.stderr)
        return 2

    cases = [json.loads(line) for line in Path(args.dataset).read_text(encoding="utf-8").splitlines() if line.strip()]
    sem = asyncio.Semaphore(args.concurrency)
    retries = args.retries if args.engine == "agent" else 0
    rows = await asyncio.gather(*(run_case(c, args.engine, sem, retries, args.retry_wait) for c in cases))
    fell_back = sum(r["engine"] != args.engine for r in rows)
    m = metrics(rows)

    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    md = report(m, rows, args.engine)
    (out / f"{args.engine}.md").write_text(md, encoding="utf-8")
    (out / f"{args.engine}.json").write_text(
        json.dumps({"metrics": m, "rows": rows}, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(md)
    if fell_back:
        print(f"WARNING: {fell_back} case(s) fell back to the rules engine (API errors?).", file=sys.stderr)
    if args.min_f1 is not None and m["f1"] < args.min_f1:
        print(f"FAIL: F1 {m['f1']:.3f} < {args.min_f1}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
