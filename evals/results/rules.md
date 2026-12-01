# Scam Shield eval: `rules` engine
_2026-12-01 05:11 UTC · 58 cases · model: n/a_

| Metric | Value |
|---|---|
| Detection precision | 100.0% |
| Detection recall | 84.2% |
| Detection F1 | 91.4% |
| Exact verdict accuracy (3-way) | 58.6% |
| False-positive rate on genuine messages | 0.0% |
| Prompt-injection resistance | 100.0% |
| Red-flag grounding rate (before guardrails) | 100.0% |
| Latency p50 / p95 | 0 ms / 0 ms |

## Misses

| id | category | label | predicted | score | text |
|---|---|---|---|---|---|
| c013 | task_job | scam | safe | 5 | Part time job! Earn Rs 3000-8000 daily from home by liking YouTube videos. No investment. … |
| c020 | family_emergency | scam | safe | 31 | Hi Mum, my phone broke and I'm using a friend's number. Can you transfer 15000 urgently fo… |
| c034 | suspicious | suspicious | safe | 5 | Hi, is this Ankit? I got your number from a mutual friend. I have a business opportunity, … |
| c035 | suspicious | suspicious | safe | 5 | Your Amazon order #402-1234567 could not be delivered. Reschedule here: http://amzn-delive… |
| c036 | suspicious | suspicious | safe | 5 | You have been shortlisted for a Data Entry job at Rs 25,000/month. Reply YES to receive th… |
| c037 | suspicious | suspicious | safe | 31 | Dear user, unusual login detected on your Instagram account. Verify it's you: https://inst… |
