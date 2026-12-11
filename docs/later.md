# Later

Ideas that came up after the v1 scope was frozen, and features cut from v1.

- **LLM benchmark rows** (one-shot Haiku 5.5, agent Haiku 5.5, one-shot Sonnet 5.5): built and tested against
  fakes; to be run once API credentials are available, under a $25 cap.
- **Error analysis** (F5): 20 misses and 20 false alarms of the best LLM reviewer, categorized by hand.
- **Live Action run** on a demo repository: one planted-bug PR and one clean PR.
- **Hand-audited labels** for a random sample of negatives.
- **Real-world scan** of recent merged PRs in 10 OSS web apps; any true finding disclosed privately first.
- Size-matched negatives are still smaller than positives (median 25 vs 41 lines): try a size-stratified report.
- Mass assignment (CWE-915), more languages, a local-model baseline, a results page.
