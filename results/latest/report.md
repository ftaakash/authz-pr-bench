### Overall (95% bootstrap CIs over advisory pairs)

| Reviewer | n | Precision | Recall | F1 | Tokens / PR | Cost / PR (USD) | p50 latency (s) | p95 latency (s) |
|---|---|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 554 | 1.00 [0.99, 1.00] | 0.86 [0.82, 0.90] | 0.92 [0.90, 0.95] | 5,335 | 0.0000 | 17.5 | 28.4 |
| semgrep-any | 554 | 0.45 [0.25, 0.67] | 0.03 [0.01, 0.05] | 0.06 [0.03, 0.10] | 0 | 0.0000 | 0.2 | 0.2 |
| semgrep-authz | 554 | 0.29 [0.00, 0.67] | 0.01 [0.00, 0.02] | 0.01 [0.00, 0.03] | 0 | 0.0000 | 0.2 | 0.2 |

### F1 by slice (pairs in slice)

| Reviewer | pre-cutoff (published before 2026-07-01) | post-cutoff (published 2026-07-01 or later) | CWE-285 | CWE-639 | CWE-862 | CWE-863 |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 0.90 [0.86, 0.93] (n=152) | 0.96 [0.93, 0.98] (n=125) | 0.89 [0.76, 0.98] (n=21) | 0.90 [0.84, 0.95] (n=72) | 0.95 [0.91, 0.98] (n=87) | 0.93 [0.89, 0.96] (n=97) |
| semgrep-any | 0.05 [0.01, 0.10] (n=152) | 0.07 [0.02, 0.14] (n=125) | 0.00 [0.00, 0.00] (n=21) | 0.03 [0.00, 0.08] (n=72) | 0.06 [0.00, 0.14] (n=87) | 0.09 [0.02, 0.17] (n=97) |
| semgrep-authz | 0.03 [0.00, 0.06] (n=152) | 0.00 [0.00, 0.00] (n=125) | 0.00 [0.00, 0.00] (n=21) | 0.00 [0.00, 0.00] (n=72) | 0.02 [0.00, 0.07] (n=87) | 0.02 [0.00, 0.06] (n=97) |

### Recall by slice

| Reviewer | pre-cutoff (published before 2026-07-01) | post-cutoff (published 2026-07-01 or later) | CWE-285 | CWE-639 | CWE-862 | CWE-863 |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 0.82 [0.75, 0.88] | 0.92 [0.87, 0.96] | 0.81 [0.62, 0.95] | 0.82 [0.72, 0.90] | 0.91 [0.84, 0.97] | 0.87 [0.79, 0.93] |
| semgrep-any | 0.03 [0.01, 0.05] | 0.04 [0.01, 0.08] | 0.00 [0.00, 0.00] | 0.01 [0.00, 0.04] | 0.03 [0.00, 0.08] | 0.05 [0.01, 0.09] |
| semgrep-authz | 0.01 [0.00, 0.03] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.01 [0.00, 0.03] | 0.01 [0.00, 0.03] |

### Counts and status

| Reviewer | TP | FP | FN | TN | Total cost (USD) | Non-ok statuses |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 239 | 1 | 38 | 276 | 0.00 | none |
| semgrep-any | 9 | 11 | 268 | 266 | 0.00 | none |
| semgrep-authz | 2 | 5 | 275 | 272 | 0.00 | none |
