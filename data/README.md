# authzbench dataset

`authzbench.jsonl`: one JSON object per line. Built on 2026-12-11 by `authzbench build` from the GitHub Advisory Database (reviewed advisories, CWE-639/862/863/285, pip and npm). `build-report.json` counts every advisory that was dropped and why.

| Field | Meaning |
|---|---|
| `id` | `<GHSA id>:pos` or `<GHSA id>:neg` |
| `label` | 1 = the diff introduces the advisory's authorization bug; 0 = clean commit |
| `cwe`, `cwes` | the advisory's CWE (first of 639/862/863/285 present) and all its CWEs; a negative carries its pair's values |
| `published`, `post_cutoff` | advisory publication date; `post_cutoff` is true from 2026-07-01 (after the Jun 2026 training-data cutoff of the Claude models used) |
| `repo`, `base_sha`, `head_sha` | the "pull request": `base_sha` → `head_sha`. For a positive, base is the fix commit and head is its parent (the vulnerable code) |
| `diff` | unified diff of non-test Python/JS/TS source files only |
| `source_commit`, `advisory_url` | provenance |

How cases are made:
- **Positive:** the advisory's fix commit (from a commit or merged-PR link in its references), **reversed**, so the diff removes or weakens the check. Test files are dropped. Fixes over 15 source files or 400 changed lines are dropped.
- **Negative:** a commit from the same repository's history just before the fix, whose message has no security words, within the same size limits, closest in size to the positive.
- Advisories whose diff mentions a GHSA or CVE id are dropped (the id would give the answer away). At most 20 positives per repository.

Known limitations, stated plainly:
- Labels come from the advisories and were not all checked by hand. 12 of 12 sampled positives were confirmed by reading the diff during the feasibility spike; negatives were not audited and may contain real bugs.
- Positives are larger than negatives (median 41 vs 25 changed source lines), so diff size carries some signal.
- A reversed fix also removes the comments the fix added, which can hint at the answer.
- 383 of 1,031 advisories have no fix link at all, so the dataset over-represents projects that link their fixes.

Errata: [`errata.jsonl`](errata.jsonl) lists cases whose label turned out wrong after the dataset was frozen. Labels in
`authzbench.jsonl` are left as built so results stay comparable; scores are reported as labelled, with the errata
noted beside them.

| Case | As built | Finding |
|---|---|---|
| `GHSA-hp5m-24vp-vq2q:neg` (open-webui) | clean | real bug: a non-admin can bypass the admin's minimum automation interval; fixed upstream in v0.11.4 |

The diffs are excerpts of open-source projects, kept under their own licences for research and evaluation, with provenance on every line.
