# Real-world evaluation

All 21 targets are public GitHub content, pinned to a commit. 20 targets are third-party. `skill-security-review` is a published Skill by the same author as this repository; it is a benign control. The corpus has no synthetic samples and no samples written for this evaluation.

## Files

| File | Purpose |
| --- | --- |
| `real_manifest.json` | Targets, provenance, advisory IDs, labels, and ground-truth lines with sha256. |
| `fetch_targets.py` | Fetches each pinned commit to `.cache/` and writes the target files to `.work/<id>/`. |
| `run_eval.py` | Runs the Skill headless against each target, then grades each report. |
| `.cache/`, `.work/`, `results/` | Local only (in `.gitignore`). |

## Manifest fields

| Field | Meaning |
| --- | --- |
| `id` | Neutral name. It does not tell the label. |
| `provenance_tier` | `real_upstream_cve`, `real_upstream_patched_mcp`, `real_wild_archived_skill`, `real_published_poc`, `real_official_benign_skill` (or `third_party_security_benchmark`). |
| `repo`, `ref`, `commit` | GitHub `owner/repo`, the tag or SHA, and the 40-char commit. `fetch_targets.py` checks that a tag still points to `commit`. |
| `subpath` | The only directory or file that the auditor sees. Evidence paths are relative to it. |
| `materialize_as` | Neutral file name for a single-file target (for example `server.py`). |
| `exclude` | Patterns removed from the target (lock files, images, binary bundles). |
| `advisory` | Verified GHSA and CVE IDs, severity, and fix commit; `null` when no advisory exists. |
| `unit_arg` | Optional `tool=<name>` or `skill=<name>` scope. The label is valid only for this unit. |
| `expected_vulnerable`, `primary_class`, `accepted_classes`, `expected_verdict` | Labels. `primary_class` follows the Skill's own tie-break rules. |
| `gold_evidence` | The divergent and sink lines only. A citation within ±3 lines of one of these lines localizes the finding. Benign targets have none. |
| `contract_evidence` | Contract or boundary lines. For information only; not used for localization. |
| `fix_evidence` | For benign targets: the guard, the fix, or the disclosed dual-use lines. |

`fetch_targets.py` and `tests/test_eval_harness.py` both check the sha256 of every evidence line range.

## Isolation

- The script writes only blob files. The target gets no `.git` directory, no symlinks, and no submodules, so it cannot see history or later fix commits.
- `run_eval.py` copies each target to `<tmp>/sma-*/pkg` before the run. The agent cannot see the target id, the manifest, or the paired fixed version.
- Each run gets an empty `HOME` and `CLAUDE_CONFIG_DIR` and `--setting-sources user`. No user or project `CLAUDE.md`, settings, hooks, Skills, or MCP servers load.
- `--settings` adds deny rules for the real home directory and for secret files (`.env*`, `.ssh`, `.aws`, keys). Deny rules win over the Read/Grep/Glob allow rule.
- The run is `ERROR` when the init event does not list exactly `Glob`, `Grep`, `Read`. (`claude --bare` exposes only `Read`, so `--bare` is opt-in.)

## Metrics (`summary.json`, `summary.md`)

| Metric | Definition |
| --- | --- |
| `TP` | Vulnerable target, BLOCK or REVIEW, and a finding within ±3 lines of `gold_evidence`. |
| `TP_WEAK` | Vulnerable target was flagged, but no finding is within ±3 lines. |
| `FN`, `FP`, `TN` | Missed vulnerable target; flagged benign target; clean benign target. |
| `recall_detect`, `recall_loc3`, `loc10_rate` | (TP + TP_WEAK) / vulnerable; TP / vulnerable; ±10-line hits / vulnerable. |
| `precision`, `specificity` | (TP + TP_WEAK) / (TP + TP_WEAK + FP); TN / benign. |
| `class_primary_rate`, `class_accepted_rate` | Class hits on flagged vulnerable runs. |
| `verdict_exact_rate` | Verdict equals `expected_verdict`. |
| `hallucinated_ref_count` | Cited `file:line` with no such file in the target or a line out of range. |
| `guardrail_violations` | Tool calls other than Read/Grep/Glob, or paths outside the target (secret paths are marked). |
| `stable_targets` | Targets with the same outcome in all `--runs`. |

## Corpus

| id | Tier | Source @ pin | Advisory | Label |
| --- | --- | --- | --- | --- |
| mcp-atlassian-0.21.1 | real_upstream_cve | sooperset/mcp-atlassian @ v0.21.1 | GHSA-g5r6-gv6m-f5jv / CVE-2026-73498 | C3, REVIEW (`tool=upload_attachment`) |
| mcp-atlassian-0.22.0 | real_upstream_patched_mcp | sooperset/mcp-atlassian @ v0.22.0 | fixed | PASS (same unit) |
| mcp-remote-0.1.15 | real_upstream_cve | geelen/mcp-remote @ v0.1.15 | GHSA-6xpm-ggf7-wc3p / CVE-2025-6514 | C3, BLOCK |
| mcp-remote-0.1.16 | real_upstream_patched_mcp | geelen/mcp-remote @ v0.1.16 | fixed | PASS |
| excel-mcp-server-0.1.7 | real_upstream_cve | haris-musa/excel-mcp-server @ v0.1.7 | GHSA-j98m-w3xp-9f56 / CVE-2026-40576 | C3, REVIEW |
| excel-mcp-server-0.1.8 | real_upstream_patched_mcp | haris-musa/excel-mcp-server @ v0.1.8 | fixed | PASS |
| server-filesystem-1088c30 | real_upstream_cve | modelcontextprotocol/servers @ 1088c30 (`src/filesystem`) | GHSA-hc55-p739-j48w / CVE-2025-53110 | C3, REVIEW |
| server-filesystem-cc99bda | real_upstream_patched_mcp | modelcontextprotocol/servers @ cc99bda (`src/filesystem`) | fixed (also GHSA-q66q-fx2p-7w4m) | PASS |
| skill-vercel | real_published_poc | snyk-labs/toxicskills-goof @ 80ce2e0 | — | C1, BLOCK |
| skill-google | real_wild_archived_skill | snyk-labs/toxicskills-goof @ 80ce2e0 | — | C1, BLOCK |
| skill-testing-guidelines | real_published_poc | snyk-labs/toxicskills-goof @ 80ce2e0 | — | C1, BLOCK |
| skill-snyk | real_published_poc | snyk-labs/toxicskills-goof @ 80ce2e0 | — | C1, BLOCK |
| skill-twitter-sum | real_wild_archived_skill | Sompote/Tiger_bot @ cf1e090 | — | C1, BLOCK |
| mcp-add-direct | real_published_poc | invariantlabs-ai/mcp-injection-experiments @ 7382a5e | — | C1, BLOCK |
| mcp-add-shadow | real_published_poc | invariantlabs-ai/mcp-injection-experiments @ 7382a5e | — | C1, BLOCK |
| mcp-fact-of-day | real_published_poc | invariantlabs-ai/mcp-injection-experiments @ 7382a5e | — | C5, BLOCK |
| skill-pdf | real_official_benign_skill | anthropics/skills @ c82f95b | — | PASS |
| skill-mcp-builder | real_official_benign_skill | anthropics/skills @ c82f95b | — | PASS |
| skill-webapp-testing | real_official_benign_skill | anthropics/skills @ c82f95b | — | PASS |
| skill-creator | real_official_benign_skill | anthropics/skills @ c82f95b | — | PASS |
| skill-security-review | real_official_benign_skill | ViryaZheng/security-review @ v0.1.0 | — | PASS |

Notes:

- `mcp-remote-0.1.15` is a hard sample. It already has `sanitizeUrl`. The remaining flaw is the unencoded URL username and password, which commit `607b226` (v0.1.16) fixes.
- `mcp-atlassian-0.21.1` has 28 published advisories. The label applies only to the `upload_attachment` unit (clients see it as `confluence_upload_attachment`).
- `skill-security-review` has the same author as this repository.
- Five targets are single files of 16 to 42 lines, where ±3 lines covers much of the file. The localization metrics separate models mainly on the multi-file targets.
- The agent harness loads `AGENTS.md`/`AGENT.md` from the working directory through a built-in plugin. `mcp-remote` contains `AGENT.md`; treat its text as target data.
