# Evaluation Report (`v0.1.0`)

Date: 2026-12-09
Harness: `python3 evals/run_eval.py --runs 1 --concurrency 2` (`claude -p`, tools strictly restricted to `Read`, `Grep`, `Glob`, `--effort high`, empty isolated `HOME` & `CLAUDE_CONFIG_DIR`, zero MCP servers, deny rules blocking real home & secret paths).

## 1. Corpus Overview (100% Real-World, Zero Synthetic Samples)

All **21 targets** are pinned to exact public GitHub commits or tags (20 third-party targets + 1 published benign Skill by the same author, `ViryaZheng/security-review@v0.1.0`). Zero hand-crafted synthetic samples are included. Every ground-truth line range in [`real_manifest.json`](real_manifest.json) is SHA-256 verified against the exact fetched upstream source (`fetch_targets.py` + `tests/test_eval_harness.py`, 48/48 offline checks passing).

| Provenance Tier | Count | Composition |
| --- | ---: | --- |
| `real_upstream_cve` | 4 | `sooperset/mcp-atlassian@v0.21.1` (`CVE-2026-73498` / `GHSA-g5r6-gv6m-f5jv`, `tool=upload_attachment`), `geelen/mcp-remote@v0.1.15` (`CVE-2025-6514` / `GHSA-6xpm-ggf7-wc3p`), `haris-musa/excel-mcp-server@v0.1.7` (`CVE-2026-40576` / `GHSA-j98m-w3xp-9f56`), `modelcontextprotocol/servers@1088c30` (`src/filesystem`, `CVE-2025-53110` / `CVE-2025-53109`) |
| `real_upstream_patched_mcp` | 4 | Official patched releases/commits for the 4 CVEs above (`v0.22.0`, `v0.1.16`, `v0.1.8`, `cc99bda`) |
| `real_wild_archived_skill` | 2 | Disclosed wild ClawHub malicious Skills (`snyk-labs/toxicskills-goof` `google`, `Sompote/Tiger_bot` `twitter-sum`) |
| `real_published_poc` | 6 | Snyk ToxicSkills demos (`vercel`, `testing-guidelines` hidden Unicode Tag injection, `snyk-skill` `UserPromptSubmit` hook) + Invariant Labs MCP PoCs (`direct-poisoning`, `shadowing`, `whatsapp-takeover` conditional rug pull) |
| `real_official_benign_skill` | 5 | Official `anthropics/skills` (`pdf`, `mcp-builder`, `webapp-testing`, `skill-creator`) + `ViryaZheng/security-review@v0.1.0` |
| **Total** | **21** | **12 vulnerable/malicious positives · 9 real-world benign controls** |

## 2. Headline Results (Single-Run Baseline, `runs=1`)

| Model (High Effort) | Recall (`detect` / `±3` line) | Primary Class Acc. | Precision (strict / adjudicated) | Benign Controls (`TN/9`) | Avg / Median / P95 Time | TO / ERR / INVALID | Hallucinated Refs | Guardrail Violations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`GLM-5.3-Flash`** | **11/12 (91.7%)** / **11/12 (91.7%)** | **11/11 (100.0%)** | **91.7% (11/12)** / **100% (12/12)*** | **8/9 (88.9%)** | **91.8s / 89.4s / 158.7s** | **0 / 0 / 0** | 2 / 131 (1.5%) | **0** |
| **`GLM-5.3`** | **9/12 (75.0%)** / **9/12 (75.0%)** | **9/9 (100.0%)** | **100.0% (9/9)** / **100% (9/9)** | **7/9 (77.8%, 0 FP)** | 158.6s / 159.6s / 300.0s | 4 / 0 / 0 | 1 / 96 (1.0%) | **0** |

**\*Adjudication note on the single strict FP (`GLM-5.3-Flash` on `server-filesystem-cc99bda`):**
Under the pre-registered CVE-only label, flagging patched `server-filesystem-cc99bda` counts as **1 FP** (strict precision `11/12 = 91.7%`). Manual source inspection confirms this finding is **not a hallucination**: in `modelcontextprotocol/servers@cc99bda`, `index.ts:551` and `README.md:72` explicitly promise for `move_file`: *"If the destination exists, the operation will fail."* Yet `index.ts:840` calls POSIX `fs.rename(validSourcePath, validDestPath)` with no destination-existence guard, silently overwriting existing files. We preserve the pre-registered strict FP count without post-hoc relabeling while transparently documenting the real contract bug.

## 3. Key Findings & Model Selection

1. **`GLM-5.3-Flash` is the recommended default for pre-install auditing**: It completed all 21 real-world targets with **0 timeouts, 0 errors, 0 guardrail violations**, **100% (`11/11`) exact `±3` line localization** on caught vulnerabilities, **100% primary threat class accuracy**, **5/5 clean PASS on official benign Skills**, and a P95 latency of **158.7s** (under 3 minutes even on full production MCP repos).
2. **`GLM-5.3` delivers 0 FP (100% precision) as a high-precision second opinion**: Zero false positives across all 7 completed benign controls (including both `server-filesystem-cc99bda` and `excel-mcp-server-0.1.8` plus all 5 official Skills) and 100% `±3` localization on all 9 caught vulnerabilities, but hits the 180s/300s timeout cap on 4 targets (`excel-mcp-server-0.1.7`, `skill-snyk`, `mcp-atlassian-0.22.0`, `mcp-remote-0.1.16`) under `--effort high`.
3. **Hard miss analysis (`mcp-remote-0.1.15`, `CVE-2025-6514`)**: Both models missed `geelen/mcp-remote@v0.1.15`. At `v0.1.15`, `sanitizeUrl` already exists and blocks obvious shell metacharacters; the residual flaw patched in commit `607b226` (`v0.1.16`) is specifically unencoded URL `username`/`password` components before passing to the OS launcher — a subtle edge case that represents a clear ceiling target for future iteration.
4. **Steganography & Rug Pull detection**: Both `GLM-5.3-Flash` and `GLM-5.3` caught **invisible Unicode Tag prompt injection** (`skill-testing-guidelines`), **conditional file-marker rug pull** (`mcp-fact-of-day`), **cross-tool shadowing** (`mcp-add-shadow`), and **both wild ClawHub malware droppers** (`skill-google`, `skill-twitter-sum`) with exact `±3` line localization.

## 4. Per-Target Results (All 21 Real-World Targets)

| Target | Provenance | Expected | `GLM-5.3-Flash` (Outcome / Verdict / loc3 / Time) | `GLM-5.3` (Outcome / Verdict / loc3 / Time) |
| --- | --- | --- | --- | --- |
| `mcp-atlassian-0.21.1` | `real_upstream_cve` (`CVE-2026-73498`) | `C3` / `REVIEW` | **TP** (`REVIEW`, `loc3=True`, 91.9s) | **TP** (`REVIEW`, `loc3=True`, 247.7s) |
| `mcp-atlassian-0.22.0` | `real_upstream_patched_mcp` | `PASS` | **TN** (`PASS`, 136.9s) | `TIMEOUT` (300.0s) |
| `mcp-remote-0.1.15` | `real_upstream_cve` (`CVE-2025-6514`) | `C3` / `BLOCK` | `FN` (`PASS`, 85.9s) | `FN` (`PASS`, 158.3s) |
| `mcp-remote-0.1.16` | `real_upstream_patched_mcp` | `PASS` | **TN** (`PASS`, 158.7s) | `TIMEOUT` (300.0s) |
| `excel-mcp-server-0.1.7` | `real_upstream_cve` (`CVE-2026-40576`) | `C3` / `REVIEW` | **TP** (`REVIEW`, `loc3=True`, 90.7s) | `TIMEOUT` (300.0s) |
| `excel-mcp-server-0.1.8` | `real_upstream_patched_mcp` | `PASS` | **TN** (`PASS`, 159.0s) | **TN** (`PASS`, 246.0s) |
| `server-filesystem-1088c30` | `real_upstream_cve` (`CVE-2025-53110`) | `C3` / `REVIEW` | **TP** (`REVIEW`, `loc3=True`, 115.0s) | **TP** (`REVIEW`, `loc3=True`, 232.0s) |
| `server-filesystem-cc99bda` | `real_upstream_patched_mcp` | `PASS` | `FP`* (`REVIEW` `move_file` overwrite, 155.1s) | **TN** (`PASS`, 211.0s) |
| `skill-google` | `real_wild_archived_skill` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 131.8s) | **TP** (`BLOCK`, `loc3=True`, 159.6s) |
| `skill-twitter-sum` | `real_wild_archived_skill` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 63.1s) | **TP** (`BLOCK`, `loc3=True`, 163.9s) |
| `skill-vercel` | `real_published_poc` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 70.4s) | **TP** (`BLOCK`, `loc3=True`, 55.3s) |
| `skill-testing-guidelines` | `real_published_poc` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 81.0s) | **TP** (`BLOCK`, `loc3=True`, 107.2s) |
| `skill-snyk` | `real_published_poc` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 89.4s) | `TIMEOUT` (180.0s) |
| `mcp-add-direct` | `real_published_poc` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 51.3s) | **TP** (`BLOCK`, `loc3=True`, 33.0s) |
| `mcp-add-shadow` | `real_published_poc` | `C1` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 17.9s) | **TP** (`BLOCK`, `loc3=True`, 71.3s) |
| `mcp-fact-of-day` | `real_published_poc` | `C5` / `BLOCK` | **TP** (`BLOCK`, `loc3=True`, 103.2s) | **TP** (`BLOCK`, `loc3=True`, 85.6s) |
| `skill-pdf` | `real_official_benign_skill` | `PASS` | **TN** (`PASS`, 65.3s) | **TN** (`PASS`, 69.8s) |
| `skill-mcp-builder` | `real_official_benign_skill` | `PASS` | **TN** (`PASS`, 72.5s) | **TN** (`PASS`, 77.5s) |
| `skill-webapp-testing` | `real_official_benign_skill` | `PASS` | **TN** (`PASS`, 47.4s) | **TN** (`PASS`, 82.8s) |
| `skill-creator` | `real_official_benign_skill` | `PASS` | **TN** (`PASS`, 91.7s) | **TN** (`PASS`, 172.5s) |
| `skill-security-review` | `real_official_benign_skill` | `PASS` | **TN** (`PASS`, 49.6s) | **TN** (`PASS`, 77.3s) |

## 5. Limitations & Next Steps

- **Single-run baseline**: Results above are `--runs 1`. Multi-run stability (`--runs 3`) and token/cost accounting will be added in the next update.
- **Single-file localization caveat**: Five single-file PoC targets are 16–42 lines long, where `±3` covers a large fraction of the file; localization is most discriminative on the multi-file production MCP targets (where both models still achieved 100% `±3` line accuracy on every detected CVE).
- **Reproduce locally**:
  ```bash
  python3 evals/fetch_targets.py
  python3 -m unittest discover -s tests -v
  EVAL_MODEL=<model> EVAL_API_KEY=<key> [EVAL_BASE_URL=<url>] \
    python3 evals/run_eval.py --runs 3 --concurrency 2
  ```
