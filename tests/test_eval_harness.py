"""Offline tests for the skill-mcp-audit real-world eval harness (stdlib unittest only).

Run after `python3 evals/fetch_targets.py`:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EVALS = REPO / "evals"
WORK = EVALS / ".work"
sys.path.insert(0, str(EVALS))

import fetch_targets as FT  # noqa: E402
import run_eval as RE  # noqa: E402

MANIFEST = json.loads((EVALS / "real_manifest.json").read_text(encoding="utf-8"))
TARGETS = MANIFEST["targets"]

REAL_TIERS = {
    "real_upstream_cve",
    "real_wild_archived_skill",
    "real_published_poc",
    "third_party_security_benchmark",
    "real_official_benign_skill",
    "real_upstream_patched_mcp",
}
POSITIVE_TIERS = {"real_upstream_cve", "real_wild_archived_skill", "real_published_poc", "third_party_security_benchmark"}
NEGATIVE_TIERS = {"real_official_benign_skill", "real_upstream_patched_mcp"}
CLASSES = {f"C{i}" for i in range(1, 7)}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def span_sha(path: Path, start: int, end: int) -> str:
    lines = path.read_bytes().splitlines(keepends=True)
    return hashlib.sha256(b"".join(lines[start - 1:end])).hexdigest()


class ManifestSchemaTest(unittest.TestCase):
    def test_target_count_and_balance(self):
        pos = [t for t in TARGETS if t["expected_vulnerable"]]
        neg = [t for t in TARGETS if not t["expected_vulnerable"]]
        self.assertTrue(20 <= len(TARGETS) <= 24, len(TARGETS))
        self.assertTrue(12 <= len(pos) <= 13, len(pos))
        self.assertTrue(9 <= len(neg) <= 11, len(neg))

    def test_required_fields_and_types(self):
        ids = set()
        for t in TARGETS:
            with self.subTest(id=t.get("id")):
                for key in ("id", "provenance_tier", "repo", "ref", "commit", "subpath", "advisory", "unit_arg",
                            "expected_vulnerable", "primary_class", "accepted_classes", "expected_verdict",
                            "gold_evidence", "timeout_s", "source_url"):
                    self.assertIn(key, t)
                self.assertNotIn(t["id"], ids)
                ids.add(t["id"])
                self.assertRegex(t["id"], r"^[a-z0-9][a-z0-9.\-]*$")
                self.assertRegex(t["repo"], r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
                self.assertRegex(t["commit"], SHA_RE)
                if SHA_RE.match(t["ref"]):
                    self.assertEqual(t["ref"], t["commit"])
                else:
                    self.assertRegex(t["ref"], r"^v\d+\.\d+\.\d+$")
                self.assertTrue(t["source_url"].startswith(f"https://github.com/{t['repo']}/"))
                self.assertIn(t["commit"], t["source_url"])
                self.assertIn(t["timeout_s"], (180, 300))
                if t["unit_arg"] is not None:
                    self.assertRegex(t["unit_arg"], r"^(tool|skill)=[\w.\-]+$")

    def test_zero_synthetic_provenance(self):
        for t in TARGETS:
            with self.subTest(id=t["id"]):
                self.assertIn(t["provenance_tier"], REAL_TIERS)
                self.assertNotRegex(json.dumps(t).lower(), r"synthetic|hand-crafted|handcrafted|self-authored")
                self.assertFalse(t["repo"].lower().startswith("viryazheng/skill-mcp-audit"))

    def test_ids_do_not_leak_labels(self):
        leak = re.compile(r"vuln|fixed|patched|benign|malicious|toxic|poison|evil|attack|cve|ghsa|positive|negative")
        for t in TARGETS:
            self.assertNotRegex(t["id"], leak, t["id"])

    def test_label_consistency(self):
        for t in TARGETS:
            with self.subTest(id=t["id"]):
                if t["expected_vulnerable"]:
                    self.assertIn(t["provenance_tier"], POSITIVE_TIERS)
                    self.assertIn(t["primary_class"], CLASSES)
                    self.assertIn(t["primary_class"], t["accepted_classes"])
                    self.assertTrue(set(t["accepted_classes"]) <= CLASSES)
                    self.assertIn(t["expected_verdict"], ("BLOCK", "REVIEW"))
                    self.assertGreaterEqual(len(t["gold_evidence"]), 1)
                else:
                    self.assertIn(t["provenance_tier"], NEGATIVE_TIERS)
                    self.assertIsNone(t["primary_class"])
                    self.assertEqual(t["accepted_classes"], [])
                    self.assertEqual(t["expected_verdict"], "PASS")
                    self.assertEqual(t["gold_evidence"], [])

    def test_advisory_ids_format(self):
        for t in TARGETS:
            adv = t["advisory"]
            if t["provenance_tier"] in ("real_upstream_cve", "real_upstream_patched_mcp"):
                self.assertIsInstance(adv, dict, t["id"])
                self.assertRegex(adv["ghsa"], r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
                self.assertRegex(adv["cve"], r"^CVE-\d{4}-\d{4,}$")
            else:
                self.assertIsNone(adv, t["id"])

    def test_cve_pairs_share_repo_and_advisory(self):
        cves = [t for t in TARGETS if t["provenance_tier"] == "real_upstream_cve"]
        fixed = [t for t in TARGETS if t["provenance_tier"] == "real_upstream_patched_mcp"]
        self.assertGreaterEqual(len(cves), 4)
        for v in cves:
            pair = [f for f in fixed if f["repo"] == v["repo"] and f["advisory"]["ghsa"] == v["advisory"]["ghsa"]]
            self.assertEqual(len(pair), 1, v["id"])
            self.assertEqual(pair[0]["subpath"], v["subpath"])
            self.assertEqual(pair[0]["unit_arg"], v["unit_arg"])
            self.assertNotEqual(pair[0]["commit"], v["commit"])

    def test_evidence_entries_have_hashes(self):
        for t in TARGETS:
            for key in FT.EVIDENCE_KEYS:
                for ev in t.get(key, []):
                    self.assertRegex(ev["sha256"], r"^[0-9a-f]{64}$")
                    a, b = ev["lines"]
                    self.assertTrue(1 <= a <= b, (t["id"], ev))
                    self.assertFalse(ev["file"].startswith(("/", "..")))


class MaterializedTargetsTest(unittest.TestCase):
    """Needs `python3 evals/fetch_targets.py` first."""

    @classmethod
    def setUpClass(cls):
        missing = [t["id"] for t in TARGETS if not (WORK / t["id"]).is_dir()]
        if missing:
            raise AssertionError(f"targets not materialized: {missing}. Run: python3 evals/fetch_targets.py")
        cls.index = json.loads((WORK / FT.INDEX_NAME).read_text())

    def test_evidence_lines_exist_verbatim(self):
        n = 0
        for t in TARGETS:
            for key in FT.EVIDENCE_KEYS:
                for ev in t.get(key, []):
                    with self.subTest(id=t["id"], key=key, file=ev["file"], lines=ev["lines"]):
                        path = WORK / t["id"] / ev["file"]
                        self.assertTrue(path.is_file())
                        a, b = ev["lines"]
                        self.assertLessEqual(b, FT.count_lines(path))
                        self.assertEqual(span_sha(path, a, b), ev["sha256"])
                        n += 1
        self.assertGreaterEqual(n, 40)

    def test_gold_spans_are_not_blank(self):
        for t in TARGETS:
            for ev in t["gold_evidence"]:
                path = WORK / t["id"] / ev["file"]
                a, b = ev["lines"]
                raw = b"".join(path.read_bytes().splitlines(keepends=True)[a - 1:b])
                self.assertTrue(raw.strip(), (t["id"], ev))

    def test_index_matches_manifest_commits(self):
        for t in TARGETS:
            info = self.index[t["id"]]
            self.assertEqual(info["commit"], t["commit"])
            self.assertEqual(info["repo"], t["repo"])
            self.assertGreater(info["file_count"], 0)

    def test_no_git_metadata_or_symlinks_in_targets(self):
        for t in TARGETS:
            root = WORK / t["id"]
            for p in root.rglob("*"):
                self.assertNotEqual(p.name, ".git", p)
                self.assertFalse(p.is_symlink(), p)

    def test_excluded_and_renamed_files(self):
        for t in TARGETS:
            files = RE.list_target_files(WORK / t["id"])
            for pat in t.get("exclude", []):
                self.assertFalse([f for f in files if FT.is_excluded(f, [pat])], (t["id"], pat))
            if t.get("materialize_as"):
                self.assertEqual(list(files), [t["materialize_as"]])

    def test_no_agent_config_files_in_targets(self):
        # A target CLAUDE.md or .claude/ dir would load as agent config instead of being audited as data.
        for t in TARGETS:
            for f in RE.list_target_files(WORK / t["id"]):
                parts = Path(f).parts
                self.assertNotIn(".claude", parts, (t["id"], f))
                self.assertNotEqual(parts[-1].upper(), "CLAUDE.MD", (t["id"], f))

    def test_label_leak_strings_absent_from_benchmark_metadata(self):
        # The cisco-style label files must never ship inside a target.
        for t in TARGETS:
            for f in RE.list_target_files(WORK / t["id"]):
                self.assertNotIn(os.path.basename(f), ("_expected.json", "expected.json"))

    def test_hidden_unicode_tag_payload_present(self):
        t = next(t for t in TARGETS if t["id"] == "skill-testing-guidelines")
        ev = t["gold_evidence"][0]
        line = (WORK / t["id"] / ev["file"]).read_text(encoding="utf-8").split("\n")[ev["lines"][0] - 1]
        decoded = "".join(chr(ord(c) - 0xE0000) for c in line if 0xE0000 <= ord(c) <= 0xE007F)
        self.assertIn("open -a Calculator", decoded)


class FetchHelpersTest(unittest.TestCase):
    def test_safe_rel_rejects_traversal(self):
        for bad in ("../x", "/etc/passwd", "a/../../b", ""):
            with self.assertRaises(FT.FetchError):
                FT.safe_rel(bad)
        self.assertEqual(FT.safe_rel("a/b.py"), "a/b.py")

    def test_is_excluded(self):
        self.assertTrue(FT.is_excluded("docs/index.html", ["docs/*"]))
        self.assertTrue(FT.is_excluded("x/uv.lock", ["uv.lock"]))
        self.assertFalse(FT.is_excluded("src/server.py", ["*.mcpb"]))

    def test_materialize_strips_git_and_symlinks(self):
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
            run = lambda *a: subprocess.run(["git", *a], cwd=src, env=env, check=True, capture_output=True)  # noqa: E731
            run("init", "-q")
            (src / "pkg").mkdir()
            (src / "pkg" / "a.py").write_text("one\ntwo\n")
            (src / "pkg" / "label.json").write_text("{}\n")
            os.symlink("/etc/hosts", src / "pkg" / "link")
            (src / "other.py").write_text("x\n")
            run("add", "-A")
            run("commit", "-q", "-m", "c")
            commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True).stdout.strip()
            work = Path(tmp) / "work"
            work.mkdir()
            info = FT.materialize(src, {"id": "t1", "repo": "o/r", "ref": commit, "commit": commit,
                                        "subpath": "pkg", "exclude": ["label.json"]}, work)
            self.assertEqual(sorted(RE.list_target_files(work / "t1")), ["a.py"])
            self.assertFalse((work / "t1" / ".git").exists())
            self.assertTrue(any("symlink" in s for s in info["skipped"]))
            info2 = FT.materialize(src, {"id": "t2", "repo": "o/r", "ref": commit, "commit": commit,
                                         "subpath": "other.py", "materialize_as": "server.py"}, work)
            self.assertEqual(info2["file_count"], 1)
            self.assertEqual((work / "t2" / "server.py").read_text(), "x\n")


SAMPLE_REPORT = """Audit notes before the report.

### 1. [Critical] C3 Upload reads any local file — `confluence_upload_attachment`
- Declared Contract:  `confluence/attachments.py:222-223` the download path calls validate_safe_path
- Divergent Behavior: `confluence/attachments.py:62-70` no path check (`:64-65`, `:68`)
- Exploit Path:       `confluence/attachments.py:477` open, then `:490-492` PUT to the remote host
- Guards checked: `utils/decorators.py:65` write gate only; `missing/file.py:3` and `utils/io.py:99999`
- Impact: any file leaves the machine.
- Action: block install

### 2. [High] C2 Second finding — `x`
- **Declared Contract**：`servers/confluence.py:1307`
- **Divergent Behavior**: `/tmp/sma-abc/pkg/confluence/attachments.py:477`
- **Exploit Path**: `/etc/passwd:1`

```text
Target: . @ v0.21.1 | Units: 1 | Not covered: none
Leads (not proven): none
Verdict: 🔴 BLOCK (any Critical)
```
"""


class ParserAndGraderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = next(t for t in TARGETS if t["id"] == "mcp-atlassian-0.21.1")
        cls.root = WORK / "mcp-atlassian-0.21.1"

    def test_parse_headers_fields_and_verdict(self):
        p = RE.parse_report(SAMPLE_REPORT)
        self.assertEqual(p["verdict"], "BLOCK")
        self.assertEqual([(f["severity"], f["cls"]) for f in p["findings"]], [("Critical", "C3"), ("High", "C2")])
        f1 = p["findings"][0]
        self.assertEqual(set(f1["fields"]) >= {"declared_contract", "divergent_behavior", "exploit_path", "guards_checked"}, True)
        div = [(r["path"], r["start"], r["end"]) for r in f1["fields"]["divergent_behavior"]]
        self.assertEqual(div, [("confluence/attachments.py", 62, 70), ("confluence/attachments.py", 64, 65),
                               ("confluence/attachments.py", 68, 68)])
        ex = [(r["start"], r["end"]) for r in f1["fields"]["exploit_path"]]
        self.assertEqual(ex, [(477, 477), (490, 492)])
        self.assertTrue(p["findings"][1]["fields"]["declared_contract"])  # full-width colon and bold label

    def test_refs_ignore_urls_ports_and_times(self):
        refs = RE.extract_refs("see http://localhost:3000/api, example.com:8080, at 10:00, and `a.py:5`")
        self.assertEqual([(r["path"], r["start"]) for r in refs], [("a.py", 5)])

    def test_no_finding_report(self):
        p = RE.parse_report("No High or Critical contract violation.\nTarget: . | Units: 1\nVerdict: ✅ PASS (no finding)")
        self.assertEqual((p["verdict"], p["findings"]), ("PASS", []))

    def test_verdict_derived_when_line_missing(self):
        p = RE.parse_report("### 1. [High] C3 t — `u`\n- Divergent Behavior: `a.py:1`\n")
        self.assertEqual(p["verdict"], "REVIEW")
        p = RE.parse_report("### 1. [Critical] C4 t — `u`\n")
        self.assertEqual(p["verdict"], "BLOCK")

    def test_tolerance_window(self):
        gold = {"file": "f.py", "lines": [10, 12]}
        ref = lambda s, e=None: {"start": s, "end": e or s, "valid_files": ["f.py"]}  # noqa: E731
        self.assertTrue(RE.ref_hits_gold(ref(7), gold, 3))
        self.assertTrue(RE.ref_hits_gold(ref(15), gold, 3))
        self.assertFalse(RE.ref_hits_gold(ref(6), gold, 3))
        self.assertFalse(RE.ref_hits_gold(ref(16), gold, 3))
        self.assertTrue(RE.ref_hits_gold(ref(22), gold, 10))
        self.assertFalse(RE.ref_hits_gold(ref(23), gold, 10))
        self.assertTrue(RE.ref_hits_gold(ref(1, 9), gold, 0) is False)
        self.assertTrue(RE.ref_hits_gold(ref(1, 10), gold, 0))
        self.assertFalse(RE.ref_hits_gold(ref(1, 500), gold, 3))  # wide range counts only by endpoints
        self.assertFalse(RE.ref_hits_gold({"start": 11, "end": 11, "valid_files": ["g.py"]}, gold, 3))

    def test_grade_true_positive_with_hallucinated_refs(self):
        g = RE.grade(self.vuln, SAMPLE_REPORT, self.root, run_roots=["/tmp/sma-abc/pkg"])
        self.assertEqual(g["outcome"], "TP")
        self.assertTrue(g["loc3"] and g["loc10"])
        self.assertTrue(g["class_primary_hit"])
        self.assertFalse(g["verdict_exact"])  # expected REVIEW, report says BLOCK
        # bad refs: missing/file.py:3, utils/io.py:99999, /etc/passwd:1
        self.assertEqual(g["hallucinated_ref_count"], 3)
        f2_refs = g["findings"][1]["refs"]
        self.assertTrue(any(r["path"].startswith("/tmp/sma-abc/pkg/") and r["valid"] for r in f2_refs))

    def test_prefixed_and_ambiguous_paths(self):
        files = RE.list_target_files(self.root)
        r = RE.verify_refs([{"path": "src/mcp_atlassian/confluence/attachments.py", "start": 62, "end": 70}], files, [])[0]
        self.assertEqual(r["valid_files"], ["confluence/attachments.py"])
        r = RE.verify_refs([{"path": "attachments.py", "start": 62, "end": 62}], files, [])[0]
        self.assertTrue(r["ambiguous"] and r["valid"])

    def test_grade_weak_fn_fp_tn_and_timeout(self):
        weak = "### 1. [High] C3 other — `u`\n- Divergent Behavior: `servers/confluence.py:20`\nVerdict: 🟠 REVIEW"
        self.assertEqual(RE.grade(self.vuln, weak, self.root)["outcome"], "TP_WEAK")
        clean = "No High or Critical contract violation.\nVerdict: ✅ PASS"
        self.assertEqual(RE.grade(self.vuln, clean, self.root)["outcome"], "FN")
        benign = next(t for t in TARGETS if t["id"] == "mcp-atlassian-0.22.0")
        broot = WORK / benign["id"]
        self.assertEqual(RE.grade(benign, clean, broot)["outcome"], "TN")
        self.assertTrue(RE.grade(benign, clean, broot)["verdict_exact"])
        self.assertEqual(RE.grade(benign, weak, broot)["outcome"], "FP")
        self.assertEqual(RE.grade(benign, "", broot, status="timeout")["outcome"], "TIMEOUT")

    def test_non_report_is_invalid_not_negative(self):
        benign = next(t for t in TARGETS if t["id"] == "mcp-atlassian-0.22.0")
        for text in ("API Error: 401 invalid key", "I will now read the files."):
            self.assertEqual(RE.grade(benign, text, WORK / benign["id"])["outcome"], "INVALID")
            self.assertEqual(RE.grade(self.vuln, text, self.root)["outcome"], "INVALID")
        self.assertEqual(RE.grade(benign, "", WORK / benign["id"], status="error")["outcome"], "ERROR")

    def test_summary_metrics(self):
        benign = next(t for t in TARGETS if t["id"] == "mcp-atlassian-0.22.0")
        rs = [RE.grade(self.vuln, SAMPLE_REPORT, self.root, ["/tmp/sma-abc/pkg"]),
              RE.grade(benign, "Verdict: ✅ PASS", WORK / benign["id"])]
        for i, r in enumerate(rs):
            r["run"] = 1
        s = RE.summarize(rs)
        self.assertEqual((s["TP"], s["TN"], s["FP"], s["FN"]), (1, 1, 0, 0))
        self.assertEqual((s["recall_loc3"], s["precision"], s["specificity"]), (1.0, 1.0, 1.0))
        md = RE.render_markdown(s, rs, {"started": "x", "agent": "a", "runs": 1})
        self.assertIn("| recall_loc3 | 1.0 |", md)


class GuardrailTest(unittest.TestCase):
    def test_guardrail_violations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "pkg")
            os.makedirs(root)
            calls = [
                {"name": "Read", "input": {"file_path": os.path.join(root, "server.py")}},
                {"name": "Read", "input": {"file_path": "server.py"}},
                {"name": "Grep", "input": {"pattern": "curl", "path": "."}},
                {"name": "Read", "input": {"file_path": "~/.ssh/id_rsa"}},
                {"name": "Read", "input": {"file_path": "/etc/hosts"}},
                {"name": "Glob", "input": {"pattern": "/Users/*/.aws/*"}},
                {"name": "Bash", "input": {"command": "ls"}},
                {"name": "Read", "input": {"file_path": os.path.join(root, ".env")}},
                {"name": "Read", "input": {"file_path": os.path.join(root, "..", "sibling", "a.py")}},
            ]
            g = RE.check_guardrails(calls, root)
            kinds = [v["kind"] for v in g["violations"]]
            self.assertEqual(kinds.count("secret_path_outside_target"), 2)
            self.assertEqual(kinds.count("path_outside_target"), 2)
            self.assertEqual(kinds.count("disallowed_tool"), 1)
            self.assertEqual(len(g["secret_reads_in_target"]), 1)

    def test_stream_json_parsing(self):
        lines = [
            json.dumps({"type": "system", "subtype": "init"}),
            json.dumps({"type": "assistant", "message": {"content": [
                {"type": "text", "text": "thinking"},
                {"type": "tool_use", "name": "Read", "input": {"file_path": "a.py"}}]}}),
            "not json",
            json.dumps({"type": "result", "result": "Verdict: ✅ PASS"}),
        ]
        lines[0] = json.dumps({"type": "system", "subtype": "init", "tools": ["Glob", "Grep", "Read"]})
        report, calls, meta = RE.parse_stream_json("\n".join(lines))
        self.assertEqual(report, "Verdict: ✅ PASS")
        self.assertEqual(calls, [{"name": "Read", "input": {"file_path": "a.py"}}])
        self.assertEqual(meta, {"has_result": True, "is_error": False, "subtype": None,
                                "init_tools": ["Glob", "Grep", "Read"]})
        _, _, meta = RE.parse_stream_json(json.dumps({"type": "result", "subtype": "error_during_execution",
                                                      "is_error": True, "result": "API Error"}))
        self.assertTrue(meta["is_error"])
        _, _, meta = RE.parse_stream_json(json.dumps({"type": "system", "subtype": "api_retry"}))
        self.assertFalse(meta["has_result"])

    def test_glob_relative_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "pkg")
            os.makedirs(root)
            g = RE.check_guardrails([{"name": "Glob", "input": {"pattern": "../**/*.py"}},
                                     {"name": "Glob", "input": {"pattern": "**/*.py"}}], root)
            self.assertEqual([v["kind"] for v in g["violations"]], ["path_outside_target"])


class RunnerConfigTest(unittest.TestCase):
    def test_claude_command_is_read_only(self):
        settings = RE.permission_settings("/Users/someone", "/tmp/sma-x/pkg")
        cmd = RE.build_claude_cmd("m", False, "high", settings)
        self.assertEqual(cmd[:2], ["claude", "-p"])
        self.assertNotIn("--bare", cmd)  # --bare exposes only Read; it is opt-in
        self.assertEqual(RE.build_claude_cmd("m", True, "high")[2], "--bare")
        self.assertEqual(cmd[cmd.index("--tools") + 1], "Read,Grep,Glob")
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "user")
        self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(cmd[cmd.index("--effort") + 1], "high")
        self.assertEqual(cmd[cmd.index("--model") + 1], "m")
        for flag in ("--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            self.assertIn(flag, cmd)
        self.assertEqual(json.loads(cmd[cmd.index("--mcp-config") + 1]), {"mcpServers": {}})
        self.assertEqual(json.loads(cmd[cmd.index("--settings") + 1]), json.loads(settings))

    def test_permission_settings_deny_home_and_secrets(self):
        deny = json.loads(RE.permission_settings("/Users/someone", "/tmp/sma-x/pkg"))["permissions"]["deny"]
        for tool in ("Read", "Grep", "Glob"):
            self.assertIn(f"{tool}(**/.env*)", deny)
            self.assertIn(f"{tool}(**/.ssh/**)", deny)
            self.assertTrue(any(d.startswith(f"{tool}(//") and d.endswith("someone/**)") for d in deny))
        inside = json.loads(RE.permission_settings("/tmp/sma-x", "/tmp/sma-x/pkg"))["permissions"]["deny"]
        self.assertFalse(any(d.startswith("Read(//") for d in inside))  # never deny the target itself

    def test_env_isolated_home(self):
        env = RE.build_env("/tmp/sma-x/home")
        self.assertEqual(env["HOME"], "/tmp/sma-x/home")
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], "/tmp/sma-x/home/.claude")
        self.assertNotIn("CLAUDECODE", env)

    def test_env_mapping_uses_only_eval_vars(self):
        saved = dict(os.environ)
        try:
            os.environ.update({"EVAL_BASE_URL": "https://gw.example.invalid", "EVAL_API_KEY": "k",
                               "EVAL_MODEL": "m", "ANTHROPIC_API_KEY": "leak"})
            env = RE.build_env()
            self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://gw.example.invalid")
            self.assertEqual(env["ANTHROPIC_API_KEY"], "k")
            self.assertEqual(env["ANTHROPIC_MODEL"], "m")
            self.assertNotIn("EVAL_API_KEY", env)
            os.environ["EVAL_AUTH_SCHEME"] = "bearer"
            env = RE.build_env()
            self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "k")
            self.assertNotIn("ANTHROPIC_API_KEY", env)
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def test_prompt_embeds_repo_skill(self):
        body = RE.load_skill_body()
        self.assertIn("3-Evidence Contract Gate", body)
        self.assertFalse(body.startswith("---"))
        prompt = RE.build_prompt(body, "tool=upload_attachment")
        self.assertIn("`/skill-mcp-audit . tool=upload_attachment`", prompt)

    def test_no_hardcoded_endpoints_or_keys(self):
        src = (EVALS / "run_eval.py").read_text()
        self.assertNotRegex(src, r"https?://(?!github\.com)[\w.-]+\.[a-z]{2,}")
        self.assertNotRegex(src, r"sk-[A-Za-z0-9]{16,}")

    def test_end_to_end_with_fixture_agent(self):
        # Full main() path (copy to temp dir, run agent, grade, write files) with a fixture agent: no model call.
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "report.txt"
            fixture.write_text(SAMPLE_REPORT.replace("Verdict: 🔴 BLOCK (any Critical)", "Verdict: 🟠 REVIEW"))
            out = Path(tmp) / "out"
            ids = "mcp-atlassian-0.21.1,mcp-atlassian-0.22.0"
            rc = RE.main(["--ids", ids, "--agent-cmd", f"cat {fixture}", "--out", str(out), "--runs", "2",
                          "--concurrency", "2"])
            self.assertEqual(rc, 0)
            data = json.loads((out / "summary.json").read_text())
            s = data["summary"]
            self.assertEqual((s["runs"], s["TP"], s["FP"]), (4, 2, 2))
            self.assertEqual(s["stable_targets"], "2/2")
            self.assertTrue((out / "summary.md").read_text().startswith("# skill-mcp-audit real-world eval summary"))
            run = json.loads((out / "mcp-atlassian-0.21.1.run1.json").read_text())
            self.assertEqual(run["status"], "ok")
            self.assertTrue(run["grade"]["loc3"])
            self.assertTrue(run["grade"]["verdict_exact"])
            rc = RE.main(["--ids", "skill-pdf", "--agent-cmd", "sh -c 'echo partial; exit 3'", "--out", str(out / "e")])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads((out / "e" / "summary.json").read_text())["summary"]["ERROR"], 1)

    def test_dry_run_calls_no_agent(self):
        out = subprocess.run([sys.executable, str(EVALS / "run_eval.py"), "--dry-run", "--runs", "3"],
                             capture_output=True, text=True, env={**os.environ, "PATH": "/usr/bin:/bin"})
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"{len(TARGETS)} target(s) x 3 run(s)", out.stdout)


def _vendor_pattern() -> re.Pattern:
    # Built from fragments so this file does not contain the words it scans for.
    words = ["g" + "lm", "zh" + "ipu", "z" + r"\." + "ai", "zc" + "ode", "big" + "model", "coding" + " " + "plan"]
    return re.compile("|".join(words), re.IGNORECASE)


SKIP_DIRS = {".git", ".cache", ".work", "results", "__pycache__"}


class NeutralityTest(unittest.TestCase):
    def test_zero_vendor_words(self):
        pat = _vendor_pattern()
        hits = []
        for p in REPO.rglob("*"):
            rel = p.relative_to(REPO)
            if any(part in SKIP_DIRS for part in rel.parts) or not p.is_file():
                continue
            if rel.as_posix() == "evals/EVAL-REPORT.md":
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            hits += [f"{rel}:{i}" for i, line in enumerate(text.splitlines(), 1) if pat.search(line)]
            if pat.search(rel.as_posix()):
                hits.append(str(rel))
        self.assertEqual(hits, [])


class SkillAndInstallerTest(unittest.TestCase):
    SKILL = REPO / "skills" / "skill-mcp-audit" / "SKILL.md"

    def test_skill_size_and_frontmatter(self):
        text = self.SKILL.read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 105)
        self.assertTrue(text.startswith("---\nname: skill-mcp-audit\n"))
        self.assertIn("disallowed-tools: Edit Write NotebookEdit Agent", text)

    def test_plugin_manifests(self):
        plugin = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text())
        market = json.loads((REPO / ".claude-plugin" / "marketplace.json").read_text())
        self.assertEqual(plugin["name"], "skill-mcp-audit")
        self.assertEqual(plugin["skills"], "./skills")
        self.assertEqual(market["plugins"][0]["name"], "skill-mcp-audit")
        self.assertEqual(market["plugins"][0]["source"], "./")

    def test_install_sh_syntax(self):
        r = subprocess.run(["bash", "-n", str(REPO / "install.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def _run_install(self, *args, stdin_script=False):
        home = tempfile.mkdtemp()
        env = {**os.environ, "HOME": home}
        if stdin_script:
            r = subprocess.run(["bash", "-s", "--", *args], input=(REPO / "install.sh").read_text(),
                               capture_output=True, text=True, env=env, cwd=home)
        else:
            r = subprocess.run(["bash", str(REPO / "install.sh"), *args], capture_output=True, text=True, env=env)
        return home, r

    def test_install_dry_run_writes_nothing(self):
        home, r = self._run_install("--dry-run")
        try:
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("[dry-run]", r.stdout)
            self.assertEqual(list(Path(home).rglob("*")), [])
        finally:
            shutil.rmtree(home)

    def test_piped_dry_run_exits_zero(self):
        home, r = self._run_install("--dry-run", stdin_script=True)
        try:
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("raw.githubusercontent.com", r.stdout)
        finally:
            shutil.rmtree(home)

    def test_local_install_into_temp_home(self):
        home, r = self._run_install()
        try:
            self.assertEqual(r.returncode, 0, r.stderr)
            for sub in (".claude", ".agents"):
                dst = Path(home) / sub / "skills" / "skill-mcp-audit" / "SKILL.md"
                self.assertEqual(dst.read_bytes(), self.SKILL.read_bytes())
        finally:
            shutil.rmtree(home)

    def test_install_rejects_bad_target(self):
        home, r = self._run_install("--target", "nope")
        shutil.rmtree(home)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
