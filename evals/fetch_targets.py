#!/usr/bin/env python3
"""Fetch every pinned third-party target in real_manifest.json and materialize it.

For each target, the script:
  1. Fetches the pinned commit into a bare cache repo under evals/.cache/ (depth 1).
  2. When `ref` is a tag, checks that the tag on GitHub still resolves to `commit`.
  3. Writes only the regular files under `subpath` to evals/.work/<id>/.
     It writes no .git directory, no symlinks, and no submodules, so the
     audited target cannot see repository history or future fix commits.
  4. Removes files that match `exclude` (for example lock files and binary bundles).
     A single-file target can use `materialize_as` to get a neutral file name,
     so the file name does not tell the auditor the expected label.
  5. Checks every evidence entry (gold_evidence, contract_evidence, fix_evidence):
     the file exists, the line range is valid, and the sha256 of those exact
     lines matches the manifest.

Standard library only. Usage:
  python3 evals/fetch_targets.py                # fetch and materialize all targets
  python3 evals/fetch_targets.py --ids a,b      # only some targets
  python3 evals/fetch_targets.py --offline      # use the cache only, no network
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

EVALS_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = EVALS_DIR / "real_manifest.json"
DEFAULT_CACHE = EVALS_DIR / ".cache"
DEFAULT_WORK = EVALS_DIR / ".work"
INDEX_NAME = "_index.json"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class FetchError(RuntimeError):
    pass


def git(*args: str, cwd: Path | None = None, input_bytes: bytes | None = None) -> bytes:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise FetchError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def load_manifest(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def cache_repo_dir(cache_dir: Path, repo: str) -> Path:
    return cache_dir / (repo.replace("/", "__") + ".git")


def ensure_cache_repo(cache_dir: Path, repo: str) -> Path:
    if not REPO_RE.match(repo):
        raise FetchError(f"invalid repo name: {repo!r}")
    path = cache_repo_dir(cache_dir, repo)
    if not (path / "HEAD").exists():
        path.mkdir(parents=True, exist_ok=True)
        git("init", "--bare", "--quiet", str(path))
        git("remote", "add", "origin", f"https://github.com/{repo}.git", cwd=path)
    return path


def has_commit(repo_dir: Path, commit: str) -> bool:
    try:
        out = git("cat-file", "-t", commit, cwd=repo_dir).decode().strip()
    except FetchError:
        return False
    return out == "commit"


def fetch_commit(repo_dir: Path, commit: str, offline: bool) -> None:
    if has_commit(repo_dir, commit):
        return
    if offline:
        raise FetchError(f"commit {commit} is not in cache {repo_dir} (offline mode)")
    git("fetch", "--quiet", "--depth", "1", "--no-tags", "origin", commit, cwd=repo_dir)
    if not has_commit(repo_dir, commit):
        raise FetchError(f"commit {commit} is missing after fetch")


def remote_tag_commit(repo_dir: Path, tag: str) -> str | None:
    out = git("ls-remote", "--tags", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}", cwd=repo_dir).decode()
    plain, peeled = None, None
    for line in out.splitlines():
        sha, ref = line.split("\t", 1)
        if ref.endswith("^{}"):
            peeled = sha
        else:
            plain = sha
    return peeled or plain


def list_tree(repo_dir: Path, commit: str, subpath: str) -> list[tuple[str, str, str, str]]:
    args = ["ls-tree", "-r", "-z", "--full-tree", commit]
    if subpath not in ("", "."):
        args += ["--", subpath]
    raw = git(*args, cwd=repo_dir)
    entries = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, otype, sha = meta.decode().split(" ")
        entries.append((mode, otype, sha, path.decode("utf-8", errors="surrogateescape")))
    return entries


def read_blobs(repo_dir: Path, shas: list[str]) -> dict[str, bytes]:
    if not shas:
        return {}
    out = git("cat-file", "--batch", cwd=repo_dir, input_bytes=("\n".join(shas) + "\n").encode())
    blobs: dict[str, bytes] = {}
    pos = 0
    for sha in shas:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode().split(" ")
        if len(header) != 3 or header[1] != "blob":
            raise FetchError(f"unexpected cat-file header for {sha}: {header}")
        size = int(header[2])
        start = nl + 1
        blobs[sha] = out[start:start + size]
        pos = start + size + 1
    return blobs


def safe_rel(rel: str) -> str:
    norm = os.path.normpath(rel)
    if norm.startswith("..") or os.path.isabs(norm) or norm in ("", "."):
        raise FetchError(f"unsafe path in tree: {rel!r}")
    return norm


def is_excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat) for pat in patterns)


def materialize(repo_dir: Path, target: dict, work_dir: Path) -> dict:
    commit = target["commit"]
    subpath = target["subpath"].strip("/") or "."
    entries = list_tree(repo_dir, commit, subpath)
    if not entries:
        raise FetchError(f"{target['id']}: subpath {subpath!r} is empty at {commit}")

    is_single_file = len(entries) == 1 and entries[0][3] == subpath
    rename = target.get("materialize_as")
    if rename and not is_single_file:
        raise FetchError(f"{target['id']}: materialize_as needs a single-file subpath")
    dest = work_dir / target["id"]
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    excludes = target.get("exclude", [])
    skipped: list[str] = []
    files: list[tuple[str, str, str]] = []
    for mode, otype, sha, path in entries:
        if is_single_file:
            rel = rename or os.path.basename(path)
        elif subpath == ".":
            rel = path
        else:
            rel = path[len(subpath) + 1:]
        rel = safe_rel(rel)
        if otype != "blob" or mode == "120000":
            skipped.append(f"{rel} ({'symlink' if mode == '120000' else otype})")
            continue
        if is_excluded(rel, excludes):
            skipped.append(f"{rel} (excluded)")
            continue
        files.append((mode, sha, rel))

    blobs = read_blobs(repo_dir, [sha for _, sha, _ in files])
    digest = hashlib.sha256()
    for mode, sha, rel in sorted(files, key=lambda f: f[2]):
        out_path = dest / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(blobs[sha])
        os.chmod(out_path, 0o644)
        digest.update(rel.encode() + b"\0" + sha.encode() + b"\n")

    if (dest / ".git").exists():
        raise FetchError(f"{target['id']}: .git leaked into materialized target")

    return {
        "id": target["id"],
        "repo": target["repo"],
        "ref": target["ref"],
        "commit": commit,
        "subpath": subpath,
        "file_count": len(files),
        "skipped": skipped,
        "tree_digest": digest.hexdigest(),
    }


def count_lines(path: Path) -> int:
    data = path.read_bytes()
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


EVIDENCE_KEYS = ("gold_evidence", "contract_evidence", "fix_evidence")


def line_span_sha256(path: Path, start: int, end: int) -> str:
    """sha256 of lines start..end (1-based, inclusive), exact bytes including newlines."""
    lines = path.read_bytes().splitlines(keepends=True)
    return hashlib.sha256(b"".join(lines[start - 1:end])).hexdigest()


def check_evidence(target: dict, work_dir: Path) -> list[str]:
    errors = []
    root = work_dir / target["id"]
    for key in EVIDENCE_KEYS:
        for ev in target.get(key, []):
            path = root / ev["file"]
            if not path.is_file():
                errors.append(f"{target['id']}: {key} file missing: {ev['file']}")
                continue
            start, end = ev["lines"]
            total = count_lines(path)
            if not (1 <= start <= end <= total):
                errors.append(f"{target['id']}: {key} lines {start}-{end} out of range 1-{total} in {ev['file']}")
                continue
            want = ev.get("sha256")
            got = line_span_sha256(path, start, end)
            if want != got:
                errors.append(f"{target['id']}: {key} {ev['file']}:{start}-{end} sha256 {got} != manifest {want}")
    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--ids", default="", help="comma-separated target ids (default: all)")
    ap.add_argument("--offline", action="store_true", help="use cached commits only; skip tag checks")
    args = ap.parse_args(argv)

    manifest = load_manifest(args.manifest)
    targets = manifest["targets"]
    if args.ids:
        wanted = {i.strip() for i in args.ids.split(",") if i.strip()}
        unknown = wanted - {t["id"] for t in targets}
        if unknown:
            print(f"error: unknown ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        targets = [t for t in targets if t["id"] in wanted]

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)

    index_path = args.work_dir / INDEX_NAME
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    if not args.ids:
        # Full run: remove stale target dirs and index entries that are not in the manifest.
        keep = {t["id"] for t in targets}
        index = {k: v for k, v in index.items() if k in keep}
        for child in args.work_dir.iterdir():
            if child.is_dir() and child.name not in keep:
                shutil.rmtree(child)
    errors: list[str] = []
    tag_checked: dict[tuple[str, str], str | None] = {}

    for t in targets:
        try:
            if not SHA_RE.match(t["commit"]):
                raise FetchError(f"{t['id']}: commit must be a 40-char SHA")
            repo_dir = ensure_cache_repo(args.cache_dir, t["repo"])
            if not args.offline and not SHA_RE.match(t["ref"]):
                key = (t["repo"], t["ref"])
                if key not in tag_checked:
                    tag_checked[key] = remote_tag_commit(repo_dir, t["ref"])
                if tag_checked[key] != t["commit"]:
                    raise FetchError(
                        f"{t['id']}: tag {t['ref']} resolves to {tag_checked[key]}, manifest pins {t['commit']}"
                    )
            elif SHA_RE.match(t["ref"]) and t["ref"] != t["commit"]:
                raise FetchError(f"{t['id']}: ref SHA and commit differ")
            fetch_commit(repo_dir, t["commit"], args.offline)
            info = materialize(repo_dir, t, args.work_dir)
            index[t["id"]] = info
            gold_errors = check_evidence(t, args.work_dir)
            errors.extend(gold_errors)
            status = "OK " if not gold_errors else "BAD"
            print(f"[{status}] {t['id']:<34} {t['repo']}@{t['ref']} {info['subpath']} files={info['file_count']}")
            for s in info["skipped"]:
                print(f"       skipped: {s}")
        except FetchError as exc:
            errors.append(str(exc))
            print(f"[ERR] {t['id']}: {exc}", file=sys.stderr)

    index_path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    if errors:
        print(f"\n{len(errors)} error(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"\nMaterialized {len(targets)} target(s) under {args.work_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
