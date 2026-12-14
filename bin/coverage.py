#!/usr/bin/env python3
"""Policy coverage: report every policy clause that no rule enforces, as SARIF 2.1.0.

Run against the org's policy repository itself. A clause is a Markdown heading in the policies
directory whose title starts with a policy ID:

    ## ORG-SEC-006: Never log personal data
    Severity: high
    Controls: SOC2-CC6.1, GDPR-Art32
    Automatable: yes

A clause is covered when some rule in the rules directory declares `policy_id: ORG-SEC-006` in its
metadata. Each uncovered clause becomes one result (ruleId `policy.uncovered`) located at the clause
heading, with instructions for writing the rule. Remediating that finding in Security Agent Harness
drafts the rule as a pull request on the policy repo. Clauses with `Automatable: no` (process or
architecture controls that code patterns cannot check) are listed in the log, not reported.

Standard library only. Usage:
  coverage.py --repo DIR --out coverage.sarif [--policies policies] [--rules rules]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ID = r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d+"
HEADING_RE = re.compile(rf"^(#{{1,6}})\s+({ID})\s*[:–—-]\s*(.+?)\s*#*\s*$")
FIELD_RE = re.compile(r"^\s*(?:[-*]\s*)?\**(severity|controls?|automatable)\**\s*:\s*(.+?)\s*$", re.IGNORECASE)
POLICY_ID_RE = re.compile(rf"""^\s*policy_id\s*:\s*["']?({ID})["']?\s*(?:#.*)?$""", re.MULTILINE)
SEVERITIES = ("critical", "high", "medium", "low")
RULE_EXTS = (".yaml", ".yml")
MAX_FILE = 2 * 1024 * 1024


@dataclass
class Clause:
    id: str
    title: str
    path: str
    line: int
    severity: str = "medium"
    controls: list[str] = field(default_factory=list)
    automatable: bool = True


def _safe_files(root: Path, sub: str, exts: tuple[str, ...]) -> list[Path]:
    base = (root / sub).resolve()
    try:
        base.relative_to(root.resolve())
    except ValueError:
        raise SystemExit(f"coverage: {sub!r} is outside the repository") from None
    if not base.is_dir():
        return []
    out = []
    for p in sorted(base.rglob("*")):
        if p.is_symlink() or not p.is_file() or p.suffix.lower() not in exts:
            continue
        if p.stat().st_size > MAX_FILE:
            continue
        out.append(p)
    return out


def parse_clauses(root: Path, policies_dir: str) -> list[Clause]:
    root = Path(root).resolve()
    clauses: list[Clause] = []
    for p in _safe_files(root, policies_dir, (".md", ".markdown")):
        rel = p.relative_to(root).as_posix()
        current: Clause | None = None
        level = 0
        seen: set[str] = set()  # the first value of each field wins (sub-sections may repeat words)
        in_fence = False
        for n, raw in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            if raw.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            h = HEADING_RE.match(raw)
            if h:
                current = Clause(id=h.group(2), title=h.group(3).strip(), path=rel, line=n)
                level = len(h.group(1))
                seen = set()
                clauses.append(current)
                continue
            if raw.startswith("#") and current is not None:
                hashes = len(raw) - len(raw.lstrip("#"))
                if hashes <= level:
                    current = None  # a sibling or parent heading ends the clause
                continue
            if current is None:
                continue
            f = FIELD_RE.match(raw)
            if not f:
                continue
            key, val = f.group(1).lower(), f.group(2).strip().strip("*").strip()
            key = "controls" if key.startswith("control") else key
            if key in seen:
                continue
            seen.add(key)
            if key == "severity" and val.lower() in SEVERITIES:
                current.severity = val.lower()
            elif key == "controls":
                current.controls = [c.strip() for c in re.split(r"[,;]", val) if c.strip()]
            elif key == "automatable":
                current.automatable = val.lower() not in ("no", "false", "n", "0")
    return clauses


def covered_ids(root: Path, rules_dir: str) -> set[str]:
    root = Path(root).resolve()
    ids: set[str] = set()
    for p in _safe_files(root, rules_dir, RULE_EXTS):
        ids.update(POLICY_ID_RE.findall(p.read_text(encoding="utf-8", errors="replace")))
    return ids


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return "-".join(s.split("-")[:6]) or "rule"


def recommendation(c: Clause, rules_dir: str) -> str:
    stem = f"{c.id.lower()}-{slug(c.title)}"
    controls = ", ".join(c.controls) if c.controls else "<control ids>"
    return "\n".join(
        [
            f"Write a Semgrep rule that enforces **{c.id}: {c.title}**, or mark the clause "
            "`Automatable: no` if code patterns cannot check it.",
            "",
            f"1. Create `{rules_dir}/{stem}.yaml` with one or more rules (ids starting `{stem}`) and this metadata:",
            "   ```yaml",
            "   metadata:",
            f"     policy_id: {c.id}",
            f"     controls: [{controls}]",
            f"     severity: {c.severity}",
            "     cwe: CWE-<n>          # the closest CWE",
            "     blocking: true        # false for advisory clauses",
            "     rationale: <one sentence: why the clause exists>",
            "   ```",
            "   Match the clause's intent narrowly (low false-positive rate); cover the languages this "
            "organization uses (see the existing rules).",
            f"2. Add test files next to it with the same name (`{rules_dir}/{stem}.py`, `.js`, `.ts`, ...): "
            f"put `# ruleid: <rule id>` (or `// ruleid:`) on the line above each violating example and "
            "`ok: <rule id>` above each compliant one. CI runs `semgrep --test` on them.",
            "3. Do not change the policy text.",
        ]
    )


def to_sarif(clauses: list[Clause], covered: set[str], rules_dir: str) -> dict:
    results = []
    for c in clauses:
        if not c.automatable or c.id in covered:
            continue
        tags = ["org-policy", "coverage-gap", f"policy:{c.id}"] + [f"control:{x}" for x in c.controls]
        results.append(
            {
                "ruleId": "policy.uncovered",
                "level": "warning",
                "message": {"text": f"Policy {c.id} ({c.title}) is not enforced by any rule."},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": c.path},
                            "region": {"startLine": c.line, "endLine": c.line},
                        }
                    }
                ],
                "partialFingerprints": {"policyClause/v1": c.id},
                "properties": {
                    "severity": c.severity,
                    "tags": tags,
                    "policyId": c.id,
                    "impact": (
                        f"Violations of {c.id} are not detected by scans, so the control"
                        f"{' ' + ', '.join(c.controls) if c.controls else ''} relies on manual review only."
                    ),
                    "recommendation": recommendation(c, rules_dir),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "org-policy-coverage",
                        "rules": [
                            {
                                "id": "policy.uncovered",
                                "name": "policy-uncovered",
                                "shortDescription": {"text": "Policy clause is not enforced by any rule"},
                                "fullDescription": {
                                    "text": "A clause in the policy documents has no Semgrep rule whose "
                                    "metadata.policy_id names it."
                                },
                                "properties": {"tags": ["org-policy", "coverage-gap"]},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=os.environ.get("TARGET_DIR", "."))
    ap.add_argument("--policies", default="policies")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    root = Path(a.repo)
    clauses = parse_clauses(root, a.policies)
    covered = covered_ids(root, a.rules)
    sarif = to_sarif(clauses, covered, a.rules)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=1)
    manual = [c.id for c in clauses if not c.automatable]
    gaps = [r["properties"]["policyId"] for r in sarif["runs"][0]["results"]]
    done = sorted({c.id for c in clauses if c.automatable and c.id in covered})
    print(
        f"policy coverage: {len(clauses)} clause(s); enforced by rules: {len(done)} ({', '.join(done) or '-'}); "
        f"not covered: {len(gaps)} ({', '.join(gaps) or '-'}); manual (Automatable: no): {len(manual)} "
        f"({', '.join(manual) or '-'})",
        file=sys.stderr,
    )
    if not clauses:
        print(f"policy coverage: no clauses found under {a.policies}/ (expected headings like '## ORG-SEC-001: Title')", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
