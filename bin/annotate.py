#!/usr/bin/env python3
"""Convert Semgrep JSON output into SARIF 2.1.0 for Security Agent Harness, carrying the org's
policy metadata onto every result.

Each rule's `metadata` (policy_id, controls, severity, cwe, blocking, secret, rationale) becomes:
  result.properties.severity  -> finding severity
  result.properties.cwe       -> finding CWE
  result.properties.tags      -> "org-policy", "policy:<ID>", "control:<ID>"... (filterable in Findings)
so findings are traceable to the policy clause and control they enforce.

Standard library only: it runs inside the harness image next to Semgrep.

Usage: annotate.py --semgrep semgrep.json --out policy.sarif [--min-severity low] [--policy-set all]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

SEVERITIES = ["low", "medium", "high", "critical"]
SEMGREP_LEVEL = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
TOOL_NAME = "org-policy"
TOOL_URI = "https://semgrep.dev"


def rule_id(check_id: str) -> str:
    """Semgrep prefixes rule ids with the config path (a.b.rules.my-rule); keep the rule's own id."""
    return check_id.rsplit(".", 1)[-1] if check_id else "unknown"


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v if str(x).strip()]
    return [s.strip() for s in str(v).split(",") if s.strip()]


def _severity(meta: dict, semgrep_level: str | None) -> str:
    sev = str(meta.get("severity") or "").lower()
    if sev in SEVERITIES:
        return sev
    return SEMGREP_LEVEL.get(str(semgrep_level or "").upper(), "medium")


def _cwe(meta: dict) -> str | None:
    for v in _as_list(meta.get("cwe")):
        m = CWE_RE.search(v)
        if m:
            return m.group(0).upper()
    return None


def _truthy(v: Any) -> bool:
    return v is True or str(v).strip().lower() in ("true", "yes", "1")


def tags_for(meta: dict) -> list[str]:
    tags = ["org-policy"]
    pid = str(meta.get("policy_id") or "").strip()
    if pid:
        tags.append(f"policy:{pid}")
    tags += [f"control:{c}" for c in _as_list(meta.get("controls") or meta.get("control"))]
    if _truthy(meta.get("blocking")):
        tags.append("blocking")
    if _truthy(meta.get("secret")):
        tags.append("secret")
    seen: set[str] = set()
    return [t for t in tags if not (t in seen or seen.add(t))]


def convert(semgrep: dict, min_severity: str = "low", policy_set: str = "all") -> dict:
    floor = SEVERITIES.index(min_severity) if min_severity in SEVERITIES else 0
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for r in semgrep.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        sev = _severity(meta, extra.get("severity"))
        if SEVERITIES.index(sev) < floor:
            continue
        if policy_set == "blocking-only" and not _truthy(meta.get("blocking")):
            continue
        rid = rule_id(str(r.get("check_id") or ""))
        pid = str(meta.get("policy_id") or "").strip()
        message = str(extra.get("message") or rid).strip()
        cwe = _cwe(meta)
        if rid not in rules:
            rule: dict[str, Any] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": (f"{pid}: " if pid else "") + message.split(". ")[0].rstrip(".")},
                "fullDescription": {"text": message},
                "properties": {"tags": tags_for(meta) + ([cwe] if cwe else [])},
            }
            if meta.get("rationale"):
                rule["help"] = {"text": str(meta["rationale"])}
            rules[rid] = rule
        region: dict[str, Any] = {"startLine": int((r.get("start") or {}).get("line") or 1)}
        end = (r.get("end") or {}).get("line")
        if end:
            region["endLine"] = int(end)
        if (r.get("start") or {}).get("col"):
            region["startColumn"] = int(r["start"]["col"])
        lines = extra.get("lines")
        if isinstance(lines, str) and lines and lines != "requires login":
            region["snippet"] = {"text": lines}
        props: dict[str, Any] = {"severity": sev, "tags": tags_for(meta)}
        if cwe:
            props["cwe"] = cwe
        if pid:
            props["policyId"] = pid
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL[sev],
                "message": {"text": message},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": str(r.get("path") or "")}, "region": region}}
                ],
                "properties": props,
            }
        )
    errors = semgrep.get("errors") or []
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "informationUri": TOOL_URI,
                "semanticVersion": str(semgrep.get("version") or ""),
                "rules": list(rules.values()),
            }
        },
        "results": results,
    }
    if errors:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "warning", "message": {"text": str(e.get("message") or e.get("type") or e)[:500]}}
                    for e in errors[:50]
                ],
            }
        ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--semgrep", required=True, help="Semgrep --json output")
    ap.add_argument("--out", required=True, help="SARIF file to write")
    ap.add_argument("--min-severity", default="low", choices=SEVERITIES)
    ap.add_argument("--policy-set", default="all", choices=["all", "blocking-only"])
    a = ap.parse_args(argv)
    with open(a.semgrep, encoding="utf-8") as fh:
        data = json.load(fh)
    sarif = convert(data, a.min_severity, a.policy_set)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=1)
    run = sarif["runs"][0]
    policies = sorted({r["properties"].get("policyId", "") for r in run["results"]} - {""})
    print(
        f"org-policy: {len(run['results'])} result(s) from {len(run['tool']['driver']['rules'])} rule(s); "
        f"policies: {', '.join(policies) or 'none'}; semgrep errors: {len(data.get('errors') or [])}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
