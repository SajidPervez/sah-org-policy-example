import json
import shutil
from pathlib import Path

import pytest

import coverage

TEMPLATE = Path(__file__).resolve().parent.parent


def test_template_policies_parse_into_clauses():
    clauses = {c.id: c for c in coverage.parse_clauses(TEMPLATE, "policies")}
    # the example heading inside a code fence in policies/README.md is not a clause
    assert sorted(clauses) == [f"ORG-SEC-00{i}" for i in range(1, 8)]
    c6 = clauses["ORG-SEC-006"]
    assert c6.severity == "high"
    assert c6.controls == ["SOC2-CC6.1", "GDPR-Art32"]
    assert c6.path == "policies/secure-coding-standard.md"
    assert clauses["ORG-SEC-007"].automatable is False


def test_template_rules_cover_clauses_one_to_five():
    assert coverage.covered_ids(TEMPLATE, "rules") == {f"ORG-SEC-00{i}" for i in range(1, 6)}


def test_only_the_uncovered_automatable_clause_is_reported(tmp_path):
    out = tmp_path / "coverage.sarif"
    assert coverage.main(["--repo", str(TEMPLATE), "--out", str(out)]) == 0
    results = json.loads(out.read_text())["runs"][0]["results"]
    assert [r["properties"]["policyId"] for r in results] == ["ORG-SEC-006"]
    r = results[0]
    assert r["ruleId"] == "policy.uncovered"
    assert r["properties"]["severity"] == "high"
    assert r["properties"]["tags"] == [
        "org-policy", "coverage-gap", "policy:ORG-SEC-006", "control:SOC2-CC6.1", "control:GDPR-Art32"
    ]
    assert r["partialFingerprints"] == {"policyClause/v1": "ORG-SEC-006"}
    loc = r["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "policies/secure-coding-standard.md"
    line = (TEMPLATE / "policies/secure-coding-standard.md").read_text().splitlines()[loc["region"]["startLine"] - 1]
    assert line.startswith("## ORG-SEC-006:")
    rec = r["properties"]["recommendation"]
    assert "rules/org-sec-006-never-log-personal-data.yaml" in rec
    assert "policy_id: ORG-SEC-006" in rec


def test_adding_a_rule_closes_the_gap(tmp_path):
    repo = tmp_path / "policy-repo"
    shutil.copytree(TEMPLATE / "policies", repo / "policies")
    shutil.copytree(TEMPLATE / "rules", repo / "rules")
    (repo / "rules" / "org-sec-006-never-log-personal-data.yaml").write_text(
        "rules:\n  - id: org-sec-006-x\n    metadata:\n      policy_id: 'ORG-SEC-006'  # pii\n"
    )
    out = tmp_path / "c.sarif"
    coverage.main(["--repo", str(repo), "--out", str(out)])
    assert json.loads(out.read_text())["runs"][0]["results"] == []


def test_clause_fields_end_at_the_next_heading(tmp_path):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "p.md").write_text(
        "# Standard\n\n## ACME-1: First\nSeverity: critical\n\n### Notes\nSeverity: low\n\n"
        "## ACME-2 - Second\n- **Controls:** PCI-3.4; PCI-8.2\n\n## ACME-3: Process\nAutomatable: no\n"
    )
    clauses = {c.id: c for c in coverage.parse_clauses(tmp_path, "policies")}
    assert clauses["ACME-1"].severity == "critical"  # the "### Notes" sub-heading did not override it
    assert clauses["ACME-2"].controls == ["PCI-3.4", "PCI-8.2"]
    assert clauses["ACME-2"].severity == "medium"
    assert clauses["ACME-3"].automatable is False


def test_directories_outside_the_repo_are_refused(tmp_path):
    with pytest.raises(SystemExit):
        coverage.parse_clauses(tmp_path, "../..")


def test_symlinked_policy_files_are_ignored(tmp_path):
    (tmp_path / "policies").mkdir()
    secret = tmp_path / "outside.md"
    secret.write_text("## LEAK-1: Should not be read\n")
    (tmp_path / "policies" / "link.md").symlink_to(secret)
    assert coverage.parse_clauses(tmp_path, "policies") == []


def test_relative_repo_path_works(monkeypatch):
    monkeypatch.chdir(TEMPLATE)
    clauses = coverage.parse_clauses(Path("."), "policies")
    assert clauses[0].path == "policies/secure-coding-standard.md"
    assert coverage.covered_ids(Path("."), "rules")


def test_finding_title_names_the_clause(tmp_path):
    out = tmp_path / "c.sarif"
    coverage.main(["--repo", str(TEMPLATE), "--out", str(out)])
    run = json.loads(out.read_text())["runs"][0]
    assert run["tool"]["driver"]["rules"] == []  # title falls back to the message
    assert run["results"][0]["message"]["text"] == "Policy ORG-SEC-006 (Never log personal data) is not enforced by any rule"
