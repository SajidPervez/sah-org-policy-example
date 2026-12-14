import json
from pathlib import Path

import pytest

import coverage

TEMPLATE = Path(__file__).resolve().parent.parent


SAMPLE_POLICY = """# Standard

## ORG-SEC-001: Use approved hash functions
Severity: high
Controls: SOC2-CC6.1, ISO27001-A.8.24

## ORG-SEC-006: Never log personal data
Severity: high
Controls: SOC2-CC6.1, GDPR-Art32
Automatable: yes

## ORG-SEC-007: Quarterly access reviews
Automatable: no
"""

SAMPLE_README = """# Writing clauses

```markdown
## ORG-SEC-999: An example inside a code fence is not a clause
```
"""


@pytest.fixture
def policy_repo(tmp_path):
    """A small policy repository: three clauses, a rule for ORG-SEC-001 only."""
    repo = tmp_path / "policy-repo"
    (repo / "policies").mkdir(parents=True)
    (repo / "rules").mkdir()
    (repo / "policies" / "secure-coding-standard.md").write_text(SAMPLE_POLICY)
    (repo / "policies" / "README.md").write_text(SAMPLE_README)
    (repo / "rules" / "org-sec-001-weak-hash.yaml").write_text(
        "rules:\n  - id: org-sec-001-weak-hash\n    metadata:\n      policy_id: ORG-SEC-001\n"
    )
    return repo


def test_policies_parse_into_clauses(policy_repo):
    clauses = {c.id: c for c in coverage.parse_clauses(policy_repo, "policies")}
    assert sorted(clauses) == ["ORG-SEC-001", "ORG-SEC-006", "ORG-SEC-007"]  # fenced example skipped
    c6 = clauses["ORG-SEC-006"]
    assert c6.severity == "high"
    assert c6.controls == ["SOC2-CC6.1", "GDPR-Art32"]
    assert c6.path == "policies/secure-coding-standard.md"
    assert clauses["ORG-SEC-007"].automatable is False


def test_rules_declare_covered_ids(policy_repo):
    assert coverage.covered_ids(policy_repo, "rules") == {"ORG-SEC-001"}


def test_only_the_uncovered_automatable_clause_is_reported(policy_repo, tmp_path):
    out = tmp_path / "coverage.sarif"
    assert coverage.main(["--repo", str(policy_repo), "--out", str(out)]) == 0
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
    line = (policy_repo / loc["artifactLocation"]["uri"]).read_text().splitlines()[loc["region"]["startLine"] - 1]
    assert line.startswith("## ORG-SEC-006:")
    rec = r["properties"]["recommendation"]
    assert "rules/org-sec-006-never-log-personal-data.yaml" in rec
    assert "policy_id: ORG-SEC-006" in rec


def test_adding_a_rule_closes_the_gap(policy_repo, tmp_path):
    (policy_repo / "rules" / "org-sec-006-never-log-personal-data.yaml").write_text(
        "rules:\n  - id: org-sec-006-x\n    metadata:\n      policy_id: 'ORG-SEC-006'  # pii\n"
    )
    out = tmp_path / "c.sarif"
    coverage.main(["--repo", str(policy_repo), "--out", str(out)])
    assert json.loads(out.read_text())["runs"][0]["results"] == []


def test_this_repository_is_consistent():
    """Every rule in this repository names a clause that exists (also checked in CI)."""
    clauses = {c.id for c in coverage.parse_clauses(TEMPLATE, "policies")}
    assert clauses
    assert coverage.covered_ids(TEMPLATE, "rules") <= clauses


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


def test_relative_repo_path_works(policy_repo, monkeypatch):
    monkeypatch.chdir(policy_repo)
    clauses = coverage.parse_clauses(Path("."), "policies")
    assert clauses[0].path == "policies/secure-coding-standard.md"
    assert coverage.covered_ids(Path("."), "rules") == {"ORG-SEC-001"}


def test_finding_title_names_the_clause(policy_repo, tmp_path):
    out = tmp_path / "c.sarif"
    coverage.main(["--repo", str(policy_repo), "--out", str(out)])
    run = json.loads(out.read_text())["runs"][0]
    assert run["tool"]["driver"]["rules"] == []  # title falls back to the message
    assert run["results"][0]["message"]["text"] == "Policy ORG-SEC-006 (Never log personal data) is not enforced by any rule"
