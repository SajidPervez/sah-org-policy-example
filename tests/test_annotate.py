import json
from pathlib import Path

import annotate

FIXTURE = Path(__file__).parent / "fixtures" / "semgrep.json"


def load():
    return json.loads(FIXTURE.read_text())


def test_converts_every_result_with_policy_metadata():
    sarif = annotate.convert(load())
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert len(run["results"]) == 5
    first = run["results"][0]
    assert first["ruleId"] == "org-sec-001-weak-password-hash"  # config path prefix removed
    assert first["properties"]["severity"] == "high"
    assert first["properties"]["cwe"] == "CWE-328"
    assert first["properties"]["policyId"] == "ORG-SEC-001"
    assert first["properties"]["tags"] == [
        "org-policy", "policy:ORG-SEC-001", "control:SOC2-CC6.1", "control:ISO27001-A.8.24", "blocking"
    ]
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "org-sec-001-weak-password-hash.py"
    assert loc["region"]["startLine"] == 4
    assert "snippet" not in loc["region"]  # Semgrep OSS says "requires login"; ingest reads the repo


def test_rules_are_listed_once_with_title_citing_the_policy():
    rules = annotate.convert(load())["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == [
        "org-sec-001-weak-password-hash", "org-sec-003-hardcoded-secret", "org-sec-004-unsafe-html-or-eval"
    ]
    assert rules[0]["shortDescription"]["text"].startswith("ORG-SEC-001: MD5 or SHA-1 is used")
    assert rules[0]["help"]["text"].startswith("Broken hash functions")


def test_secret_rules_are_tagged_secret_for_the_platform():
    results = annotate.convert(load())["runs"][0]["results"]
    secret = [r for r in results if r["ruleId"] == "org-sec-003-hardcoded-secret"][0]
    assert "secret" in secret["properties"]["tags"]


def test_min_severity_filters():
    results = annotate.convert(load(), min_severity="high")["runs"][0]["results"]
    assert {r["properties"]["severity"] for r in results} == {"high"}
    assert len(results) == 3


def test_blocking_only_filters_advisory_rules():
    results = annotate.convert(load(), policy_set="blocking-only")["runs"][0]["results"]
    assert all("blocking" in r["properties"]["tags"] for r in results)
    assert not any(r["ruleId"].startswith("org-sec-004") for r in results)


def test_fallbacks_without_metadata():
    data = {"results": [{"check_id": "x.y.plain", "path": "a.py", "start": {"line": 2}, "end": {"line": 2},
                         "extra": {"message": "Plain.", "severity": "WARNING", "metadata": {"cwe": ["CWE-79: XSS"]}}}]}
    r = annotate.convert(data)["runs"][0]["results"][0]
    assert r["properties"]["severity"] == "medium"
    assert r["properties"]["cwe"] == "CWE-79"
    assert r["properties"]["tags"] == ["org-policy"]
    assert "policyId" not in r["properties"]


def test_semgrep_errors_become_notifications(tmp_path):
    data = load()
    data["errors"] = [{"type": "Syntax error", "message": "could not parse x.js"}]
    src = tmp_path / "s.json"
    src.write_text(json.dumps(data))
    out = tmp_path / "o.sarif"
    assert annotate.main(["--semgrep", str(src), "--out", str(out)]) == 0
    run = json.loads(out.read_text())["runs"][0]
    assert run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"] == "could not parse x.js"
