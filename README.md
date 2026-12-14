# Org-policy harness (template)

Your organization's own secure-coding policy as a Security Agent Harness (SAH) harness. It runs
next to the generic scanners (such as safe-anything), and every finding it reports cites the policy
clause and the compliance controls it enforces.

| Piece | Where | Who changes it |
| --- | --- | --- |
| Policy text (the clauses) | `policies/*.md` | Security / compliance, by pull request |
| Enforceable controls (rules) | `rules/*.yaml` (Semgrep), each naming a clause in `metadata.policy_id` | Security engineering, by pull request; SAH can draft them |
| Rule tests | `rules/<rule>.py`, `.js`, `.jsx`… next to each rule (`ruleid:` / `ok:` annotations) | Whoever writes the rule |
| How the AI judges findings | `skills/org-policy-review/SKILL.md` and the prompts in `harness.yaml` | Security engineering |
| Scan definition | `harness.yaml` | Security engineering |
| CI for this repo | `.github/workflows/validate-rules.yml` | — |

## Use it

1. Copy this folder to the **root** of a new repository your organization owns.
2. Replace the sample clauses in `policies/` with your standard. Keep one heading per clause:
   `## ORG-SEC-006: Never log personal data`, with optional `Severity:`, `Controls:` and
   `Automatable:` lines (see `policies/README.md`).
3. Edit or replace the sample rules in `rules/`. Every rule carries:
   ```yaml
   metadata:
     policy_id: ORG-SEC-003          # the clause it enforces
     controls: [SOC2-CC6.1]          # become control:<ID> tags on findings
     severity: high                  # critical | high | medium | low
     cwe: CWE-798
     blocking: true                  # "blocking-only" runs report only these
     secret: true                    # optional: the finding is a secret (kept even in excluded paths)
     rationale: One sentence on why.
   ```
4. Set `source.url` in `harness.yaml` to your repository and push.
5. In SAH: **Harnesses → Add harness → Import from git** with your repository URL. SAH builds the
   image from source (Semgrep plus this repo at the exact commit) and pins it. The repository can
   be **private**: SAH fetches it with its read-only GitHub credential (GitHub App installed on the
   repository, or the integration token) and passes it to the build as `$SOURCE_DIR`.
6. **New assessment** → harness *Org policy* → `policy-scan` (rules plus AI policy review) or
   `policy-scan-fast` (rules only, no LLM cost) → your application repositories. Keep your
   safe-anything assessments: both harnesses report into the same Findings inventory.

Filter Findings by `harness=org-policy`, by `tag=policy:ORG-SEC-003` or by `tag=control:SOC2-CC6.1`
to see where a policy or control is violated across every repository.

## Turning policy text into rules (policy coverage)

Controls are never extracted silently. A person approves every rule:

1. Create one more assessment, **on this policy repository**, with entrypoint `policy-coverage`
   (an agent also sketches each rule) or `policy-coverage-fast`.
2. Every clause that no rule enforces becomes a finding at its heading (`policy.uncovered`, tagged
   `coverage-gap`). The sample clause `ORG-SEC-006` is one; `ORG-SEC-007` is `Automatable: no` and is skipped.
3. On such a finding, click **Remediate**: an agent drafts `rules/<id>-<title>.yaml` and its test
   file. Review the patch, then **Create pull request**. This repository's CI validates and tests the
   rule on the PR.
4. Merge, then in SAH **Harnesses → Org policy → Add version** with the new commit or tag. The next
   coverage run no longer finds the gap, so the finding is resolved, and code scans enforce the clause.

## Run the checks locally

```bash
pip install "semgrep==1.189.0" pytest
semgrep --validate --config rules --metrics=off
semgrep --test rules --metrics=off
python3 bin/coverage.py --repo . --out coverage.sarif
pytest -q tests
```

Semgrep (LGPL-2.1) runs offline: local rules only, `--metrics=off`, no extra egress.
