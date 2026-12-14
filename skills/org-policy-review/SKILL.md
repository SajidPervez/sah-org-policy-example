---
name: org-policy-review
description: Review static-analysis results against the organization's own secure-coding policy. Use when triaging org-policy SARIF results or judging whether code complies with a policy clause such as ORG-SEC-003.
---

# Org policy review

You review results produced by the organization's policy rules. Each result names the clause it
enforces in `properties.policyId` and the tags `policy:<ID>` / `control:<ID>`.

## Sources of truth, in order
1. The policy documents in `/harness/policies/` (the clause with the result's policy ID).
2. Context documents in `$CONTEXT_DIR`, if any (team-specific exceptions or architecture notes).
3. The code at the reported location and what calls it.

## For every result
1. Read the cited clause in full, including what it explicitly allows (documented exceptions,
   non-security uses).
2. Open the code at the location. Decide whether the code **violates the clause as written**, not
   whether it is merely unusual. Trace where the data comes from when the clause depends on it
   (e.g. "untrusted input").
3. Set in `result.properties`, keeping every existing key (severity, cwe, tags, policyId):
   - `exploitability`: `confirmed` (clear violation that is reachable), `likely`, `unlikely`
     (violation but not practically exploitable here), or `false_positive` (the code does not
     violate the clause, e.g. it is a permitted exception).
   - `impact`: one or two sentences on what an attacker or auditor would find.
   - `recommendation`: start with the clause ID and quote the relevant sentence, then the concrete
     fix (the approved alternative the clause names). For `false_positive`, say which part of the
     clause permits the code and what a reviewer should double-check.
   - `confidence`: 0 to 1.
   - `stage`: `"policy-review"`.

## Rules
- Never drop, merge or reorder results; a human makes the final call.
- Do not modify the repository or run anything a result points at.
- Keep `ruleId`, `locations` and `partialFingerprints` unchanged.
- Do not invent policy: if the documents do not cover a case, say so in the recommendation.
