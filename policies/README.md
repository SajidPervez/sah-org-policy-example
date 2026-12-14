# Writing policy clauses

Every Markdown file in this folder is read by the AI review stage, and the `policy-coverage` scan
parses clause headings from it. One heading per clause, starting with its ID:

```markdown
## ORG-SEC-006: Never log personal data
Severity: high                     # critical | high | medium | low (default medium)
Controls: SOC2-CC6.1, GDPR-Art32   # comma separated; become control:<ID> tags on findings
Automatable: yes                   # "no" for process/architecture controls rules can't check

The clause text. Say what is required, what is allowed, and the approved alternative.
```

- IDs look like `ORG-SEC-006` (letters, digits and dashes, ending in a number). Never reuse an ID.
- A clause is **enforced** when a rule in `rules/` has `metadata.policy_id` set to its ID.
- Text outside clause headings (introductions, tables) is context for the AI only.
