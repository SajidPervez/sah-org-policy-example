# Secure Coding Standard (sample)

Owner: Security Engineering · Applies to: every service and website in the organization.
Replace this sample with your own standard. Keep one heading per clause, starting with its ID,
so rules, findings and reviews can cite it (see `policies/README.md`).

## ORG-SEC-001: Use approved hash functions
Severity: high
Controls: SOC2-CC6.1, ISO27001-A.8.24
Automatable: yes

MD5 and SHA-1 must not be used for passwords, tokens, signatures or integrity checks. Passwords are
hashed with bcrypt, scrypt or Argon2id. Everything else uses SHA-256 or stronger. Non-security uses
(cache keys, ETags) are allowed only with an inline comment saying so.

## ORG-SEC-002: Always verify TLS certificates
Severity: high
Controls: SOC2-CC6.7, ISO27001-A.8.20
Automatable: yes

Outbound HTTPS and TLS connections verify the server certificate. Internal services are trusted
through the internal CA bundle, never by disabling verification, including in staging.

## ORG-SEC-003: No secrets in source code
Severity: high
Controls: SOC2-CC6.1, ISO27001-A.5.17
Automatable: yes

Passwords, API keys, tokens and private keys come from the secret manager or the environment.
Committed secrets are rotated immediately, even if the commit is reverted.

## ORG-SEC-004: No raw HTML or dynamic code from untrusted data
Severity: medium
Controls: SOC2-CC8.1, ISO27001-A.8.28
Automatable: yes

`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function` and Python `eval`/`exec` are allowed
only for content that can never contain user or third-party input, and only with a reviewed
exception noted in the code. Otherwise render text, sanitize with an approved library, or parse data.

## ORG-SEC-005: Internal endpoints come from configuration
Severity: low
Controls: ISO27001-A.8.28
Automatable: yes

Internal hostnames (`*.internal`, `*.corp`, `*.intranet`) are not hard-coded; they come from
configuration so they are not leaked in public code and can differ per environment.

## ORG-SEC-006: Never log personal data
Severity: high
Controls: SOC2-CC6.1, GDPR-Art32
Automatable: yes

Logs must not contain email addresses, phone numbers, government IDs, payment card data, passwords
or session tokens. Log a user's internal ID instead. This sample clause has no rule yet: the
`policy-coverage` scan reports it, and remediating that finding drafts the rule as a pull request.

## ORG-SEC-007: Quarterly access reviews
Severity: medium
Controls: SOC2-CC6.2, ISO27001-A.5.18
Automatable: no

Owners review who can access production data every quarter and remove access that is no longer
needed. This is a process control: no code rule can check it, so coverage scans skip it.
