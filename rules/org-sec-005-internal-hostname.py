import os

# ruleid: org-sec-005-internal-hostname
BILLING_URL = "https://billing.prod.corp/api"

# ok: org-sec-005-internal-hostname
BILLING_URL = os.environ["BILLING_URL"]

# ok: org-sec-005-internal-hostname
DOCS_URL = "https://docs.example.com/guide"
