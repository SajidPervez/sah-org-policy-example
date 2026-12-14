import os

# ruleid: org-sec-003-hardcoded-secret
db_password = "Sup3rS3cretValue"

# ok: org-sec-003-hardcoded-secret
db_password = os.environ["DB_PASSWORD"]

# ok: org-sec-003-hardcoded-secret
api_key = ""
