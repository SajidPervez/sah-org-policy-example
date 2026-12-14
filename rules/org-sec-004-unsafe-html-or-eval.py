import json

# ruleid: org-sec-004-unsafe-eval-py
value = eval(request_body)

# ok: org-sec-004-unsafe-eval-py
value = json.loads(request_body)
