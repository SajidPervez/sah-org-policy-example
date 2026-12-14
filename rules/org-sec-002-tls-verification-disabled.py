import requests

# ruleid: org-sec-002-tls-verification-disabled
r = requests.get(url, verify=False)

# ok: org-sec-002-tls-verification-disabled
r = requests.get(url, verify="/etc/ssl/internal-ca.pem")
