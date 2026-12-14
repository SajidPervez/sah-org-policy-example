import hashlib

# ruleid: org-sec-001-weak-password-hash
digest = hashlib.md5(password.encode()).hexdigest()

# ruleid: org-sec-001-weak-password-hash
legacy = hashlib.new("sha1", data)

# ok: org-sec-001-weak-password-hash
good = hashlib.sha256(data).hexdigest()
