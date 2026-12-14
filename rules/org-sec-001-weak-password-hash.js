const crypto = require("crypto");

// ruleid: org-sec-001-weak-password-hash-js
const h = crypto.createHash("md5").update(pw).digest("hex");

// ok: org-sec-001-weak-password-hash-js
const ok = crypto.createHash("sha256").update(pw).digest("hex");
