const https = require("https");

// ruleid: org-sec-002-tls-verification-disabled-js
const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });

// ok: org-sec-002-tls-verification-disabled-js
const safe = new https.Agent({ keepAlive: true });
