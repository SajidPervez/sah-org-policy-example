// ruleid: org-sec-003-hardcoded-secret
const config = { host: "db", apiKey: "example-not-a-real-key-42" };

// ok: org-sec-003-hardcoded-secret
const fromEnv = { host: "db", apiKey: process.env.API_KEY };
