// ruleid: org-sec-006-never-log-personal-data
console.error("bad login", req.body.password);

// ruleid: org-sec-006-never-log-personal-data-keys
logger.info("signup", { "email": contact });

// ok: org-sec-006-never-log-personal-data
logger.info("signed in", user.id);

// ok: org-sec-006-never-log-personal-data-keys
logger.info("signup", { "userId": user.id });
