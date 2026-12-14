// ruleid: org-sec-006-never-log-personal-data
logger.info("login", user.email);

// ruleid: org-sec-006-never-log-personal-data-keys
logger.info("signup", { phone: contact });

// ok: org-sec-006-never-log-personal-data
logger.info({ userId: user.id }, "signed in");

// ok: org-sec-006-never-log-personal-data
console.log("phone verification enabled", featureFlag);

// ok: org-sec-006-never-log-personal-data-keys
logger.error("payment failed", { orderId, errorCode });
