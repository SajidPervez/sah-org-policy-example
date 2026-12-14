import logging

logger = logging.getLogger(__name__)


def violations(user, data):
    # ruleid: org-sec-006-never-log-personal-data
    logger.info("login for %s", user.email)
    # ruleid: org-sec-006-never-log-personal-data
    logger.debug("ssn %s", data["ssn"])
    # ruleid: org-sec-006-never-log-personal-data-keys
    logger.info("signup", {"email": user.contact})


def compliant(user, queue_name, emails, attempt):
    # ok: org-sec-006-never-log-personal-data
    logger.info("login ok user_id=%s", user.id)
    # ok: org-sec-006-never-log-personal-data
    logger.warning("email delivery failed, queue=%s", queue_name)
    # ok: org-sec-006-never-log-personal-data
    logger.debug("emails sent: %d", len(emails))
    # ok: org-sec-006-never-log-personal-data
    logging.info("retry %d for session cache", attempt)
    # ok: org-sec-006-never-log-personal-data-keys
    logger.info("signup", {"user_id": user.id})
