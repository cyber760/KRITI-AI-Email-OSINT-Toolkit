import re
from datetime import datetime, timezone

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

def validate_email(email: str) -> bool:
    email = (email or "").strip()
    return len(email) <= 254 and bool(EMAIL_RE.fullmatch(email))

def redact_email(email: str) -> str:
    if "@" not in email:
        return "[redacted]"
    local, domain = email.rsplit("@", 1)
    masked = (local[:1] + "***") if local else "***"
    return f"{masked}@{domain}"

def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_UTC")
