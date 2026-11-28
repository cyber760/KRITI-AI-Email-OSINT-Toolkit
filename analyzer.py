from .utils import validate_email
from .dns_checks import inspect_domain

def analyze(email):
    email = (email or "").strip()
    if not validate_email(email):
        raise ValueError("Enter a syntactically valid email address.")
    domain = email.rsplit("@", 1)[1].lower()
    dns = inspect_domain(domain)
    findings = []
    findings.append({"level": "INFO", "item": "Email syntax", "detail": "Address format appears valid; mailbox existence is not verified."})
    for key, label in (("mx_present", "MX records"), ("spf_present", "SPF policy"), ("dmarc_present", "DMARC policy")):
        findings.append({"level": "INFO" if dns[key] else "REVIEW", "item": label,
                         "detail": "Record found." if dns[key] else "No record found or lookup unavailable."})
    whois_data = {"status": "unavailable"}
    try:
        import whois
        w = whois.whois(domain)
        whois_data = {"status": "available", "registrar": str(getattr(w, "registrar", None)),
                      "creation_date": str(getattr(w, "creation_date", None)),
                      "expiration_date": str(getattr(w, "expiration_date", None))}
    except Exception as exc:
        whois_data = {"status": "unavailable", "message": type(exc).__name__}
    return {"email": email, "domain": domain, "dns": dns, "whois": whois_data,
            "hibp": {"status": "not_checked", "message": "Breach lookup not requested."},
            "findings": findings}
