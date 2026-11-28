import os
import json
import requests
from .utils import redact_email

def offline_summary(report):
    dns = report.get("dns", {})
    good = [name for name, key in [("MX", "mx_present"), ("SPF", "spf_present"), ("DMARC", "dmarc_present")] if dns.get(key)]
    missing = [name for name, key in [("MX", "mx_present"), ("SPF", "spf_present"), ("DMARC", "dmarc_present")] if not dns.get(key)]
    lines = ["KRITI OFFLINE ANALYSIS", f"Target: {redact_email(report.get('email', ''))}",
             f"Domain: {report.get('domain', 'unknown')}",
             "Detected records: " + (", ".join(good) if good else "none"),
             "Items to review: " + (", ".join(missing) if missing else "none"),
             "This is a passive technical snapshot, not proof of mailbox validity or compromise."]
    hibp = report.get("hibp", {})
    if hibp.get("status") == "results":
        lines.append(f"HIBP reported {len(hibp.get('breaches', []))} breach record(s).")
    elif hibp.get("status") == "no_results":
        lines.append("HIBP returned no matching breach records.")
    return "\n".join(lines)

def online_summary(report):
    key = os.getenv("OPENAI_API_KEY", "").strip()
    if not key:
        return {"error": "OPENAI_API_KEY is not configured; use offline analysis."}
    # Only send a redacted, minimized summary to the external service.
    safe = {"target": redact_email(report.get("email", "")), "domain": report.get("domain"),
            "dns": {k: report.get("dns", {}).get(k) for k in
                    ("mx_present", "spf_present", "dmarc_present", "mx", "spf", "dmarc_policy")},
            "hibp_status": report.get("hibp", {}).get("status")}
    model = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")
    try:
        response = requests.post("https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={"model": model, "messages":[
                {"role":"system","content":"You are a cautious OSINT analyst. Explain only the supplied passive findings. Do not infer identity, mailbox existence, attribution, or compromise. Give practical defensive recommendations."},
                {"role":"user","content":"Analyze this minimized email-domain OSINT data:\n" + json.dumps(safe)}
            ], "temperature":0.2}, timeout=30)
        response.raise_for_status()
        return {"summary": response.json()["choices"][0]["message"]["content"]}
    except Exception as exc:
        return {"error": f"Online AI request failed: {type(exc).__name__}: {exc}"}
