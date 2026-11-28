import dns.resolver

def _query(domain, record_type):
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=5)
        return [str(item).strip('"') for item in answers]
    except Exception as exc:
        return {"error": type(exc).__name__}

def inspect_domain(domain):
    result = {"domain": domain, "mx": _query(domain, "MX"),
              "txt": _query(domain, "TXT"), "dmarc": _query(f"_dmarc.{domain}", "TXT"),
              "a": _query(domain, "A"), "aaaa": _query(domain, "AAAA")}
    txt = result["txt"] if isinstance(result["txt"], list) else []
    dmarc = result["dmarc"] if isinstance(result["dmarc"], list) else []
    result["spf"] = [x for x in txt if x.lower().startswith("v=spf1")]
    result["dmarc_policy"] = dmarc
    result["mx_present"] = isinstance(result["mx"], list) and bool(result["mx"])
    result["spf_present"] = bool(result["spf"])
    result["dmarc_present"] = bool(dmarc)
    return result
