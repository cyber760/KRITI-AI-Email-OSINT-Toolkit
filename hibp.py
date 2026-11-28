import os
import requests

def check_breach(email):
    api_key = os.getenv("HIBP_API_KEY", "").strip()
    if not api_key:
        return {"status": "not_configured", "message": "HIBP_API_KEY is not configured."}
    headers = {"hibp-api-key": api_key, "user-agent": "KRITI-Email-OSINT-Toolkit"}
    url = "https://haveibeenpwned.com/api/v3/breachedaccount/" + requests.utils.quote(email, safe="")
    try:
        response = requests.get(url, headers=headers, params={"truncateResponse": "false"}, timeout=15)
        if response.status_code == 200:
            return {"status": "results", "breaches": response.json()}
        if response.status_code == 404:
            return {"status": "no_results", "breaches": []}
        if response.status_code == 401:
            return {"status": "error", "message": "HIBP rejected the API key (401)."}
        if response.status_code == 403:
            return {"status": "error", "message": "HIBP access forbidden; check subscription/permissions."}
        if response.status_code == 429:
            return {"status": "error", "message": "HIBP rate limit reached; retry later."}
        return {"status": "error", "message": f"HIBP returned HTTP {response.status_code}."}
    except requests.RequestException as exc:
        return {"status": "error", "message": str(exc)}
