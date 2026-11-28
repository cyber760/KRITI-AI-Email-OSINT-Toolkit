import json, csv, html
from pathlib import Path
from .utils import timestamp, redact_email

def save_report(data, fmt="html", folder="reports"):
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"kriti_email_osint_{timestamp()}.{fmt}"
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["section", "key", "value"])
            for section, values in data.items():
                if isinstance(values, dict):
                    for key, value in values.items():
                        writer.writerow([section, key, json.dumps(value, default=str)])
                else:
                    writer.writerow(["main", section, str(values)])
    else:
        safe_email = html.escape(redact_email(data.get("email", "")))
        body = html.escape(json.dumps(data, indent=2, default=str))
        path.write_text(f"""<!doctype html><html><head><meta charset="utf-8"><title>KRITI OSINT Report</title>
<style>body{{font:15px Arial;max-width:1000px;margin:40px auto;padding:0 20px;background:#101820;color:#e8f1f2}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#17252f;padding:20px;border-radius:8px}}
h1{{color:#55e69b}}</style></head><body><h1>KRITI AI Email OSINT Report</h1>
<p>Target: {safe_email}</p><p>Passive OSINT report. Verify findings independently.</p><pre>{body}</pre></body></html>""", encoding="utf-8")
    return str(path)
