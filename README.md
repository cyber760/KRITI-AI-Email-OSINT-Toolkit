# KRITI AI Email OSINT Toolkit

A cross-platform (Windows + Kali Linux) desktop and CLI toolkit for **authorized, passive email/domain OSINT**.

## What it does
- Validates email syntax and extracts its domain.
- Looks up MX, SPF, DMARC, and basic DNS records.
- Checks domain registration information when the optional WHOIS package and network access are available.
- Optionally checks the entered email against Have I Been Pwned (HIBP) **only when you provide your own API key and confirm you own or are authorized to investigate the address**.
- Produces JSON, HTML, and CSV reports.
- Provides an offline rule-based AI-style assessment. Optional OpenAI analysis sends only a redacted summary (not the full email address) and is disabled unless explicitly configured and selected.

This tool does **not** access mailboxes, send messages, guess passwords, bypass authentication, scrape private accounts, or enumerate employee email addresses.

## Project structure
```text
kriti_email_osint_toolkit/
├── app.py
├── cli.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── LICENSE
├── reports/
└── kriti_osint/
    ├── __init__.py
    ├── analyzer.py
    ├── dns_checks.py
    ├── hibp.py
    ├── ai_summary.py
    ├── report.py
    └── utils.py
```

## 1. Requirements
- Python 3.10 or newer
- Internet connection for DNS/WHOIS/breach lookups
- Windows 10/11 or Kali Linux
- Optional: HIBP API key for breach checks
- Optional: OpenAI API key for online AI summaries

## 2. Windows installation (PowerShell)
Open PowerShell in the extracted project folder:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

If PowerShell blocks activation, use:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```
Or run without activation:
```powershell
.\.venv\Scripts\python.exe app.py
```

## 3. Kali Linux installation
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-tk
cd ~/Downloads/kriti_email_osint_toolkit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python app.py
```

Do not use `sudo pip`. Kali may enforce externally-managed Python packages; use the virtual environment above.

## 4. CLI usage
```bash
python cli.py --email alice@example.com
python cli.py --email alice@example.com --format html
python cli.py --email alice@example.com --format json
```

The CLI does not run HIBP unless you explicitly add `--authorized` and have `HIBP_API_KEY` configured:
```bash
python cli.py --email you@example.com --authorized --hibp
```

## 5. Optional API configuration
Edit `.env` (never commit it):
```env
HIBP_API_KEY=
OPENAI_API_KEY=
OPENAI_MODEL=gpt-4.1-mini
```

- HIBP: obtain an API key from https://haveibeenpwned.com/API/Key. Use the breach lookup only for your own address or an address you are authorized to assess. HIBP may have subscription/rate-limit requirements.
- Online AI: configure `OPENAI_API_KEY`, then select **Online AI summary** in the desktop app. The app sends a redacted summary with the email local-part masked; it does not send the full address. Review the data before enabling external analysis.

## 6. Reports
Reports are saved in `reports/` with a timestamped filename. HTML reports are easy to open in a browser; JSON is suitable for further analysis.

## 7. Important limitations
- DNS records and WHOIS data can be missing, filtered, or delayed.
- An MX record does not prove an inbox exists.
- SPF/DMARC presence is not a guarantee of security; DKIM cannot be reliably verified without a selector.
- Breach results are not a complete record of all incidents.
- This is a learning/reconnaissance aid, not a forensic attribution tool.
- Only investigate addresses/domains you own or have explicit permission to assess.

## Troubleshooting
- `No module named tkinter`: install `python3-tk` on Kali; Windows Python usually includes Tk.
- `No module named dns`: activate `.venv`, then run `pip install -r requirements.txt`.
- DNS timeout: check connectivity/DNS settings and try again later.
- GUI does not open on a headless Kali session: use the CLI (`python cli.py --email ...`).

## GitHub
```bash
git init
git add .
git commit -m "Initial KRITI AI Email OSINT Toolkit"
```
Create an empty GitHub repository, then follow GitHub's instructions to add its remote and push. Never upload `.env` or API keys.
