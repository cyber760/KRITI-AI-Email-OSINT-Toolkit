import argparse, json
from dotenv import load_dotenv
from kriti_osint.analyzer import analyze
from kriti_osint.hibp import check_breach
from kriti_osint.ai_summary import offline_summary
from kriti_osint.report import save_report

def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="KRITI AI passive Email OSINT")
    parser.add_argument("--email", required=True, help="Email address you own or are authorized to assess")
    parser.add_argument("--format", choices=["html", "json", "csv"], default="html")
    parser.add_argument("--hibp", action="store_true", help="Request HIBP breach lookup")
    parser.add_argument("--authorized", action="store_true", help="Confirm authorization for breach lookup")
    args = parser.parse_args()
    data = analyze(args.email)
    if args.hibp:
        if not args.authorized:
            parser.error("--hibp requires --authorized confirmation")
        data["hibp"] = check_breach(args.email)
    data["offline_ai_summary"] = offline_summary(data)
    print(data["offline_ai_summary"])
    print("Report saved:", save_report(data, args.format))
if __name__ == "__main__":
    main()
