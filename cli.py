import argparse
import sys

from scanner import scan_email, scan_url


def print_result(scan_type: str, target: str, result: dict) -> None:
    print("\n" + "=" * 60)
    print(f"Scan Type  : {scan_type}")
    print(f"Target     : {target.splitlines()[0][:100] if target else ''}")
    print(f"Risk Score : {result.get('risk_score', 0)}/100")
    print(f"Verdict    : {result.get('verdict', 'Unknown')}")
    print("-" * 60)
    print("Analysis Details:")
    for k, v in result.get("details", {}).items():
        print(f"  - {k}: {v}")
    print("-" * 60)
    print("Detection Indicators:")
    indicators = result.get("indicators", [])
    if indicators:
        for item in indicators:
            print(f"  * {item}")
    else:
        print("  * No indicators triggered")
    print("=" * 60 + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="URL and Email Detector - Terminal CLI")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-u", "--url", help="Scan a single URL")
    group.add_argument("-e", "--email", help="Scan email text from a file path, or '-' to read from stdin")

    args = parser.parse_args()

    if args.url:
        res = scan_url(args.url)
        print_result("URL Scanner", args.url, res)
    elif args.email:
        if args.email == "-":
            raw_email = sys.stdin.read()
        else:
            with open(args.email, "r", encoding="utf-8", errors="replace") as f:
                raw_email = f.read()

        if not raw_email.strip():
            print("Error: Email content is empty.", file=sys.stderr)
            sys.exit(1)

        res = scan_email(raw_email)
        print_result("Email Scanner", raw_email, res)


if __name__ == "__main__":
    main()
