import json
import os
import sqlite3
from datetime import datetime

from scanner import scan_email, scan_url

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "detector.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def save_scan(scan_type: str, target: str, result: dict) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    short_target = target.splitlines()[0][:100] if target.splitlines() else scan_type
    conn = get_db()
    conn.execute(
        """
        INSERT INTO scans (scan_type, target, risk_score, verdict, result_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            scan_type,
            short_target,
            int(result.get("risk_score", 0)),
            str(result.get("verdict", "Unknown")),
            json.dumps(result),
            now_str,
        ),
    )
    conn.commit()
    conn.close()


def url_menu() -> None:
    raw_url = input("Enter URL: ").strip()
    if not raw_url:
        print("URL cannot be empty.")
        return

    print("Analyzing URL ...")
    result = scan_url(raw_url)
    save_scan("URL Scanner", raw_url, result)

    details = result.get("details", {})
    print(f"IP Address: {details.get('IP Address', 'N/A')}")
    if "HTTP Status" in details:
        print(f"HTTP Status: {details.get('HTTP Status')}")
    if "Final URL" in details:
        print(f"Final URL: {details.get('Final URL')}")
    if "Server" in details:
        print(f"Server: {details.get('Server')}")
    if "Redirect Count" in details:
        print(f"Redirects: {details.get('Redirect Count')}")
    print(f"HTTPS: {details.get('Protocol', '').lower() == 'https'}")
    print(f"Risk Score: {result.get('risk_score', 0)}/100")
    print(f"Verdict: {result.get('verdict', 'Unknown')}")
    print(f"Detection Reasons: {result.get('indicators', [])}")


def email_menu() -> None:
    print("Paste email content. Type END on a new line when finished:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)

    raw_email = "\n".join(lines).strip()
    if not raw_email:
        print("Sender: Not found")
        print("Subject: Not found")
        print("Links found: None")
        return

    print("Analyzing email ...")
    result = scan_email(raw_email)
    save_scan("Email Scanner", raw_email, result)

    details = result.get("details", {})
    links_raw = details.get("links", "[]")
    try:
        links_list = json.loads(links_raw.replace("'", '"')) if isinstance(links_raw, str) else links_raw
    except Exception:
        links_list = []

    print("========== EMAIL ANALYSIS REPORT ==========")
    print(f"SENDER: {details.get('sender', 'Not found')}")
    print(f"SENDER_DOMAIN: {details.get('sender_domain', 'Not found')}")
    print(f"SUBJECT: {details.get('subject', 'Not found')}")
    print(f"REPLY_TO: {details.get('reply_to', 'Not found')}")
    print(f"RETURN_PATH: {details.get('return_path', 'Not found')}")
    print(f"MESSAGE_ID: {details.get('message_id', 'Not found')}")
    print(f"DATE: {details.get('date', 'Not found')}")
    print(f"RISK_SCORE: {result.get('risk_score', 0)}")
    print(f"VERDICT: {result.get('verdict', 'Unknown')}")
    print("---- Links ----")
    if links_list:
        for lk in links_list:
            print(lk)
    else:
        print("None")
    print("---- Detection Indicators ----")
    indicators = result.get("indicators", [])
    if indicators:
        for ind in indicators:
            print(f"- {ind}")
    else:
        print("- No indicators triggered")
    print("===========================================")


def history_menu() -> None:
    conn = get_db()
    rows = conn.execute("SELECT id, scan_type, target, risk_score, verdict, created_at FROM scans ORDER BY id DESC").fetchall()
    conn.close()

    print("\n================ SCAN HISTORY ================")
    if not rows:
        print("No scans recorded yet.")
    else:
        for r in rows:
            print(f"[{r['id']}] {r['scan_type']} | {r['target']} | Risk: {r['risk_score']}/100 | {r['verdict']} | {r['created_at']}")
    print("==============================================\n")


def main() -> None:
    init_db()
    while True:
        print("\n====================================")
        print("URL AND EMAIL DETECTOR")
        print("====================================")
        print("1. URL Scanner")
        print("2. Email Scanner")
        print("3. Scan History")
        print("4. Exit")
        choice = input("Select option: ").strip()

        if choice == "1":
            url_menu()
        elif choice == "2":
            email_menu()
        elif choice == "3":
            history_menu()
        elif choice == "4":
            print("Exiting...")
            break
        else:
            print("Invalid option. Please select 1 to 4.")


if __name__ == "__main__":
    main()
