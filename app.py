import io
import json
import os
import re
import sqlite3
from datetime import datetime

from flask import Flask, flash, redirect, render_template, request, send_file, url_for
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from scanner import scan_email, scan_url

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "phishing-url-email-detector-secret")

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


def _clean_single_item(item):
    if isinstance(item, datetime):
        return item.strftime("%Y-%m-%d %H:%M:%S UTC")

    text = str(item).strip()
    dt_match = re.search(
        r"datetime\.datetime\((\d+),\s*(\d+),\s*(\d+)(?:,\s*(\d+),\s*(\d+),\s*(\d+))?",
        text,
    )
    if dt_match:
        y, m, d = int(dt_match.group(1)), int(dt_match.group(2)), int(dt_match.group(3))
        hh = int(dt_match.group(4) or 0)
        mm = int(dt_match.group(5) or 0)
        ss = int(dt_match.group(6) or 0)
        return f"{y:04d}-{m:02d}-{d:02d} {hh:02d}:{mm:02d}:{ss:02d} UTC"

    return text


def _extract_strings(val):
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        out = []
        for elem in val:
            out.extend(_extract_strings(elem))
        return out
    if isinstance(val, dict):
        out = []
        for v in val.values():
            out.extend(_extract_strings(v))
        return out
    cleaned = _clean_single_item(val)
    return [cleaned] if cleaned else []


@app.template_filter("format_detail")
def format_detail(value):
    if value is None or value == "":
        return "Not available"

    if isinstance(value, (list, tuple, dict)):
        parts = _extract_strings(value)
        unique_parts = list(dict.fromkeys(parts))
        return ", ".join(unique_parts) if unique_parts else "Not available"

    return _clean_single_item(value)


@app.route("/", methods=["GET", "POST"])
def index():
    scan_type = request.form.get("scan_type", "URL Scanner") if request.method == "POST" else "URL Scanner"
    target_input = ""
    latest_scan = None

    if request.method == "POST":
        print(f"[WEB] Received POST request for scan_type={scan_type}", flush=True)
        if scan_type == "URL Scanner":
            target_input = request.form.get("url_input", "").strip()
            if not target_input:
                print("[WEB] Empty URL input submitted", flush=True)
                flash("Please enter a website URL.", "error")
            else:
                result = scan_url(target_input)
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                conn = get_db()
                cur = conn.execute(
                    """
                    INSERT INTO scans (scan_type, target, risk_score, verdict, result_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (scan_type, target_input, result["risk_score"], result["verdict"], json.dumps(result), now_str),
                )
                conn.commit()
                scan_id = cur.lastrowid
                conn.close()
                print(f"[DB] Saved URL scan #{scan_id} to detector.db", flush=True)

                latest_scan = {
                    "id": scan_id,
                    "scan_type": scan_type,
                    "target": target_input,
                    "result": result,
                }
        else:
            target_input = request.form.get("email_input", "").strip()
            if not target_input:
                print("[WEB] Empty email input submitted", flush=True)
                flash("Please paste email content or headers.", "error")
            else:
                result = scan_email(target_input)
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                short_target = target_input.splitlines()[0][:100] if target_input.splitlines() else "Email Scan"
                conn = get_db()
                cur = conn.execute(
                    """
                    INSERT INTO scans (scan_type, target, risk_score, verdict, result_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (scan_type, short_target, result["risk_score"], result["verdict"], json.dumps(result), now_str),
                )
                conn.commit()
                scan_id = cur.lastrowid
                conn.close()
                print(f"[DB] Saved Email scan #{scan_id} to detector.db", flush=True)

                latest_scan = {
                    "id": scan_id,
                    "scan_type": scan_type,
                    "target": target_input,
                    "result": result,
                }

    scan_id_param = request.args.get("scan_id")
    if scan_id_param and not latest_scan:
        conn = get_db()
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id_param,)).fetchone()
        conn.close()
        if row:
            scan_type = row["scan_type"]
            latest_scan = {
                "id": row["id"],
                "scan_type": row["scan_type"],
                "target": row["target"],
                "result": json.loads(row["result_json"]),
            }

    return render_template(
        "index.html",
        active_page="scanner",
        scan_type=scan_type,
        target_input=target_input,
        latest_scan=latest_scan,
    )


@app.route("/report/<int:scan_id>")
def download_report(scan_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()

    if not row:
        flash("Scan report not found.", "error")
        return redirect(url_for("index"))

    result = json.loads(row["result_json"])
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=14,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle("CellText", parent=styles["Normal"], fontSize=9.5, leading=13)

    elements = []
    elements.append(Paragraph("Phishing URL and Email Detector", title_style))
    elements.append(Paragraph(f"Security Analysis Report &bull; Generated on {row['created_at']}", styles["Normal"]))
    elements.append(Spacer(1, 14))

    summary_data = [
        [Paragraph("<b>Scan ID</b>", cell_style), Paragraph(f"#{row['id']}", cell_style)],
        [Paragraph("<b>Scan Type</b>", cell_style), Paragraph(row["scan_type"], cell_style)],
        [Paragraph("<b>Target</b>", cell_style), Paragraph(row["target"], cell_style)],
        [Paragraph("<b>Risk Score</b>", cell_style), Paragraph(f"{row['risk_score']} / 100", cell_style)],
        [Paragraph("<b>Verdict</b>", cell_style), Paragraph(f"<b>{row['verdict']}</b>", cell_style)],
    ]
    summary_table = Table(summary_data, colWidths=[140, 380])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(summary_table)

    elements.append(Paragraph("Analysis Details", section_style))
    details_data = [[Paragraph("<b>Parameter</b>", cell_style), Paragraph("<b>Value</b>", cell_style)]]
    for k, v in result.get("details", {}).items():
        clean_val = format_detail(v)
        details_data.append([Paragraph(str(k), cell_style), Paragraph(clean_val, cell_style)])

    details_table = Table(details_data, colWidths=[170, 350], repeatRows=1)
    details_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(details_table)

    elements.append(Paragraph("Detection Indicators", section_style))
    indicators = result.get("indicators", [])
    if indicators:
        for idx, item in enumerate(indicators, 1):
            elements.append(Paragraph(f"{idx}. {item}", cell_style))
            elements.append(Spacer(1, 4))
    else:
        elements.append(Paragraph("No suspicious indicators triggered.", cell_style))

    doc.build(elements)
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=False,
        download_name=f"phishing_report_{scan_id}.pdf",
    )


@app.route("/history")
def history():
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("history.html", active_page="history", scans=rows)


@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete_scan(scan_id):
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("history"))


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
