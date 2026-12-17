import ipaddress
import re
import socket
import ssl
from urllib.parse import urlparse

import dns.resolver
import requests
import whois

SUSPICIOUS_EMAIL_PHRASES = [
    "urgent",
    "verify your account",
    "verify account",
    "password",
    "click here",
    "account suspended",
    "account blocked",
    "immediately",
    "bank account",
    "kyc",
    "otp",
    "confirm your identity",
    "unusual activity",
    "limited time",
    "winner",
    "claim now",
]

HIGH_RISK_EMAIL_PHRASES = {
    "verify your account",
    "verify account",
    "account suspended",
    "account blocked",
    "confirm your identity",
    "password",
    "otp",
    "kyc",
}

SUSPICIOUS_URL_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "signin",
    "confirm",
    "invoice",
    "bonus",
    "free",
    "wallet",
]

RISKY_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "click",
    "link",
    "work",
    "support",
    "rest",
    "zip",
    "mov",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}


def _query_dns(domain: str, rdtype: str):
    try:
        answers = dns.resolver.resolve(domain, rdtype, lifetime=4)
        vals = [r.to_text().strip('"') for r in answers]
        return vals if vals else None
    except Exception:
        return None


def _get_ssl_info(hostname: str):
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname) as sock:
            sock.settimeout(4)
            sock.connect((hostname, 443))
            cert = sock.getpeercert()
            issuer_parts = []
            for tup in cert.get("issuer", ()):
                for k, v in tup:
                    issuer_parts.append(f"('{k}', '{v}')")
            issuer_str = f"(({', '.join(issuer_parts)}))" if issuer_parts else None
            return {
                "issuer": issuer_str,
                "valid_from": cert.get("notBefore"),
                "valid_until": cert.get("notAfter"),
                "tls_version": sock.version(),
            }
    except Exception:
        return {}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def scan_url(raw_url: str) -> dict:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    parts = [p for p in host.split(".") if p]
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    tld = parts[-1] if len(parts) > 1 else ""
    port_display = str(parsed.port) if parsed.port else "Default"

    print(f"[URL SCAN] Target: {url}", flush=True)
    print(f"[URL PARSE] Host={host} | TLD={tld or 'none'} | Port={port_display}", flush=True)

    details = {
        "Protocol": parsed.scheme or "unknown",
        "Domain": host,
        "Port": port_display,
        "Subdomain": subdomain,
        "TLD": tld,
        "URL Length": str(len(url)),
    }

    try:
        details["IP Address"] = socket.gethostbyname(host)
        print(f"[URL DNS] Resolved IP: {details['IP Address']}", flush=True)
    except Exception:
        print("[URL DNS] Could not resolve IP address", flush=True)

    for rtype, label in [("A", "DNS A"), ("AAAA", "DNS AAAA"), ("CNAME", "DNS CNAME")]:
        res = _query_dns(host, rtype)
        if res:
            details[label] = str(res)

    try:
        w = whois.whois(host)
        if w.registrar:
            details["Registrar"] = str(w.registrar)
        if w.creation_date:
            details["Creation Date"] = str(w.creation_date)
        if w.expiration_date:
            details["Expiry Date"] = str(w.expiration_date)
        if w.name_servers:
            details["Name Servers"] = str(w.name_servers)
        print("[URL WHOIS] WHOIS lookup completed", flush=True)
    except Exception:
        print("[URL WHOIS] WHOIS lookup unavailable/limited", flush=True)

    ssl_info = _get_ssl_info(host)
    if ssl_info.get("issuer"):
        details["SSL Issuer"] = ssl_info["issuer"]
    if ssl_info.get("valid_from"):
        details["SSL Valid From"] = ssl_info["valid_from"]
    if ssl_info.get("valid_until"):
        details["SSL Valid Until"] = ssl_info["valid_until"]
    if ssl_info.get("tls_version"):
        details["TLS Version"] = ssl_info["tls_version"]

    headers_lower = {}
    http_reachable = False
    try:
        r = requests.get(url, timeout=6, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        http_reachable = True
        details["HTTP Status"] = str(r.status_code)
        details["Final URL"] = r.url
        details["Redirect Count"] = str(len(r.history))
        if r.headers.get("Server"):
            details["Server"] = r.headers.get("Server")
        if r.headers.get("Content-Type"):
            details["Content Type"] = r.headers.get("Content-Type")
        headers_lower = {k.lower(): v for k, v in r.headers.items()}
        print(f"[URL HTTP] Status={r.status_code} | Final URL={r.url}", flush=True)
    except Exception:
        print("[URL HTTP] Request failed or timed out", flush=True)

    hsts = "Present" if "strict-transport-security" in headers_lower else "Missing"
    csp = "Present" if "content-security-policy" in headers_lower else "Missing"
    xfo = "Present" if "x-frame-options" in headers_lower else "Missing"
    xcto = "Present" if "x-content-type-options" in headers_lower else "Missing"

    details["Strict-Transport-Security"] = hsts
    details["Content-Security-Policy"] = csp
    details["X-Frame-Options"] = xfo
    details["X-Content-Type-Options"] = xcto

    indicators = []
    risk_score = 0

    if _is_ip(host):
        indicators.append("URL uses direct IP address instead of domain name")
        risk_score += 35

    if "@" in url:
        indicators.append("URL contains '@' symbol (possible host confusion)")
        risk_score += 30

    if parsed.scheme != "https":
        indicators.append("Connection is not using HTTPS")
        risk_score += 25
    elif parsed.scheme == "https" and not ssl_info.get("issuer"):
        indicators.append("SSL certificate could not be verified")
        risk_score += 25

    if tld in RISKY_TLDS:
        indicators.append(f"High-risk or commonly abused TLD (.{tld})")
        risk_score += 25

    if host in SHORTENER_DOMAINS:
        indicators.append(f"URL shortener domain detected ({host})")
        risk_score += 20

    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in path_and_query or kw in host]
    if matched_kw:
        indicators.append(f"Suspicious keywords in URL: {', '.join(matched_kw[:4])}")
        risk_score += min(30, 15 * len(matched_kw))

    if "-" in host and host.count("-") >= 2:
        indicators.append("Multiple hyphens in domain name (common in lookalike domains)")
        risk_score += 20

    if len(parts) >= 4:
        indicators.append("Excessive subdomains in URL")
        risk_score += 15

    if len(url) > 75:
        indicators.append("Unusually long URL")
        risk_score += 10

    if not http_reachable and "IP Address" not in details:
        indicators.append("Domain does not resolve or respond (possible inactive/fake domain)")
        risk_score += 20

    if hsts == "Missing":
        indicators.append("HSTS header missing")
        risk_score += 5
    if csp == "Missing":
        indicators.append("CSP header missing")
        risk_score += 5

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        verdict = "Phishing"
    elif risk_score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Low Risk"

    print(f"[URL RESULT] Score={risk_score}/100 | Verdict={verdict} | Indicators={len(indicators)}", flush=True)
    for item in indicators:
        print(f"  - {item}", flush=True)

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "details": details,
        "indicators": indicators,
    }


def scan_email(raw_email: str) -> dict:
    text = raw_email.strip()
    sender_match = re.search(r"^From:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    subject_match = re.search(r"^Subject:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    reply_match = re.search(r"^Reply-To:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    return_match = re.search(r"^Return-Path:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    msgid_match = re.search(r"^Message-ID:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    date_match = re.search(r"^Date:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)

    sender = sender_match.group(1).strip() if sender_match else "Not found"
    email_addr_match = re.search(r"[\w.+-]+@[\w.-]+\.\w+", sender)
    sender_domain = email_addr_match.group(0).split("@")[1].lower() if email_addr_match else "Not found"

    subject = subject_match.group(1).strip() if subject_match else "Not found"
    reply_to = reply_match.group(1).strip() if reply_match else "Not found"
    return_path = return_match.group(1).strip() if return_match else "Not found"
    message_id = msgid_match.group(1).strip() if msgid_match else "Not found"
    date_val = date_match.group(1).strip() if date_match else "Not found"

    links = re.findall(r"https?://[^\s<>\"')]+", text, re.IGNORECASE)

    print("[EMAIL SCAN] Starting email analysis...", flush=True)
    print(f"[EMAIL HEADERS] From={sender} | Domain={sender_domain} | Subject={subject}", flush=True)
    print(f"[EMAIL HEADERS] Reply-To={reply_to} | Return-Path={return_path} | Links={len(links)}", flush=True)

    details = {
        "sender": sender,
        "sender_domain": sender_domain,
        "subject": subject,
        "reply_to": reply_to,
        "return_path": return_path,
        "message_id": message_id,
        "links": str(links),
        "date": date_val,
    }

    indicators = []
    risk_score = 0
    lower_all = f"{subject}\n{text}".lower()

    phrase_hits = 0
    for phrase in SUSPICIOUS_EMAIL_PHRASES:
        if phrase in lower_all:
            phrase_hits += 1
            pts = 20 if phrase in HIGH_RISK_EMAIL_PHRASES else 15
            indicators.append(f"Suspicious wording: {phrase}")
            risk_score += pts

    print(f"[EMAIL PHRASES] Matched phrases={phrase_hits}", flush=True)

    for link in links:
        link_lower = link.lower()
        link_host = (urlparse(link_lower).hostname or "")
        link_tld = link_host.split(".")[-1] if "." in link_host else ""

        if link_lower.startswith("http://"):
            indicators.append(f"Non-HTTPS email link: {link}")
            risk_score += 20
        if link_tld in RISKY_TLDS:
            indicators.append(f"High-risk TLD in email link: {link}")
            risk_score += 25
        if link_host in SHORTENER_DOMAINS:
            indicators.append(f"Shortened URL in email: {link}")
            risk_score += 20
        if sender_domain != "Not found" and link_host and sender_domain not in link_host and link_host not in sender_domain:
            indicators.append(f"Link domain ({link_host}) does not match sender domain ({sender_domain})")
            risk_score += 15

    if reply_to != "Not found" and sender_domain != "Not found" and sender_domain not in reply_to.lower():
        indicators.append("Reply-To domain differs from Sender domain")
        risk_score += 30

    if return_path != "Not found" and sender_domain != "Not found" and sender_domain not in return_path.lower():
        indicators.append("Return-Path domain differs from Sender domain")
        risk_score += 25

    if phrase_hits >= 2 and links:
        indicators.append("Combination of urgent/credential lures and external links")
        risk_score += 15

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        verdict = "Phishing"
    elif risk_score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Low Risk"

    print(f"[EMAIL RESULT] Score={risk_score}/100 | Verdict={verdict} | Indicators={len(indicators)}", flush=True)
    for item in indicators:
        print(f"  - {item}", flush=True)

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "details": details,
        "indicators": indicators,
    }
    
   
