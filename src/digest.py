"""Build and email a daily security digest: new CVEs (NVD), CISA KEV additions, and news feeds."""

from __future__ import annotations

import argparse
import html
import os
import smtplib
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

import feedparser
import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "security-feed-digest/1.0"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, "UNSCORED": 5}
SEVERITY_COLOR = {
    "CRITICAL": "#7a0019", "HIGH": "#c2410c", "MEDIUM": "#a16207",
    "LOW": "#15803d", "NONE": "#6b7280", "UNSCORED": "#6b7280",
}


@dataclass
class Cve:
    id: str
    published: str
    description: str
    score: float | None
    severity: str
    vector: str = ""
    references: list[str] = field(default_factory=list)


@dataclass
class Digest:
    since: datetime
    until: datetime
    cves: list[Cve] = field(default_factory=list)
    kev: list[dict] = field(default_factory=list)
    news: dict[str, list[dict]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- fetchers

def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


def _pick_metric(metrics: dict) -> tuple[float | None, str, str]:
    """Return (score, severity, vector) preferring CVSS v4 > v3.1 > v3.0 > v2, primary source first."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: m.get("type") != "Primary")
        m = entries[0]
        data = m.get("cvssData", {})
        severity = (data.get("baseSeverity") or m.get("baseSeverity") or "UNSCORED").upper()
        return data.get("baseScore"), severity, data.get("vectorString", "")
    return None, "UNSCORED", ""


def fetch_cves(since: datetime, until: datetime, api_key: str | None) -> list[Cve]:
    s = _session()
    if api_key:
        s.headers["apiKey"] = api_key
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    params = {
        "pubStartDate": since.strftime(fmt),
        "pubEndDate": until.strftime(fmt),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    out: list[Cve] = []
    while True:
        for attempt in range(5):
            r = s.get(NVD_URL, params=params, timeout=60)
            if r.status_code in (403, 429, 503):  # NVD rate limiting / flakiness
                time.sleep(6 * (attempt + 1))
                continue
            r.raise_for_status()
            break
        else:
            r.raise_for_status()
        data = r.json()
        for item in data.get("vulnerabilities", []):
            c = item["cve"]
            if c.get("vulnStatus") == "Rejected":
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            score, severity, vector = _pick_metric(c.get("metrics", {}))
            refs = [ref["url"] for ref in c.get("references", [])][:3]
            out.append(Cve(c["id"], c.get("published", ""), desc, score, severity, vector, refs))
        params["startIndex"] += data.get("resultsPerPage", 0)
        if params["startIndex"] >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            break
        time.sleep(0.6 if api_key else 6)  # stay within NVD public rate limits
    out.sort(key=lambda c: (SEVERITY_ORDER.get(c.severity, 9), -(c.score or 0), c.id))
    return out


def fetch_kev(since: datetime) -> list[dict]:
    r = _session().get(KEV_URL, timeout=60)
    r.raise_for_status()
    cutoff = since.date()
    vulns = [v for v in r.json().get("vulnerabilities", [])
             if datetime.strptime(v["dateAdded"], "%Y-%m-%d").date() >= cutoff]
    return sorted(vulns, key=lambda v: v["dateAdded"], reverse=True)


def fetch_feed(url: str, since: datetime) -> list[dict]:
    r = _session().get(url, timeout=30)
    r.raise_for_status()
    parsed = feedparser.parse(r.content)
    items = []
    for e in parsed.entries:
        ts = e.get("published_parsed") or e.get("updated_parsed")
        if not ts:
            continue
        when = datetime(*ts[:6], tzinfo=timezone.utc)
        if when < since:
            continue
        items.append({"title": e.get("title", "(untitled)"), "link": e.get("link", ""), "when": when})
    return sorted(items, key=lambda i: i["when"], reverse=True)


def build_digest(config: dict, lookback_hours: int) -> Digest:
    until = datetime.now(timezone.utc).replace(microsecond=0)
    since = until - timedelta(hours=lookback_hours)
    d = Digest(since=since, until=until)

    try:
        d.cves = fetch_cves(since, until, os.environ.get("NVD_API_KEY") or None)
    except Exception as exc:  # noqa: BLE001 - report every source failure in the email
        d.errors.append(f"NVD CVE feed: {exc}")
    try:
        d.kev = fetch_kev(since)
    except Exception as exc:  # noqa: BLE001
        d.errors.append(f"CISA KEV: {exc}")
    for feed in config.get("feeds", []):
        try:
            items = fetch_feed(feed["url"], since)
            if items:
                d.news[feed["name"]] = items
        except Exception as exc:  # noqa: BLE001
            d.errors.append(f"{feed['name']}: {exc}")
    return d


# --------------------------------------------------------------------------- rendering

def _e(s: str) -> str:
    return html.escape(s or "", quote=True)


def _badge(cve: Cve) -> str:
    label = f"{cve.severity} {cve.score}" if cve.score is not None else cve.severity
    color = SEVERITY_COLOR.get(cve.severity, "#6b7280")
    return (f'<span style="background:{color};color:#fff;border-radius:3px;'
            f'padding:1px 6px;font-size:11px;font-weight:600">{_e(label)}</span>')


def render_html(d: Digest, cve_cfg: dict) -> str:
    threshold = float(cve_cfg.get("detail_min_cvss", 7.0))
    hide_below = bool(cve_cfg.get("hide_below_threshold", False))
    detailed = [c for c in d.cves if c.score is not None and c.score >= threshold]
    compact = [c for c in d.cves if c not in detailed]
    counts: dict[str, int] = {}
    for c in d.cves:
        counts[c.severity] = counts.get(c.severity, 0) + 1
    count_str = ", ".join(f"{counts[k]} {k.lower()}" for k in SEVERITY_ORDER if k in counts) or "none"
    news_total = sum(len(v) for v in d.news.values())

    p: list[str] = []
    p.append('<div style="font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;'
             'max-width:820px;margin:auto;color:#111;line-height:1.45">')
    p.append(f'<h1 style="font-size:22px;margin-bottom:4px">Security Digest — {d.until:%a %b %d, %Y}</h1>')
    p.append(f'<p style="color:#555;margin-top:0">Window: {d.since:%Y-%m-%d %H:%M} → {d.until:%Y-%m-%d %H:%M} UTC<br>'
             f'<b>{len(d.kev)}</b> new known-exploited (KEV) · <b>{len(d.cves)}</b> new CVEs ({count_str}) · '
             f'<b>{news_total}</b> news items</p>')

    if d.errors:
        p.append('<div style="background:#fef3c7;border-left:4px solid #d97706;padding:8px 12px;margin:12px 0">'
                 '<b>Some sources failed:</b><ul style="margin:4px 0">')
        p += [f"<li>{_e(err)}</li>" for err in d.errors]
        p.append("</ul></div>")

    # KEV
    p.append('<h2 style="font-size:18px;border-bottom:2px solid #7a0019;padding-bottom:4px">'
             'CISA Known Exploited Vulnerabilities — new additions</h2>')
    if not d.kev:
        p.append('<p style="color:#555">No new KEV entries.</p>')
    for v in d.kev:
        ransom = " · <b style='color:#7a0019'>Ransomware use: Known</b>" \
            if v.get("knownRansomwareCampaignUse") == "Known" else ""
        p.append(
            f'<div style="margin:10px 0"><a href="https://nvd.nist.gov/vuln/detail/{_e(v["cveID"])}"><b>{_e(v["cveID"])}</b></a>'
            f' — {_e(v["vendorProject"])} {_e(v["product"])}: {_e(v["vulnerabilityName"])}<br>'
            f'<span style="font-size:13px">{_e(v["shortDescription"])}</span><br>'
            f'<span style="font-size:12px;color:#555">Added {_e(v["dateAdded"])} · Fed due date {_e(v["dueDate"])}{ransom}</span></div>')

    # CVEs
    p.append('<h2 style="font-size:18px;border-bottom:2px solid #c2410c;padding-bottom:4px">'
             f'New CVEs — CVSS ≥ {threshold:g}</h2>')
    if not detailed:
        p.append('<p style="color:#555">None in this window.</p>')
    for c in detailed:
        p.append(
            f'<div style="margin:10px 0">{_badge(c)} <a href="https://nvd.nist.gov/vuln/detail/{_e(c.id)}"><b>{_e(c.id)}</b></a><br>'
            f'<span style="font-size:13px">{_e(c.description)}</span>'
            + (f'<br><span style="font-size:11px;color:#777">{_e(c.vector)}</span>' if c.vector else "")
            + "</div>")

    if compact and not hide_below:
        p.append(f'<h3 style="font-size:15px;margin-top:20px">Other new CVEs (below {threshold:g} or not yet scored) — {len(compact)}</h3>')
        p.append('<table style="border-collapse:collapse;font-size:12px;width:100%">')
        for c in compact:
            desc = c.description if len(c.description) <= 180 else c.description[:177] + "…"
            p.append(
                f'<tr style="border-top:1px solid #eee"><td style="padding:3px 6px;white-space:nowrap;vertical-align:top">'
                f'<a href="https://nvd.nist.gov/vuln/detail/{_e(c.id)}">{_e(c.id)}</a></td>'
                f'<td style="padding:3px 6px;white-space:nowrap;vertical-align:top">{_badge(c)}</td>'
                f'<td style="padding:3px 6px">{_e(desc)}</td></tr>')
        p.append("</table>")

    # News
    p.append('<h2 style="font-size:18px;border-bottom:2px solid #1d4ed8;padding-bottom:4px">Security News</h2>')
    if not d.news:
        p.append('<p style="color:#555">No new articles.</p>')
    for source, items in d.news.items():
        p.append(f'<h3 style="font-size:15px;margin-bottom:4px">{_e(source)}</h3><ul style="margin-top:0">')
        p += [f'<li><a href="{_e(i["link"])}">{_e(i["title"])}</a> '
              f'<span style="color:#777;font-size:12px">{i["when"]:%b %d %H:%M} UTC</span></li>' for i in items]
        p.append("</ul>")

    p.append('<p style="color:#888;font-size:11px;margin-top:30px">Sources: NVD CVE API 2.0, CISA KEV catalog, '
             'and the RSS feeds listed in feeds.yaml. This product uses the NVD API but is not endorsed or '
             'certified by the NVD.</p></div>')
    return "\n".join(p)


def render_text(d: Digest) -> str:
    lines = [f"Security Digest — {d.until:%Y-%m-%d}", ""]
    lines.append(f"New KEV entries: {len(d.kev)}")
    lines += [f"  {v['cveID']} {v['vendorProject']} {v['product']}: {v['vulnerabilityName']}" for v in d.kev]
    lines.append(f"\nNew CVEs: {len(d.cves)}")
    lines += [f"  {c.id} [{c.severity} {c.score if c.score is not None else ''}]".rstrip() for c in d.cves[:50]]
    lines.append("\nNews:")
    for src, items in d.news.items():
        lines += [f"  [{src}] {i['title']} — {i['link']}" for i in items]
    lines.append("\nView this email in HTML for full details.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- email

def send_email(subject: str, html_body: str, text_body: str) -> None:
    host = os.environ["SMTP_HOST"]
    port = int(os.environ.get("SMTP_PORT") or "587")  # unset secrets arrive as ""
    user = os.environ["SMTP_USERNAME"]
    password = os.environ["SMTP_PASSWORD"]
    sender = os.environ.get("SMTP_FROM") or user
    # Comma, semicolon, or newline separated list. Sent as BCC so recipients don't see each other.
    raw = os.environ["RECIPIENTS"].replace(";", ",").replace("\n", ",")
    recipients = [r.strip() for r in raw.split(",") if r.strip()]
    if not recipients:
        raise SystemExit("RECIPIENTS is empty")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = sender
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=60)
    else:
        server = smtplib.SMTP(host, port, timeout=60)
        server.starttls()
    with server:
        server.login(user, password)
        server.send_message(msg, from_addr=sender, to_addrs=recipients)
    print(f"Sent digest to {len(recipients)} recipient(s).")


# --------------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=str(ROOT / "feeds.yaml"))
    ap.add_argument("--dry-run", action="store_true", help="write digest.html instead of emailing")
    ap.add_argument("--out", default="digest.html")
    ap.add_argument("--hours", type=int, help="override lookback window")
    args = ap.parse_args()

    config = yaml.safe_load(Path(args.config).read_text())
    cve_cfg = config.get("cve", {})
    hours = args.hours or int(cve_cfg.get("lookback_hours", 24))
    d = build_digest(config, hours)

    for err in d.errors:
        print(f"WARNING: {err}", file=sys.stderr)
    html_body = render_html(d, cve_cfg)
    text_body = render_text(d)
    crit = sum(1 for c in d.cves if c.severity == "CRITICAL")
    subject = (f"Security Digest {d.until:%Y-%m-%d}: {len(d.kev)} KEV, {len(d.cves)} CVEs"
               f" ({crit} critical), {sum(len(v) for v in d.news.values())} news")

    if args.dry_run:
        Path(args.out).write_text(html_body)
        print(subject)
        print(f"Wrote {args.out}")
        return 0
    send_email(subject, html_body, text_body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
