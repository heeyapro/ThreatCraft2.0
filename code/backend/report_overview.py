"""Shared HTML and print layout for ThreatCraft reports."""

import json
import re
from datetime import datetime
from html import escape


REPORT_OVERVIEW_STYLE = """<style id="threatcraft-report-overview" data-report-layout="centered-assessment">
.container > .report-masthead {
    margin-bottom: 38px;
    padding-bottom: 24px;
    border-bottom: 1px solid #aeb4bb;
    text-align: center;
    break-inside: avoid;
}
.report-masthead .report-date {
    display: block;
    margin: 0 0 16px;
    color: #626971;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    text-align: right;
}
.report-masthead h1 {
    margin: 0 0 8px;
    padding: 0;
    border: 0;
    letter-spacing: -.025em;
}
.report-masthead .note { margin: 0; }
.report-overview { break-inside: avoid; page-break-inside: avoid; }
.container > .section { margin-top: 34px; }
.report-overview > h2.report-heading,
.container > .section > h2.report-heading,
.container > .section > .report-subheading {
    border-left: 0;
    padding-left: 0;
}
.report-heading .section-number {
    display: inline-block;
    box-sizing: border-box;
    min-width: 1.85em;
    margin-right: .6em;
    padding: .1em .32em;
    border: 1px solid #c4c9cf;
    border-radius: 3px;
    background: #f0f2f4;
    color: #252a30;
    font-size: .68em;
    font-variant-numeric: tabular-nums;
    line-height: 1.5;
    text-align: center;
    vertical-align: .12em;
}
.report-overview > h2 { margin: 0 0 10px; }
.container > .section > .report-subheading { margin-top: 16px; }
.container > .section > h2 + .card { margin: 8px 0; }

.report-overview > .assessment-sheet {
    width: 100%;
    margin: 0;
    border: 1px solid #c9cdd2;
    border-top: 1.5px solid #bfc5cc;
    border-bottom: 1.5px solid #bfc5cc;
    border-radius: 6px;
    border-collapse: separate;
    border-spacing: 0;
    table-layout: fixed;
    background: #fff;
    font-size: 14px;
    line-height: 1.5;
}
.assessment-sheet col.assessment-label { width: 14%; }
.report-overview > .assessment-sheet :is(th, td) {
    border: 0;
    padding: 9px 10px;
    font-size: inherit;
    line-height: inherit;
    text-align: center;
    vertical-align: middle;
    overflow-wrap: anywhere;
}
.report-overview > .assessment-sheet th {
    background: #edf0f3;
    color: #252a30;
}
.assessment-sheet > tbody:first-of-type th { border-radius: 5px 0 0; }
.assessment-sheet > tbody:last-of-type th { border-radius: 0 0 0 5px; }
.report-overview > .assessment-sheet td { border-left: 1px solid #d9dde1; }
.report-overview > .assessment-sheet tr + tr td {
    border-top: 1px solid #d9dde1;
}
.report-overview > .assessment-sheet tbody + tbody tr:first-child > * {
    border-top: 1.5px solid #bfc5cc;
}
.container > .section > table {
    margin-top: 8px;
    border-top: 3px solid #202428;
    background: #fff;
}
.container > .section > table :is(th, td) {
    border: 1px solid #d5d9de;
    padding: 9px 10px;
    font-size: 14px;
    line-height: 1.5;
}
.container > .section > table th { background: #edf0f3; }
.container > .section > table td { background: #fff; }

@media screen and (max-width: 700px) {
    .assessment-sheet col.assessment-label { width: 22%; }
    .report-overview > .assessment-sheet :is(th, td) { padding: 6px 4px; }
    .container > .section > table :is(th, td) { padding: 7px 6px; font-size: 13px; }
}
@media print {
    .container > .report-masthead { margin-bottom: 22px; padding-bottom: 14px; }
    .report-masthead .report-date { font-size: 8pt; margin-bottom: 9px; }
    .container > .section { margin-top: 20px; }
    .report-masthead h1 { margin-bottom: 5px; }
    .report-overview > h2 { margin-bottom: 6px; }
    .report-overview > .assessment-sheet { font-size: 9pt; }
    .assessment-sheet col.assessment-label { width: 18%; }
    .report-overview > .assessment-sheet :is(th, td) { padding: 5px 6px; }
    .container > .section > table :is(th, td) {
        padding: 5px 6px;
        font-size: 9pt;
        line-height: 1.4;
    }
    .container > .section > table :is(th, td):first-child { padding-inline: 4px; }
    .container > .section > h2 + .card {
        break-after: avoid;
        page-break-after: avoid;
    }
}
</style>"""


def _overview_markup(values):
    target, mode, boundary, asset, threat_count, safety, financial, operational, privacy, maximum, score = values
    def cell(label, value, columns=1):
        colspan = f' colspan="{columns}"' if columns > 1 else ""
        return f"<td{colspan}><strong>{label}:</strong> {value}</td>"

    extra_asset = f'<tr>{cell("Asset", asset, 4)}</tr>' if asset != target else ""
    scope_rows = 3 if extra_asset else 2
    return f"""
    <section class="report-overview" aria-labelledby="assessment-overview">
        <h2 id="assessment-overview">1. Assessment Target Information</h2>
        <table class="assessment-sheet" aria-labelledby="assessment-overview">
            <colgroup><col class="assessment-label"><col span="4"></colgroup>
            <tbody>
                <tr>
                    <th scope="rowgroup" rowspan="{scope_rows}">Asset and Scope</th>
                    {cell("Target Asset", target, 2)}{cell("Attack Mode", mode, 2)}
                </tr>
                <tr>{cell("Boundary", boundary, 2)}{cell("Relevant Threat Count", threat_count, 2)}</tr>
                {extra_asset}
            </tbody>
            <tbody>
                <tr>
                    <th scope="rowgroup" rowspan="2">Impact Rating</th>
                    {cell("Maximum Impact", maximum, 2)}{cell("Impact Score", score, 2)}
                </tr>
                <tr>{cell("Safety", safety)}{cell("Financial", financial)}{cell("Operational", operational)}{cell("Privacy", privacy)}</tr>
            </tbody>
        </table>
    </section>
"""


def render_report_overview(target, mode, boundary, threat_count, impact, maximum):
    values = (
        target, mode, boundary, target, threat_count, impact.get("safety"),
        impact.get("financial"), impact.get("operational"), impact.get("privacy"),
        maximum, impact.get("score"),
    )
    return _overview_markup(escape(str(value)) if value is not None else "-" for value in values)


_LEGACY_BADGE = re.compile(
    r'(<h1>Threat Analysis and Risk Assessment Report)\s*'
    r'<span\b[^>]*>Included AI analysis</span>\s*(</h1>)',
    re.IGNORECASE,
)
_LEGACY_OVERVIEW = re.compile(
    r'<div class="section">\s*<h2>1\. Item Definition</h2>\s*<div class="grid">\s*'
    r'<div class="metric"><b>Target Asset</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Attack Vector Mode</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Boundary</b>([^<]*)</div>\s*</div>\s*</div>\s*'
    r'<div class="section">\s*<h2>2\. Asset Identification</h2>\s*<div class="card">\s*'
    r'<p><b>Asset:</b> ([^<]*)</p>\s*'
    r'<p><b>Relevant Threat Count:</b> ([^<]*)</p>\s*</div>\s*</div>\s*'
    r'<div class="section">\s*<h2>3\. Impact Rating</h2>\s*<div class="grid impact-grid">\s*'
    r'<div class="metric"><b>Safety</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Financial</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Operational</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Privacy</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Maximum Impact</b>([^<]*)</div>\s*'
    r'<div class="metric"><b>Impact Score</b>([^<]*)</div>\s*</div>\s*</div>'
)


_PREVIOUS_OVERVIEW = re.compile(
    r'<div class="report-overview">\s*<section>\s*<h2>1\. Item Definition</h2>'
    r'[\s\S]*?</section>\s*</div>'
)
_FORMATTED_OVERVIEW = re.compile(r'<section class="report-overview"[^>]*>[\s\S]*?</section>')
_OVERVIEW_STYLE_TAG = re.compile(r'<style id="threatcraft-report-overview"[^>]*>[\s\S]*?</style>')
_PREVIOUS_VALUES = re.compile(r'<dt>([^<]+)</dt>\s*<dd>([^<]*)</dd>')
_REPORT_HEADER = re.compile(
    r'(?:<header class="report-masthead">\s*<time class="report-date"[^>]*>[^<]*</time>\s*)?'
    r'(<h1>Threat Analysis and Risk Assessment Report\s*</h1>)\s*'
    r'(?:<p class="report-date" id="report-generated-date">Generated on '
    r'<time datetime="[^"]+">[^<]*</time></p>\s*)?'
    r'(<p class="note">[^<]*</p>)(?:\s*</header>)?'
)
_SECTION_HEADINGS = (
    ("4. Damage Scenario Identification", "2. Damage Scenario Identification"),
    ("5. Threat Scenario Identification", "3. Threat Scenario Identification"),
    ("6. Attack Path Analysis", "4. Attack Path Analysis"),
    ("7. Attack Feasibility Rating", "5. Attack Feasibility Rating"),
)
_PATH_SUBHEADINGS = re.compile(r'<h3[^>]*>6-([AB])\. ')
_NUMBERED_HEADING = re.compile(r'<h2( id="assessment-overview")?>([1-5])\. ([^<]+)</h2>')
_CURRENT_LAYOUT = 'data-report-layout="centered-assessment"'


def format_report(html, generated_at=None):
    """Apply the shared HTML and print presentation after table enrichment."""
    html = _LEGACY_BADGE.sub(r'\1\2', html, count=1)
    if _CURRENT_LAYOUT in html or not _REPORT_HEADER.search(html):
        return html

    previous = _PREVIOUS_OVERVIEW.search(html) or _FORMATTED_OVERVIEW.search(html)
    if '<table class="assessment-sheet"' not in html:
        # The source report already escaped these values for HTML.
        if previous:
            values = {label.rstrip(":"): value for label, value in _PREVIOUS_VALUES.findall(previous[0])}
            values.setdefault("Attack Vector Mode", values.get("Attack Mode"))
            fields = ("Target Asset", "Attack Vector Mode", "Boundary", "Asset", "Relevant Threat Count",
                      "Safety", "Financial", "Operational", "Privacy", "Maximum Impact", "Impact Score")
            values.setdefault("Asset", values.get("Target Asset"))
            if any(values.get(field) is None for field in fields):
                return html
            overview = _overview_markup(tuple(values[field] for field in fields))
            html = html[:previous.start()] + overview + html[previous.end():]
        else:
            html, updated = _LEGACY_OVERVIEW.subn(lambda match: _overview_markup(match.groups()), html, count=1)
            if not updated:
                return html

    for old, new in _SECTION_HEADINGS:
        html = html.replace(f"<h2>{old}", f"<h2>{new}", 1)
    html = _PATH_SUBHEADINGS.sub(r'<h3 class="report-subheading">4-\1. ', html)

    def numbered_heading(match):
        identifier, number, label = match.groups()
        return (f'<h2 class="report-heading"{identifier or ""}>'
                f'<span class="section-number">{number}</span> {label}</h2>')

    def masthead(match):
        title, introduction = match.groups()
        timestamp = generated_at or datetime.now().astimezone()
        iso_time = timestamp.isoformat(timespec="seconds")
        visible_time = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        return (f'<header class="report-masthead"><time class="report-date" id="report-generated-date" '
                f'datetime="{iso_time}" aria-label="Generated on {visible_time}">{visible_time}</time>'
                f'{title}{introduction}</header>')

    html = _NUMBERED_HEADING.sub(numbered_heading, html)
    html = _REPORT_HEADER.sub(masthead, html, count=1)
    html = _OVERVIEW_STYLE_TAG.sub('', html, count=1)
    viewport = ""
    if not re.search(r'<meta[^>]+name=["\']viewport["\']', html, re.IGNORECASE):
        viewport = '<meta name="viewport" content="width=device-width, initial-scale=1">'
    return re.sub(r'</head\s*>', lambda match: REPORT_OVERVIEW_STYLE + viewport + match[0],
                  html, count=1, flags=re.IGNORECASE)


def format_saved_report(path):
    """Use the saved completion time when opening an earlier HTML report."""
    html = path.read_text(encoding="utf-8-sig")
    if _CURRENT_LAYOUT in html:
        return html

    try:
        snapshot = json.loads(path.with_name("analysis_result.json").read_text(encoding="utf-8-sig"))
        if isinstance(snapshot, dict):
            saved_at = snapshot.get("saved_at")
            if isinstance(saved_at, str):
                return format_report(html, datetime.fromisoformat(saved_at))
    except (OSError, ValueError):
        pass

    try:
        run_stamp = path.parent.name.rsplit("_", 1)[0] if path.parent.name.count("_") > 1 else path.parent.name
        generated_at = datetime.strptime(run_stamp, "%Y-%m-%d_%H-%M-%S")
    except ValueError:
        generated_at = datetime.fromtimestamp(path.stat().st_mtime).astimezone()
    return format_report(html, generated_at)
