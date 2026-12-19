import io
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, Preformatted
from scanner.catalog import OWASP
from scanner.models import SEVERITIES

def _t(s):  # all scan data is untrusted: escape reportlab markup
    return escape("".join(c if c.isprintable() or c == "\n" else " " for c in str(s))).replace("\n", "<br/>")

def build_pdf(scan):
    buf, st, res = io.BytesIO(), getSampleStyleSheet(), scan["result"]
    red = colors.HexColor("#C1121F")
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"BLACK SIGNAL report - {scan['host']}")
    P = lambda s, k="BodyText": Paragraph(_t(s), st[k])
    story = [P("BLACK SIGNAL | VULN SCOPE", "Title"), P("Security assessment report", "Heading2"),
             P(f"Target: {scan['host']}"), P(f"Scan started: {scan['created_at']}"),
             P(f"Score: {res['summary']['score']}/100 (heuristic). Confirmed findings: {res['summary']['confirmed']}. Potential risks: {res['summary']['potential']}."),
             Spacer(1, 8),
             Table([["Severity", "Count"]] + [[s, res["summary"]["counts"][s]] for s in SEVERITIES],
                   style=[("BACKGROUND", (0, 0), (-1, 0), red), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.5, colors.grey)]),
             P("Scope and limits", "Heading2"),
             P("Passive, non-destructive checks of one host's home page and a few fixed paths. It does not log in, crawl, or attempt exploitation, so a clean report does not mean the site is secure.")]
    for n in res["notes"]: story.append(P(f"Note: {n}"))
    if res.get("resolved"):
        story.append(P("Resolved since the previous scan", "Heading2"))
        for f in res["resolved"]:
            story.append(P(f"\u2713 {f['name']} (was {f['severity']})"))
    for i, f in enumerate(res["findings"], 1):
        since = {"new": " | New since last scan", "persisting": " | Still present since last scan"}.get(f.get("status"), "")
        story += [P(f"{i}. [{f['severity']}] {f['name']}", "Heading2"),
                  P(f"Status: {'Confirmed' if f['confidence'] == 'confirmed' else 'Potential risk - verify manually'} | OWASP {f['owasp']}:2025 {OWASP[f['owasp']]}{since}")]
        for label, key in (("Evidence", "evidence"), ("Potential impact", "impact"), ("Why it matters", "why")):
            story += [P(label, "Heading4"), P(f[key])]
        story += [P("Remediation", "Heading4")] + [P(f"{n}. {s}") for n, s in enumerate(f["steps"], 1)]
        story += [P("Secure example", "Heading4"), Preformatted(f["example"], st["Code"], maxLineLength=80),
                  P("How to verify", "Heading4"), P(f["verification"])]
    doc.build(story)
    return buf.getvalue()
