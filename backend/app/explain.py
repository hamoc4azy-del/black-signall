"""Plain-language explanations of scan findings.

This is the free, deterministic, built-in explainer only -- there is no paid AI model
call here. Every response is generated locally from the scanner's own catalog text, so
running this never costs anything."""
from scanner.catalog import OWASP

def builtin(f):
    return (f"{f['name']}. {f['why']} Possible impact: {f['impact']} "
            f"OWASP category {f['owasp']} ({OWASP[f['owasp']]}). "
            + ("This was directly observed." if f["confidence"] == "confirmed"
               else "This is a potential risk that needs manual confirmation."))

def explain(f):
    return {"source": "built-in", "text": builtin(f)}

def _builtin_report(result):
    s = result["summary"]
    top = next((f for f in result["findings"] if f["confidence"] == "confirmed"), None) or (result["findings"][0] if result["findings"] else None)
    lead = f" Top priority: {top['name']} ({top['severity']})." if top else " No issues were found."
    return (f"Overall security score: {s['score']}/100 -- {s['counts'].get('Critical', 0)} critical, "
            f"{s['counts'].get('High', 0)} high, {s['counts'].get('Medium', 0)} medium severity findings."
            + lead)

def explain_report(result):
    return {"source": "built-in", "text": _builtin_report(result)}

def chat(f, history, question):
    """A short canned reply to one question about a finding, built only from the catalog's
    own text -- no model call, so this never costs anything. `history`/`question` are kept
    in the signature for API compatibility but otherwise unused by the built-in explainer."""
    return {"source": "built-in", "text": "Live AI chat isn't enabled on this deployment. " + builtin(f)}
