"""Plain-language explanations. Uses an AI model only if a server-side key is configured.
Only the check's generic name and catalog text are sent: never evidence, hosts or page content,
so scanned sites cannot inject instructions into the model."""
import json, urllib.request
from scanner.catalog import CATALOG, OWASP

def builtin(f):
    return (f"{f['name']}. {f['why']} Possible impact: {f['impact']} "
            f"OWASP category {f['owasp']} ({OWASP[f['owasp']]}). "
            + ("This was directly observed." if f["confidence"] == "confirmed"
               else "This is a potential risk that needs manual confirmation."))

def explain(f, cfg):
    if not cfg.anthropic_key:
        return {"source": "built-in", "text": builtin(f)}
    c = CATALOG[f["id"]]
    prompt = (f"Explain the web security finding '{c['name']}' to a site owner who is not a security expert, "
              f"in under 150 words, plain text. Background: {c['why']} {c['impact']}")
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", method="POST",
        data=json.dumps({"model": cfg.ai_model, "max_tokens": 400, "messages": [{"role": "user", "content": prompt}]}).encode(),
        headers={"content-type": "application/json", "x-api-key": cfg.anthropic_key, "anthropic-version": "2023-06-01"})
    try:
        # URL is a fixed https constant above, so no file: or custom scheme is possible.
        with urllib.request.urlopen(req, timeout=30) as r:  # nosec B310
            data = json.load(r)
        text = "".join(b.get("text", "") for b in data["content"]).strip()
        if text:
            return {"source": "ai", "text": text}
    except Exception:
        pass
    return {"source": "built-in", "text": builtin(f)}
