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

def _call(cfg, payload):
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", method="POST",
        data=json.dumps(payload).encode(),
        headers={"content-type": "application/json", "x-api-key": cfg.anthropic_key, "anthropic-version": "2023-06-01"})
    # URL is a fixed https constant above, so no file: or custom scheme is possible.
    with urllib.request.urlopen(req, timeout=30) as r:  # nosec B310
        data = json.load(r)
    return "".join(b.get("text", "") for b in data["content"]).strip()

def explain(f, cfg):
    if not cfg.anthropic_key:
        return {"source": "built-in", "text": builtin(f)}
    c = CATALOG[f["id"]]
    prompt = (f"Explain the web security finding '{c['name']}' to a site owner who is not a security expert, "
              f"in under 150 words, plain text. Background: {c['why']} {c['impact']}")
    try:
        text = _call(cfg, {"model": cfg.ai_model, "max_tokens": 400, "messages": [{"role": "user", "content": prompt}]})
        if text:
            return {"source": "ai", "text": text}
    except Exception:
        pass
    return {"source": "built-in", "text": builtin(f)}

MAX_CHAT_TURNS = 10

def chat(f, cfg, history, question):
    """A short back-and-forth about one finding. Only the catalog's generic
    description of the issue type is ever auto-included in the prompt -- never
    the scan's evidence, the scanned host, or any other finding. Anything about
    the user's own site only reaches the model if the user types it themselves
    in `question` or an earlier turn of `history`, exactly like a normal chat."""
    if not cfg.anthropic_key:
        return {"source": "built-in", "text": "Live chat isn't configured for this deployment. " + builtin(f)}
    c = CATALOG[f["id"]]
    system = (f"You are a plain-language security assistant. The user is a non-expert site owner asking about one "
              f"specific finding from an automated scan: '{c['name']}' (OWASP {f['owasp']}: {OWASP[f['owasp']]}). "
              f"Background: {c['why']} {c['impact']} Standard remediation: {'; '.join(c['steps'])} "
              f"You were deliberately not shown the scanned site's hostname, evidence, or any other page content -- "
              f"only this general description of the issue type -- so never claim to know specifics about their "
              f"site beyond what they tell you in this conversation. Keep replies under 200 words, plain text.")
    messages = [{"role": "user" if m.get("role") == "user" else "assistant", "content": str(m.get("text", ""))[:2000]}
                for m in (history or [])[-MAX_CHAT_TURNS:]]
    messages.append({"role": "user", "content": question[:2000]})
    try:
        text = _call(cfg, {"model": cfg.ai_model, "max_tokens": 500, "system": system, "messages": messages})
        if text:
            return {"source": "ai", "text": text}
    except Exception:
        pass
    return {"source": "built-in", "text": "The AI chat is temporarily unavailable. " + builtin(f)}
