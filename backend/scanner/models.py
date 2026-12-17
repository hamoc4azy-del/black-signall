from dataclasses import dataclass, asdict
from .catalog import CATALOG

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]

@dataclass
class Finding:
    id: str; module: str; name: str; severity: str; confidence: str; owasp: str
    evidence: str; impact: str; why: str; steps: list; example: str; verification: str
    def to_dict(self): return asdict(self)

def clean(text, limit=600):
    """Remote text is untrusted: drop control characters and bound the length."""
    return "".join(c if c.isprintable() else " " for c in str(text))[:limit]

def finding(key, module, evidence, severity=None, confidence=None, name=None) -> Finding:
    """A finding cannot be created without evidence."""
    if not evidence or not evidence.strip():
        raise ValueError(f"finding {key} has no evidence")
    c = CATALOG[key]
    return Finding(key, module, name or c["name"], severity or c["severity"], confidence or c.get("confidence", "confirmed"),
                   c["owasp"], clean(evidence), c["impact"], c["why"], c["steps"], c["example"], c["verification"])
