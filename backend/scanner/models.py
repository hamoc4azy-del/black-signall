from dataclasses import dataclass, asdict, field
from .catalog import CATALOG, FIXES

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]

@dataclass
class Finding:
    id: str; module: str; name: str; severity: str; confidence: str; owasp: str
    evidence: str; impact: str; why: str; steps: list; example: str; verification: str
    fixes: dict = field(default_factory=dict)  # platform name -> ready-to-paste snippet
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
                   c["owasp"], clean(evidence), c["impact"], c["why"], c["steps"], c["example"], c["verification"],
                   dict(FIXES.get(key, {})))

_SEVERITY_WEIGHT = {"Critical": 40, "High": 20, "Medium": 8, "Low": 3, "Informational": 0}
# OWASP categories that, in practice, most often chain directly into real compromise
# rather than just weakening defense-in-depth.
_HIGH_CHAIN_OWASP = {"A01", "A02", "A05", "A07"}

def priority_score(f) -> int:
    """A rough 'fix this first' ranking: how severe, how sure we are, and how often
    this class of issue is a direct stepping stone to account or server takeover."""
    score = _SEVERITY_WEIGHT.get(f.severity, 0) * 2
    score += 15 if f.confidence == "confirmed" else 0
    if any(f.owasp.startswith(p) for p in _HIGH_CHAIN_OWASP):
        score += 10
    return score

def diff_key(f) -> str:
    """Identity used to match the 'same' finding across two scans of the same host."""
    evidence = f["evidence"] if isinstance(f, dict) else f.evidence
    fid = f["id"] if isinstance(f, dict) else f.id
    return f"{fid}:{evidence}"
