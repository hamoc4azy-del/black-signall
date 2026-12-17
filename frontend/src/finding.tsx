import React, { useState } from 'react';
import { api, type Finding } from './api';

export function FindingCard({ f, scanId, index }: { f: Finding; scanId: number; index: number }) {
  const [explanation, setExplanation] = useState<{ source: string; text: string } | null>(null);
  const [err, setErr] = useState('');
  return (
    <details className="finding">
      <summary>
        <span className={'badge sev-' + f.severity}>{f.severity}</span>
        <span className="title">{f.name}</span>
        <span className={'tag ' + f.confidence}>{f.confidence === 'confirmed' ? 'Confirmed' : 'Potential risk'}</span>
      </summary>
      <div className="body">
        <p className="muted">OWASP {f.owasp}:2025</p>
        <h4>Evidence</h4><pre>{f.evidence}</pre>
        <h4>Potential impact</h4><p>{f.impact}</p>
        <h4>Why it matters</h4><p>{f.why}</p>
        <h4>Remediation</h4><ol>{f.steps.map((s) => <li key={s}>{s}</li>)}</ol>
        <h4>Secure example</h4><pre>{f.example}</pre>
        <h4>Verify the fix</h4><pre>{f.verification}</pre>
        <button className="ghost" onClick={() => api<{ source: string; text: string }>(`/scans/${scanId}/findings/${index}/explain`).then(setExplanation).catch((e) => setErr(e.message))}>
          Explain in plain language
        </button>
        {explanation && <p className="explain"><b>{explanation.source === 'ai' ? 'AI explanation' : 'Built-in explanation (AI not configured or unavailable)'}:</b> {explanation.text}</p>}
        {err && <p className="error">{err}</p>}
      </div>
    </details>
  );
}
