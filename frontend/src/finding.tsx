import React, { useState } from 'react';
import { api, type Finding } from './api';
import { useLang } from './i18n';

export function FindingCard({ f, scanId, index }: { f: Finding; scanId: number; index: number }) {
  const { t } = useLang();
  const [explanation, setExplanation] = useState<{ source: string; text: string } | null>(null);
  const [err, setErr] = useState('');
  return (
    <details className="finding">
      <summary>
        <span className={'badge sev-' + f.severity}>{f.severity}</span>
        <span className="title">{f.name}</span>
        <span className={'tag ' + f.confidence}>{f.confidence === 'confirmed' ? t('find_confirmed') : t('find_potential')}</span>
        {f.status === 'new' && <span className="tag potential">{t('find_new')}</span>}
      </summary>
      <div className="body">
        <p className="muted">OWASP {f.owasp}:2025</p>
        <h4>{t('find_evidence')}</h4><pre>{f.evidence}</pre>
        <h4>{t('find_impact')}</h4><p>{f.impact}</p>
        <h4>{t('find_why')}</h4><p>{f.why}</p>
        <h4>{t('find_remediation')}</h4><ol>{f.steps.map((s) => <li key={s}>{s}</li>)}</ol>
        <h4>{t('find_example')}</h4><pre>{f.example}</pre>
        <h4>{t('find_verify')}</h4><pre>{f.verification}</pre>
        <button className="ghost" onClick={() => api<{ source: string; text: string }>(`/scans/${scanId}/findings/${index}/explain`).then(setExplanation).catch((e) => setErr(e.message))}>
          {t('find_explain')}
        </button>
        {explanation && <p className="explain"><b>{explanation.source === 'ai' ? t('find_ai') : t('find_builtin')}:</b> {explanation.text}</p>}
        {err && <p className="error">{err}</p>}
      </div>
    </details>
  );
}
