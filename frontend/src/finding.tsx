import React, { useState } from 'react';
import { api, type Finding } from './api';
import { useLang } from './i18n';

const PLATFORM_LABEL: Record<string, string> = { nginx: 'Nginx', apache: 'Apache', vercel: 'Vercel', express: 'Express/Node', dns: 'DNS' };

type ChatTurn = { role: 'user' | 'assistant'; text: string };

function FindingChat({ scanId, index }: { scanId: number; index: number }) {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [q, setQ] = useState(''); const [busy, setBusy] = useState(false); const [err, setErr] = useState('');
  const send = async () => {
    const question = q.trim();
    if (!question || busy) return;
    setBusy(true); setErr(''); setQ('');
    const next = [...turns, { role: 'user' as const, text: question }];
    setTurns(next);
    try {
      const r = await api<{ source: string; text: string }>(`/scans/${scanId}/findings/${index}/chat`, 'POST',
        { question, history: turns });
      setTurns([...next, { role: 'assistant', text: r.text }]);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  if (!open) return <button className="ghost" onClick={() => setOpen(true)}>{t('find_chat_open')}</button>;
  return (
    <div className="chat">
      <h4>{t('find_chat_title')}</h4>
      <div className="chat-log">{turns.map((m, i) => (
        <p key={i} className={'chat-msg ' + m.role}>
          <b>{m.role === 'user' ? t('find_chat_you') : t('find_ai')}</b>
          <span dir="auto">{m.text}</span>
        </p>
      ))}</div>
      <form onSubmit={(e) => { e.preventDefault(); send(); }} className="chat-input">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('find_chat_placeholder')} maxLength={2000} disabled={busy} />
        <button disabled={busy || !q.trim()}>{t('find_chat_send')}</button>
      </form>
      {err && <p className="error">{err}</p>}
    </div>
  );
}

export function FindingCard({ f, scanId, index }: { f: Finding; scanId: number; index: number }) {
  const { t } = useLang();
  const [explanation, setExplanation] = useState<{ source: string; text: string } | null>(null);
  const [err, setErr] = useState('');
  const platforms = Object.keys(f.fixes || {});
  const [platform, setPlatform] = useState(platforms[0] || '');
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
        {platforms.length > 0 && <>
          <h4>{t('find_autofix')}</h4>
          <div className="platform-tabs">{platforms.map((p) => (
            <button key={p} type="button" className={'tab' + (p === platform ? ' active' : '')} onClick={() => setPlatform(p)}>
              {PLATFORM_LABEL[p] || p}
            </button>))}
          </div>
          <pre>{f.fixes![platform]}</pre>
        </>}
        <h4>{t('find_verify')}</h4><pre>{f.verification}</pre>
        <button className="ghost" onClick={() => api<{ source: string; text: string }>(`/scans/${scanId}/findings/${index}/explain`).then(setExplanation).catch((e) => setErr(e.message))}>
          {t('find_explain')}
        </button>
        {explanation && (
          <div className="explain">
            <b>{explanation.source === 'ai' ? t('find_ai') : t('find_builtin')}</b>
            <p dir="auto">{explanation.text}</p>
          </div>
        )}
        {err && <p className="error">{err}</p>}
        <FindingChat scanId={scanId} index={index} />
      </div>
    </details>
  );
}
