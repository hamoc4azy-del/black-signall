import React from 'react';
import type { Severity, Summary } from './api';

export const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

export function SeverityBars({ counts, active, onPick }: { counts: Summary['counts']; active: Severity | null; onPick: (s: Severity | null) => void }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s]));
  return (
    <div className="bars" role="group" aria-label="Findings by severity">
      {SEVERITIES.map((s) => (
        <button key={s} className={'bar-row' + (active === s ? ' on' : '')} aria-pressed={active === s} onClick={() => onPick(active === s ? null : s)}>
          <span>{s}</span>
          <svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
            <rect className="track" width="100" height="8" />
            <rect className={'sev-' + s} width={(counts[s] / max) * 100} height="8" />
          </svg>
          <b>{counts[s]}</b>
        </button>
      ))}
    </div>
  );
}

export function ScoreRing({ score }: { score: number }) {
  const c = 2 * Math.PI * 42;
  return (
    <svg className="ring" viewBox="0 0 100 100" role="img" aria-label={`Score ${score} out of 100`}>
      <circle cx="50" cy="50" r="42" className="track" />
      <circle cx="50" cy="50" r="42" className="value" strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 50 50)" />
      <text x="50" y="50">{score}</text>
      <text x="50" y="68" className="small">SCORE</text>
    </svg>
  );
}
