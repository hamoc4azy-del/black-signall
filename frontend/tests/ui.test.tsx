import { test } from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup as html } from 'react-dom/server';
import { Auth } from '../src/app';
import { SeverityBars, ScoreRing } from '../src/charts';
import { FindingCard } from '../src/finding';
import { api, setCsrf } from '../src/api';

const f = { id: 'x', module: 'm', name: '<img src=x onerror=alert(1)>', severity: 'High' as const, confidence: 'potential' as const,
  owasp: 'A02', evidence: '<script>alert(2)</script>', impact: 'i', why: 'w', steps: ['s'], example: 'e', verification: 'v' };

test('scan data is escaped, never rendered as markup', () => {
  const out = html(<FindingCard f={f} scanId={1} index={0} />);
  assert.ok(!out.includes('<script>') && !out.includes('<img'));
  assert.ok(out.includes('&lt;script&gt;') && out.includes('Potential risk'));
});
test('severity chart shows every level with counts', () => {
  const out = html(<SeverityBars counts={{ Critical: 1, High: 2, Medium: 0, Low: 0, Informational: 3 }} active="High" onPick={() => {}} />);
  for (const s of ['Critical', 'High', 'Medium', 'Low', 'Informational']) assert.ok(out.includes(s));
  assert.ok(out.includes('aria-pressed="true"'));
});
test('score ring is labelled', () => assert.ok(html(<ScoreRing score={73} />).includes('Score 73 out of 100')));
test('sign-in screen states the authorization rule', () => assert.ok(html(<Auth onUser={() => {}} />).includes('explicitly authorized')));
test('api client sends CSRF token on writes and surfaces errors', async () => {
  const seen: RequestInit[] = [];
  globalThis.fetch = (async (_u: string, o: RequestInit) => { seen.push(o); return new Response(JSON.stringify({ error: 'nope' }), { status: 403 }); }) as typeof fetch;
  setCsrf('tok');
  await assert.rejects(api('/scans', 'POST', {}), /nope/);
  assert.equal((seen[0].headers as Record<string, string>)['X-CSRF-Token'], 'tok');
});
