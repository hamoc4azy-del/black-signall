import { test } from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup as html } from 'react-dom/server';
import { Auth } from '../src/app';
import { SeverityBars, ScoreRing } from '../src/charts';
import { FindingCard } from '../src/finding';
import { api, setCsrf } from '../src/api';
import { LangProvider } from '../src/i18n';

const f = { id: 'x', module: 'm', name: '<img src=x onerror=alert(1)>', severity: 'High' as const, confidence: 'potential' as const,
  owasp: 'A02', evidence: '<script>alert(2)</script>', impact: 'i', why: 'w', steps: ['s'], example: 'e', verification: 'v' };

test('scan data is escaped, never rendered as markup', () => {
  const out = html(<LangProvider><FindingCard f={f} scanId={1} index={0} /></LangProvider>);
  assert.ok(!out.includes('<script>') && !out.includes('<img'));
  assert.ok(out.includes('&lt;script&gt;') && out.includes('Potential risk'));
});
test('severity chart shows every level with counts', () => {
  const out = html(<SeverityBars counts={{ Critical: 1, High: 2, Medium: 0, Low: 0, Informational: 3 }} active="High" onPick={() => {}} />);
  for (const s of ['Critical', 'High', 'Medium', 'Low', 'Informational']) assert.ok(out.includes(s));
  assert.ok(out.includes('aria-pressed="true"'));
});
test('score ring is labelled', () => assert.ok(html(<ScoreRing score={73} />).includes('Score 73 out of 100')));
test('sign-in screen states the authorization rule', () => assert.ok(html(<LangProvider><Auth onUser={() => {}} /></LangProvider>).includes('explicitly authorized')));
test('api client sends CSRF token on writes and surfaces errors', async () => {
  const seen: RequestInit[] = [];
  globalThis.fetch = (async (_u: string, o: RequestInit) => { seen.push(o); return new Response(JSON.stringify({ error: 'nope' }), { status: 403 }); }) as typeof fetch;
  setCsrf('tok');
  await assert.rejects(api('/scans', 'POST', {}), /nope/);
  assert.equal((seen[0].headers as Record<string, string>)['X-CSRF-Token'], 'tok');
});

import { AdSlot, Contact, Home, Privacy } from '../src/pages';
const off = { contact_email: '', adsense_client: '', adsense_slot: '' };
test('ads render nothing until configured', () => {
  assert.equal(html(<AdSlot site={off} />), '');
  assert.ok(html(<AdSlot site={{ ...off, adsense_client: 'ca-pub-1234567890', adsense_slot: '123456' }} />).includes('Advertisement'));
});
test('contact page never invents an email', () => {
  assert.ok(html(<LangProvider><Contact site={off} /></LangProvider>).includes('has not been configured'));
  assert.ok(html(<LangProvider><Contact site={{ ...off, contact_email: 'a@b.co' }} /></LangProvider>).includes('mailto:a@b.co'));
});
test('privacy policy matches ad status; home has sign-in link', () => {
  assert.ok(html(<LangProvider><Privacy site={off} /></LangProvider>).includes('does not currently show advertising'));
  assert.ok(html(<LangProvider><Home site={off} /></LangProvider>).includes('#login'));
});
