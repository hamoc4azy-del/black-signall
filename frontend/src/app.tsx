import React, { useCallback, useEffect, useState } from 'react';
import { api, setCsrf, type Scan, type Severity, type Target, type User } from './api';
import { ScoreRing, SeverityBars, SEVERITIES } from './charts';
import { FindingCard } from './finding';
import { AdSlot, Footer, Home, Page, PAGES, useSite } from './pages';

const msg = (e: unknown) => (e as Error).message;
const useRoute = () => {
  const [r, setR] = useState(location.hash.slice(1) || 'dashboard');
  useEffect(() => { const f = () => setR(location.hash.slice(1) || 'dashboard'); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f); }, []);
  return r;
};

export const Brand = () => (<div className="brand"><i aria-hidden="true" /><div><b>BLACK SIGNAL</b><span>VULN SCOPE</span></div></div>);

export function Auth({ onUser }: { onUser: (u: User) => void }) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState(''); const [password, setPassword] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  return (
    <main className="auth">
      <Brand />
      <p className="tagline">Discover. Analyze. Secure.</p>
      <form className="card" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr('');
        try { onUser(await api<User>('/' + mode, 'POST', { email, password })); } catch (x) { setErr(msg(x)); } finally { setBusy(false); }
      }}>
        <h2>{mode === 'login' ? 'Sign in' : 'Create account'}</h2>
        <label>Email<input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Password<input type="password" required minLength={mode === 'register' ? 12 : 1} maxLength={128} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {mode === 'register' && <p className="muted">At least 12 characters.</p>}
        {err && <p className="error" role="alert">{err}</p>}
        <button disabled={busy}>{busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}</button>
        <button type="button" className="link" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setErr(''); }}>
          {mode === 'login' ? 'Need an account? Register' : 'Have an account? Sign in'}
        </button>
      </form>
      <p className="muted">Scan only websites you own or are explicitly authorized to test.</p>
    </main>
  );
}

function useData<T>(path: string) {
  const [data, setData] = useState<T | null>(null); const [err, setErr] = useState('');
  const load = useCallback(() => api<T>(path).then((d) => { setData(d); setErr(''); }).catch((e) => setErr(msg(e))), [path]);
  useEffect(() => { setData(null); load(); }, [load]);
  return { data, err, load };
}

const ScanTable = ({ scans }: { scans: Scan[] }) => scans.length === 0 ? <p className="muted">No scans yet. Add a target to begin.</p> : (
  <ul className="rows">{scans.map((s) => (
    <li key={s.id}><a href={`#scan/${s.id}`}>
      <span className="title">{s.host}</span>
      <span className="muted">{new Date(s.created_at).toLocaleString()}</span>
      <span className="status">{s.status === 'completed' && s.summary ? `Score ${s.summary.score}` : s.status}</span>
    </a></li>))}
  </ul>
);

function Dashboard() {
  const { data, err } = useData<Scan[]>('/scans');
  const [pick, setPick] = useState<Severity | null>(null);
  if (!data) return <p className={err ? 'error' : 'muted'}>{err || 'Loading…'}</p>;
  const latest = new Map<string, Scan>();
  data.filter((s) => s.summary).forEach((s) => { if (!latest.has(s.host)) latest.set(s.host, s); });
  const counts = Object.fromEntries(SEVERITIES.map((k) => [k, [...latest.values()].reduce((n, s) => n + s.summary!.counts[k], 0)])) as Record<Severity, number>;
  const shown = pick ? data.filter((s) => s.summary && latest.get(s.host) === s && s.summary.counts[pick] > 0) : data;
  return (<>
    <h1>Dashboard</h1>
    <div className="stats">
      <div className="card"><b>{data.length}</b><span>Scans</span></div>
      <div className="card"><b>{latest.size}</b><span>Sites assessed</span></div>
      <div className="card"><b>{counts.Critical + counts.High}</b><span>Critical + High open</span></div>
    </div>
    <section className="card"><h3>Findings in the latest scan of each site</h3><SeverityBars counts={counts} active={pick} onPick={setPick} /></section>
    <section className="card"><h3>{pick ? `Sites with ${pick} findings` : 'Scan history'}</h3><ScanTable scans={shown} /></section>
  </>);
}

function Targets() {
  const { data, err, load } = useData<Target[]>('/targets');
  const [url, setUrl] = useState(''); const [ok, setOk] = useState(false);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState('');
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); setError(''); try { await fn(); } catch (e) { setError(msg(e)); } finally { setBusy(false); load(); } };
  return (<>
    <h1>Targets</h1>
    {scanning && <div className="scanning" role="status"><div className="radar" aria-hidden="true" /><p>Scanning {scanning}. This can take up to two minutes.</p></div>}
    <form className="card" onSubmit={(e) => { e.preventDefault(); run(async () => { await api('/targets', 'POST', { url, authorized: ok }); setUrl(''); setOk(false); }); }}>
      <label>Website address<input required placeholder="https://your-site.com" value={url} onChange={(e) => setUrl(e.target.value)} /></label>
      <label className="check"><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />I own this site or have explicit written authorization to test it.</label>
      <button disabled={busy || !ok}>Add target</button>
    </form>
    {(error || err) && <p className="error" role="alert">{error || err}</p>}
    {data?.map((t) => (
      <section className="card" key={t.id}>
        <div className="head"><h3>{t.host}</h3><span className={'tag ' + (t.verified ? 'confirmed' : 'potential')}>{t.verified ? `Verified by ${t.method}` : 'Not verified'}</span></div>
        {!t.verified && <>
          <p>Prove control of this domain using <b>one</b> of these, then press Verify.</p>
          <h4>Option 1: DNS TXT record</h4><pre>{t.txt_name}  TXT  "{t.proof}"</pre>
          <h4>Option 2: a text file containing only this line</h4><pre>{t.file_url}{'\n\n'}{t.proof}</pre>
        </>}
        <div className="actions">
          {t.verified
            ? <button disabled={busy} onClick={() => run(async () => { setScanning(t.host); try { const r = await api<{ id: number }>('/scans', 'POST', { target_id: t.id }); location.hash = `scan/${r.id}`; } finally { setScanning(''); } })}>Start scan</button>
            : <button disabled={busy} onClick={() => run(() => api(`/targets/${t.id}/verify`, 'POST'))}>Verify</button>}
          <button className="ghost" disabled={busy} onClick={() => confirm(`Remove ${t.host}?`) && run(() => api(`/targets/${t.id}`, 'DELETE'))}>Remove</button>
        </div>
      </section>))}
  </>);
}

function Report({ id }: { id: number }) {
  const [scan, setScan] = useState<Scan | null>(null); const [err, setErr] = useState('');
  const [pick, setPick] = useState<Severity | null>(null);
  useEffect(() => {
    let live = true, timer = 0;
    const poll = () => api<Scan>(`/scans/${id}`).then((s) => { if (!live) return; setScan(s); if (s.status === 'queued' || s.status === 'running') timer = window.setTimeout(poll, 1000); })
      .catch((e) => live && setErr(msg(e)));
    setScan(null); setErr(''); poll();
    return () => { live = false; clearTimeout(timer); };
  }, [id]);
  if (!scan) return <p className={err ? 'error' : 'muted'}>{err || 'Loading…'}</p>;
  if (scan.status === 'failed') return (<><h1>{scan.host}</h1><p className="error">Scan failed: {scan.error}</p></>);
  const res = scan.result;
  if (!res) return (
    <div className="scanning">
      <div className="radar" aria-hidden="true" />
      <h1>Scanning {scan.host}</h1>
      <p aria-live="polite">{scan.stage}</p>
      <progress max={100} value={scan.progress}>{scan.progress}%</progress>
    </div>);
  return (<>
    <div className="head"><h1>{scan.host}</h1><a className="button" href={`/api/scans/${scan.id}/report.pdf`}>Download PDF</a></div>
    <section className="card overview">
      <ScoreRing score={res.summary.score} />
      <SeverityBars counts={res.summary.counts} active={pick} onPick={setPick} />
    </section>
    <p className="muted">{res.summary.confirmed} confirmed, {res.summary.potential} potential. The score is a rough heuristic. These are passive checks of the home page and a few fixed paths, so a clean result does not prove a site is secure.</p>
    {res.notes.map((n) => <p className="note" key={n}>{n}</p>)}
    {res.findings.map((f, i) => (!pick || f.severity === pick) && <FindingCard key={i} f={f} scanId={scan.id} index={i} />)}
  </>);
}

export function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const route = useRoute();
  const site = useSite();
  const signIn = (u: User) => { setCsrf(u.csrf); setUser(u); };
  useEffect(() => { api<User>('/me').then(signIn).catch(() => setUser(null)); }, []);
  if (user === undefined) return <p className="muted pad">Loading…</p>;
  if (!user) {
    if (route === 'login') return <Auth onUser={signIn} />;
    return (<div className="shell"><header><a href="#" className="nolink"><Brand /></a><nav><a href="#about">About</a><a href="#login">Sign in</a></nav></header>
      <main>{PAGES.includes(route) ? <Page route={route} site={site} /> : <Home site={site} />}</main><Footer /></div>);
  }
  const scanId = /^scan\/(\d+)$/.exec(route)?.[1];
  return (
    <div className="shell">
      <header>
        <Brand />
        <nav>
          <a href="#dashboard" aria-current={route === 'dashboard' ? 'page' : undefined}>Dashboard</a>
          <a href="#targets" aria-current={route === 'targets' ? 'page' : undefined}>Targets</a>
          <button className="link" onClick={() => api('/logout', 'POST').finally(() => { setUser(null); location.hash = ''; })}>Sign out</button>
        </nav>
      </header>
      <main>{scanId ? <Report id={Number(scanId)} /> : route === 'targets' ? <Targets /> : PAGES.includes(route) ? <Page route={route} site={site} /> : <><Dashboard /><AdSlot site={site} /></>}</main>
      <Footer />
    </div>
  );
}
