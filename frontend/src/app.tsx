import React, { useCallback, useEffect, useState } from 'react';
import { api, setCsrf, type Scan, type Severity, type Target, type User } from './api';
import { ScoreRing, SeverityBars, SEVERITIES } from './charts';
import { FindingCard } from './finding';
import { AdSlot, Footer, Home, Page, PAGES, useSite } from './pages';
import { LangProvider, LangToggle, useLang } from './i18n';

const msg = (e: unknown) => (e as Error).message;
const useRoute = () => {
  const [r, setR] = useState(location.hash.slice(1) || 'dashboard');
  useEffect(() => { const f = () => setR(location.hash.slice(1) || 'dashboard'); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f); }, []);
  return r;
};

export const Brand = () => (<div className="brand"><i aria-hidden="true" /><div><b>BLACK SIGNAL</b><span>VULN SCOPE</span></div></div>);

export function Auth({ onUser }: { onUser: (u: User) => void }) {
  const { t } = useLang();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState(''); const [password, setPassword] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  return (
    <main className="auth">
      <Brand />
      <p className="tagline">{t('tagline')}</p>
      <form className="card" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr('');
        try { onUser(await api<User>('/' + mode, 'POST', { email, password })); } catch (x) { setErr(msg(x)); } finally { setBusy(false); }
      }}>
        <h2>{mode === 'login' ? t('auth_signin') : t('auth_register')}</h2>
        <label>{t('auth_email')}<input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>{t('auth_password')}<input type="password" required minLength={mode === 'register' ? 12 : 1} maxLength={128} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {mode === 'register' && <p className="muted">{t('auth_pw_hint')}</p>}
        {err && <p className="error" role="alert">{err}</p>}
        <button disabled={busy}>{busy ? t('auth_wait') : mode === 'login' ? t('auth_signin') : t('auth_register')}</button>
        <button type="button" className="link" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setErr(''); }}>
          {mode === 'login' ? t('auth_need_account') : t('auth_have_account')}
        </button>
      </form>
      <p className="muted">{t('scanOnly')}</p>
    </main>
  );
}

function useData<T>(path: string) {
  const [data, setData] = useState<T | null>(null); const [err, setErr] = useState('');
  const load = useCallback(() => api<T>(path).then((d) => { setData(d); setErr(''); }).catch((e) => setErr(msg(e))), [path]);
  useEffect(() => { setData(null); load(); }, [load]);
  return { data, err, load };
}

const ScanTable = ({ scans }: { scans: Scan[] }) => {
  const { t } = useLang();
  return scans.length === 0 ? <p className="muted">{t('dash_none')}</p> : (
    <ul className="rows">{scans.map((s) => (
      <li key={s.id}><a href={`#scan/${s.id}`}>
        <span className="title">{s.host}</span>
        <span className="muted">{new Date(s.created_at).toLocaleString()}</span>
        <span className="status">{s.status === 'completed' && s.summary ? `Score ${s.summary.score}` : s.status}</span>
      </a></li>))}
    </ul>
  );
};

function Dashboard() {
  const { t } = useLang();
  const { data, err } = useData<Scan[]>('/scans');
  const [pick, setPick] = useState<Severity | null>(null);
  if (!data) return <p className={err ? 'error' : 'muted'}>{err || t('dash_loading')}</p>;
  const latest = new Map<string, Scan>();
  data.filter((s) => s.summary).forEach((s) => { if (!latest.has(s.host)) latest.set(s.host, s); });
  const counts = Object.fromEntries(SEVERITIES.map((k) => [k, [...latest.values()].reduce((n, s) => n + s.summary!.counts[k], 0)])) as Record<Severity, number>;
  const shown = pick ? data.filter((s) => s.summary && latest.get(s.host) === s && s.summary.counts[pick] > 0) : data;
  return (<>
    <h1>{t('dash_title')}</h1>
    <div className="stats">
      <div className="card"><b>{data.length}</b><span>{t('dash_scans')}</span></div>
      <div className="card"><b>{latest.size}</b><span>{t('dash_sites')}</span></div>
      <div className="card"><b>{counts.Critical + counts.High}</b><span>{t('dash_crit')}</span></div>
    </div>
    <section className="card"><h3>{t('dash_latest')}</h3><SeverityBars counts={counts} active={pick} onPick={setPick} /></section>
    <section className="card"><h3>{pick ? `${t('dash_filtered')} ${pick} ${t('dash_findings')}` : t('dash_history')}</h3><ScanTable scans={shown} /></section>
  </>);
}

function Targets() {
  const { t } = useLang();
  const { data, err, load } = useData<Target[]>('/targets');
  const [url, setUrl] = useState(''); const [ok, setOk] = useState(false);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState('');
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); setError(''); try { await fn(); } catch (e) { setError(msg(e)); } finally { setBusy(false); load(); } };
  return (<>
    <h1>{t('tgt_title')}</h1>
    {scanning && <div className="scanning" role="status"><div className="radar" aria-hidden="true" /><p>{t('tgt_scanning')} {scanning}. {t('tgt_scanning_note')}</p></div>}
    <form className="card" onSubmit={(e) => { e.preventDefault(); run(async () => { await api('/targets', 'POST', { url, authorized: ok }); setUrl(''); setOk(false); }); }}>
      <label>{t('tgt_addr')}<input required placeholder="https://your-site.com" value={url} onChange={(e) => setUrl(e.target.value)} /></label>
      <label className="check"><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />{t('tgt_own')}</label>
      <button disabled={busy || !ok}>{t('tgt_add')}</button>
    </form>
    {(error || err) && <p className="error" role="alert">{error || err}</p>}
    {data?.map((tg) => (
      <section className="card" key={tg.id}>
        <div className="head"><h3>{tg.host}</h3><span className={'tag ' + (tg.verified ? 'confirmed' : 'potential')}>{tg.verified ? `${t('tgt_verified_by')} ${tg.method}` : t('tgt_not_verified')}</span></div>
        {!tg.verified && <>
          <p>{t('tgt_prove')} <b>{t('tgt_one')}</b> {t('tgt_of_these')}</p>
          <h4>{t('tgt_opt3')}</h4><pre>{tg.meta_tag}</pre><p className="muted">{t('tgt_opt3_hint')}</p>
          <h4>{t('tgt_opt1')}</h4><pre>{tg.txt_name}  TXT  "{tg.proof}"</pre>
          <h4>{t('tgt_opt2')}</h4><pre>{tg.file_url}{'\n\n'}{tg.proof}</pre>
        </>}
        <div className="actions">
          {tg.verified
            ? <button disabled={busy} onClick={() => run(async () => { setScanning(tg.host); try { const r = await api<{ id: number }>('/scans', 'POST', { target_id: tg.id }); location.hash = `scan/${r.id}`; } finally { setScanning(''); } })}>{t('tgt_start_scan')}</button>
            : <button disabled={busy} onClick={() => run(() => api(`/targets/${tg.id}/verify`, 'POST'))}>{t('tgt_verify')}</button>}
          {tg.verified && <a className="ghost button" href={`#history/${tg.id}`}>{t('hist_title')}</a>}
          <button className="ghost" disabled={busy} onClick={() => confirm(`${t('tgt_remove_confirm')} ${tg.host}?`) && run(() => api(`/targets/${tg.id}`, 'DELETE'))}>{t('tgt_remove')}</button>
        </div>
      </section>))}
  </>);
}

function History({ id }: { id: number }) {
  const { t } = useLang();
  const { data, err } = useData<import('./api').HistoryEntry[]>(`/targets/${id}/history`);
  if (!data) return <p className={err ? 'error' : 'muted'}>{err || t('dash_loading')}</p>;
  return (<>
    <h1>{t('hist_title')}</h1>
    {data.length === 0 && <p className="muted">{t('dash_none')}</p>}
    <ul className="rows">{[...data].reverse().map((h) => (
      <li key={h.id}><a href={`#scan/${h.id}`}>
        <span className="title">{new Date(h.created_at).toLocaleString()}</span>
        <span className="status">{h.status === 'completed' && h.summary ? `Score ${h.summary.score}` : h.status}</span>
      </a></li>))}
    </ul>
  </>);
}

function Admin() {
  const { t } = useLang();
  const stats = useData<import('./api').AdminStats>('/admin/stats');
  const users = useData<import('./api').AdminUser[]>('/admin/users');
  const incidents = useData<import('./api').AdminIncidents>('/admin/incidents');
  if (!stats.data || !users.data) return <p className={stats.err || users.err ? 'error' : 'muted'}>{stats.err || users.err || t('dash_loading')}</p>;
  const s = stats.data;
  return (<>
    <h1>{t('admin_title')}</h1>
    <section className="card overview">
      <div className="stat"><b>{s.users}</b><span>{t('admin_users')}</span></div>
      <div className="stat"><b>{s.targets}</b><span>{t('admin_targets')}</span></div>
      <div className="stat"><b>{s.scans}</b><span>{t('admin_scans')}</span></div>
      <div className="stat"><b>{s.scans_last_7d}</b><span>{t('admin_scans_7d')}</span></div>
    </section>
    <h2>{t('admin_by_status')}</h2>
    <ul className="rows">{Object.entries(s.scans_by_status).map(([status, n]) => (
      <li key={status}><span className="title">{status}</span><span className="status">{n}</span></li>))}
    </ul>
    <h2>{t('admin_users')}</h2>
    <ul className="rows">{users.data.map((u) => (
      <li key={u.id}>
        <span className="title">{u.email}{u.role === 'admin' && <span className="tag confirmed">{t('admin_role_admin')}</span>}</span>
        <span className="status">{new Date(u.created_at).toLocaleDateString()} &middot; {u.targets} {t('admin_targets')} &middot; {u.scans} {t('admin_scans')}</span>
      </li>))}
    </ul>
    <h2>{t('admin_incidents')}</h2>
    {incidents.data ? (<>
      <p className="muted">{incidents.data.monitor_enabled ? t('admin_monitor_on') : t('admin_monitor_off')}</p>
      {incidents.data.incidents.length ? (
        <ul className="rows">{incidents.data.incidents.map((i) => (
          <li key={i.id}>
            <span className="title">
              <span className={`tag ${i.kind === 'site_down' ? 'critical' : 'confirmed'}`}>
                {i.kind === 'site_down' ? t('admin_incident_down') : t('admin_incident_up')}
              </span> {i.detail}
            </span>
            <span className="status">{new Date(i.created_at).toLocaleString()}</span>
          </li>))}
        </ul>
      ) : <p className="muted">{t('admin_no_incidents')}</p>}
    </>) : <p className={incidents.err ? 'error' : 'muted'}>{incidents.err || t('dash_loading')}</p>}
  </>);
}

function Report({ id }: { id: number }) {
  const { t } = useLang();
  const [scan, setScan] = useState<Scan | null>(null); const [err, setErr] = useState('');
  const [pick, setPick] = useState<Severity | null>(null);
  useEffect(() => {
    let live = true, timer = 0;
    const poll = () => api<Scan>(`/scans/${id}`).then((s) => { if (!live) return; setScan(s); if (s.status === 'queued' || s.status === 'running') timer = window.setTimeout(poll, 1000); })
      .catch((e) => live && setErr(msg(e)));
    setScan(null); setErr(''); poll();
    return () => { live = false; clearTimeout(timer); };
  }, [id]);
  if (!scan) return <p className={err ? 'error' : 'muted'}>{err || t('rpt_loading')}</p>;
  if (scan.status === 'failed') return (<><h1>{scan.host}</h1><p className="error">{t('rpt_failed')} {scan.error}</p></>);
  const res = scan.result;
  if (!res) return (
    <div className="scanning">
      <div className="radar" aria-hidden="true" />
      <h1>{t('rpt_scanning')} {scan.host}</h1>
      <p aria-live="polite">{scan.stage}</p>
      <progress max={100} value={scan.progress}>{scan.progress}%</progress>
    </div>);
  return (<>
    <div className="head"><h1>{scan.host}</h1><a className="button" href={`/api/scans/${scan.id}/report.pdf`}>{t('rpt_download')}</a></div>
    <section className="card overview">
      <ScoreRing score={res.summary.score} />
      <SeverityBars counts={res.summary.counts} active={pick} onPick={setPick} />
    </section>
    <p className="muted">{res.summary.confirmed} {t('rpt_summary_1')} {res.summary.potential} {t('rpt_summary_2')}</p>
    {res.notes.map((n) => <p className="note" key={n}>{n}</p>)}
    {!!res.resolved?.length && (
      <section className="card">
        <h3>{t('rpt_resolved')}</h3>
        <ul className="rows">{res.resolved!.map((f, i) => <li key={i}><span className="title">{'\u2713 ' + f.name}</span><span className="muted">{f.severity}</span></li>)}</ul>
      </section>)}
    {res.findings.map((f, i) => (!pick || f.severity === pick) && <FindingCard key={i} f={f} scanId={scan.id} index={i} />)}
  </>);
}

function AppInner() {
  const { t } = useLang();
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const route = useRoute();
  const site = useSite();
  const signIn = (u: User) => { setCsrf(u.csrf); setUser(u); };
  useEffect(() => { api<User>('/me').then(signIn).catch(() => setUser(null)); }, []);
  if (user === undefined) return <p className="muted pad">{t('dash_loading')}</p>;
  if (!user) {
    if (route === 'login') return <Auth onUser={signIn} />;
    return (<div className="shell"><header><a href="#" className="nolink"><Brand /></a><nav><a href="#about">{t('nav_about')}</a><a href="#login">{t('nav_signin')}</a><LangToggle /></nav></header>
      <main>{PAGES.includes(route) ? <Page route={route} site={site} /> : <Home site={site} />}</main><Footer /></div>);
  }
  const scanId = /^scan\/(\d+)$/.exec(route)?.[1];
  const historyId = /^history\/(\d+)$/.exec(route)?.[1];
  return (
    <div className="shell">
      <header>
        <Brand />
        <nav>
          <a href="#dashboard" aria-current={route === 'dashboard' ? 'page' : undefined}>{t('nav_dashboard')}</a>
          <a href="#targets" aria-current={route === 'targets' ? 'page' : undefined}>{t('nav_targets')}</a>
          {user.role === 'admin' && <a href="#admin" aria-current={route === 'admin' ? 'page' : undefined}>{t('nav_admin')}</a>}
          <button className="link" onClick={() => api('/logout', 'POST').finally(() => { setUser(null); location.hash = ''; })}>{t('nav_signout')}</button>
          <LangToggle />
        </nav>
      </header>
      <main>{scanId ? <Report id={Number(scanId)} /> : historyId ? <History id={Number(historyId)} /> : route === 'targets' ? <Targets /> : route === 'admin' && user.role === 'admin' ? <Admin /> : PAGES.includes(route) ? <Page route={route} site={site} /> : <><Dashboard /><AdSlot site={site} /></>}</main>
      <Footer />
    </div>
  );
}

export function App() {
  return (<LangProvider><AppInner /></LangProvider>);
}
