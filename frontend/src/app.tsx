import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api, setCsrf, type Scan, type Severity, type Target, type User } from './api';
import { ScoreRing, SeverityBars, SEVERITIES } from './charts';
import { FindingCard } from './finding';
import { AdSlot, Footer, Home, Page, PAGES, useSite } from './pages';
import { LangProvider, LangToggle, useLang } from './i18n';
import { getSettings, playSound, setSettings, subscribe, type ExperienceSettings } from './sound';

const msg = (e: unknown) => (e as Error).message;
const useRoute = () => {
  const [r, setR] = useState(location.hash.slice(1) || 'dashboard');
  useEffect(() => { const f = () => setR(location.hash.slice(1) || 'dashboard'); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f); }, []);
  return r;
};

export const Brand = () => (<div className="brand"><img src="/static/logo-128.png" alt="" aria-hidden="true" width={34} height={34} /><div><b>BLACK SIGNAL</b><span>VULN SCOPE</span></div></div>);

export function Auth({ onUser }: { onUser: (u: User) => void }) {
  const { t } = useLang();
  const [mode, setMode] = useState<'login' | 'register' | 'forgot'>('login');
  const [email, setEmail] = useState(''); const [password, setPassword] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false); const [sent, setSent] = useState(false);
  if (mode === 'forgot') return (
    <main className="auth">
      <Brand />
      <form className="card" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr('');
        try { await api('/forgot-password', 'POST', { email }); setSent(true); } catch (x) { setErr(msg(x)); } finally { setBusy(false); }
      }}>
        <h2>{t('auth_forgot')}</h2>
        {sent ? <p className="muted">{t('auth_forgot_sent')}</p> : <>
          <label>{t('auth_email')}<input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          {err && <p className="error" role="alert">{err}</p>}
          <button disabled={busy}>{busy ? t('auth_wait') : t('auth_forgot_send')}</button>
        </>}
        <button type="button" className="link" onClick={() => { setMode('login'); setErr(''); setSent(false); }}>{t('auth_back_to_signin')}</button>
      </form>
    </main>
  );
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
        <label>{t('auth_password')}<input type="password" required minLength={mode === 'register' ? 9 : 1} maxLength={128} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        {mode === 'register' && <p className="muted">{t('auth_pw_hint')}</p>}
        {err && <p className="error" role="alert">{err}</p>}
        <button disabled={busy}>{busy ? t('auth_wait') : mode === 'login' ? t('auth_signin') : t('auth_register')}</button>
        {mode === 'login' && <button type="button" className="link" onClick={() => { setMode('forgot'); setErr(''); }}>{t('auth_forgot')}</button>}
        <button type="button" className="link" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setErr(''); }}>
          {mode === 'login' ? t('auth_need_account') : t('auth_have_account')}
        </button>
      </form>
      <p className="muted">{t('scanOnly')}</p>
    </main>
  );
}

export function ResetPassword({ token, onDone }: { token: string; onDone: () => void }) {
  const { t } = useLang();
  const [password, setPassword] = useState(''); const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false); const [done, setDone] = useState(false);
  return (
    <main className="auth">
      <Brand />
      <form className="card" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr('');
        try { await api('/reset-password', 'POST', { token, password }); setDone(true); } catch (x) { setErr(msg(x)); } finally { setBusy(false); }
      }}>
        <h2>{t('auth_reset_title')}</h2>
        {done ? <>
          <p className="muted">{t('auth_reset_done')}</p>
          <button type="button" onClick={onDone}>{t('auth_back_to_signin')}</button>
        </> : <>
          <label>{t('auth_reset_new_password')}<input type="password" required minLength={9} maxLength={128} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
          <p className="muted">{t('auth_pw_hint')}</p>
          {err && <p className="error" role="alert">{err}</p>}
          <button disabled={busy}>{busy ? t('auth_wait') : t('auth_reset_submit')}</button>
        </>}
      </form>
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

function Targets({ user }: { user: User }) {
  const { t } = useLang();
  const { data, err, load } = useData<Target[]>('/targets');
  const [url, setUrl] = useState(''); const [ok, setOk] = useState(false);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState('');
  const run = async (fn: () => Promise<unknown>) => { setBusy(true); setError(''); try { await fn(); } catch (e) { setError(msg(e)); } finally { setBusy(false); load(); } };
  const atCap = (user.targets_used ?? 0) >= (user.targets_limit ?? 3);
  return (<>
    <h1>{t('tgt_title')}</h1>
    <p className="muted">
      {t('tgt_plan_usage').replace('{plan}', t(`pay_plan_${user.plan || 'free'}`)).replace('{used}', String(user.targets_used ?? 0)).replace('{limit}', String(user.targets_limit ?? 3))}
      {atCap && <> &middot; <a href="#payment">{t('tgt_upgrade')}</a></>}
    </p>
    {scanning && <div className="scanning" role="status"><div className="radar" aria-hidden="true" /><p>{t('tgt_scanning')} {scanning}. {t('tgt_scanning_note')}</p></div>}
    <form className="card" onSubmit={(e) => { e.preventDefault(); run(async () => { await api('/targets', 'POST', { url, authorized: ok }); setUrl(''); setOk(false); }); }}>
      <label>{t('tgt_addr')}<input required placeholder="https://your-site.com" value={url} onChange={(e) => setUrl(e.target.value)} /></label>
      <label className="check"><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />{t('tgt_own')}</label>
      <button disabled={busy || !ok}>{t('tgt_add')}</button>
    </form>
    {(error || err) && <p className="error" role="alert">{error || err}</p>}
    {data?.map((tg) => (
      <section className="card" key={tg.id}>
        <div className="head"><h3>{tg.host}</h3>
          <span className={'tag ' + (tg.status === 'approved' ? 'confirmed' : tg.status === 'rejected' ? 'critical' : 'potential')}>
            {t(`tgt_status_${tg.status}`)}
          </span>
        </div>
        {tg.status === 'pending' && <p className="muted">{t('tgt_pending_hint')}</p>}
        {tg.status === 'rejected' && <p className="error">{tg.note || t('tgt_rejected_hint')}</p>}
        <div className="actions">
          {tg.status === 'approved' && <button disabled={busy} onClick={() => run(async () => { playSound('scan_start'); setScanning(tg.host); try { const r = await api<{ id: number }>('/scans', 'POST', { target_id: tg.id }); location.hash = `scan/${r.id}`; } finally { setScanning(''); } })}>{t('tgt_start_scan')}</button>}
          {tg.status === 'approved' && <a className="ghost button" href={`#history/${tg.id}`}>{t('hist_title')}</a>}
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

function fileToDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result as string);
    r.onerror = () => reject(new Error('could not read file'));
    r.readAsDataURL(file);
  });
}

const PLAN_PRICES_EGP: Record<string, number> = { pro: 99, advanced: 199, business: 399 };

function Payment({ site, user }: { site: import('./api').SiteConfig; user: User }) {
  const { t } = useLang();
  const { data, err, load } = useData<import('./api').Payment[]>('/payments');
  const [plan, setPlan] = useState<'pro' | 'advanced' | 'business'>('pro');
  const [phone, setPhone] = useState(''); const [amount, setAmount] = useState(String(PLAN_PRICES_EGP.pro));
  const [note, setNote] = useState(''); const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false); const [ok, setOk] = useState(false);
  const choosePlan = (p: 'pro' | 'advanced' | 'business') => { setPlan(p); setAmount(String(PLAN_PRICES_EGP[p])); };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError(''); setOk(false);
    try {
      if (!file) throw new Error(t('pay_need_screenshot'));
      const screenshot_data_url = await fileToDataUrl(file);
      await api('/payments', 'POST', { phone_from: phone, amount, requested_plan: plan, note, screenshot_data_url });
      setPhone(''); setNote(''); setFile(null); setOk(true); load();
    } catch (x) { setError(msg(x)); } finally { setBusy(false); }
  };
  const statusTag = (s: string) => s === 'approved' ? 'confirmed' : s === 'rejected' ? 'critical' : 'potential';
  return (<>
    <h1>{t('pay_title')}</h1>
    <p className="muted">{t('pay_current_plan').replace('{plan}', t(`pay_plan_${user.plan || 'free'}`))}
      {user.plan && user.plan !== 'free' && user.plan_expires_at && <> &middot; {t('pay_expires')} {new Date(user.plan_expires_at).toLocaleDateString()}</>}
    </p>
    <section className="card">
      <p>{t('pay_instructions')}</p>
      {site.payment_receive_number ? (<>
        <div className="pay-methods">
          <span className="pay-method pay-method-instapay">InstaPay</span>
          <span className="pay-method pay-method-orange">Orange Cash</span>
        </div>
        <pre>{site.payment_receive_number}</pre>
      </>) : <p className="muted">{t('pay_no_number')}</p>}
      <form onSubmit={submit}>
        <label>{t('pay_choose_plan')}
          <select value={plan} onChange={(e) => choosePlan(e.target.value as any)}>
            <option value="pro">{t('pay_plan_pro')} -- {PLAN_PRICES_EGP.pro} EGP</option>
            <option value="advanced">{t('pay_plan_advanced')} -- {PLAN_PRICES_EGP.advanced} EGP</option>
            <option value="business">{t('pay_plan_business')} -- {PLAN_PRICES_EGP.business} EGP</option>
          </select>
        </label>
        <label>{t('pay_phone')}<input required placeholder="01xxxxxxxxx" value={phone} onChange={(e) => setPhone(e.target.value)} /></label>
        <label>{t('pay_amount')}<input required placeholder="99.00" inputMode="decimal" value={amount} onChange={(e) => setAmount(e.target.value)} /></label>
        <label>{t('pay_screenshot')}<input required type="file" accept="image/png,image/jpeg,image/webp" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
        <label>{t('pay_note')}<input value={note} onChange={(e) => setNote(e.target.value)} /></label>
        <button disabled={busy}>{t('pay_submit')}</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {ok && <p className="muted">{t('pay_sent')}</p>}
    </section>
    <h2>{t('pay_history')}</h2>
    {!data ? <p className={err ? 'error' : 'muted'}>{err || t('dash_loading')}</p> : data.length === 0 ? <p className="muted">{t('dash_none')}</p> : (
      <ul className="rows">{data.map((p) => (
        <li key={p.id}>
          <span className="title"><span className={`tag ${statusTag(p.status)}`}>{t(`pay_status_${p.status}`)}</span> {t(`pay_plan_${p.requested_plan}`)} &middot; {p.amount} EGP &middot; {p.phone_from}</span>
          <span className="status">{new Date(p.created_at).toLocaleString()}</span>
        </li>))}
      </ul>
    )}
  </>);
}

function AdminPayments() {
  const { t } = useLang();
  const { data, err, load } = useData<import('./api').AdminPayment[]>('/admin/payments');
  const [busy, setBusy] = useState<number | null>(null); const [error, setError] = useState('');
  const review = async (id: number, decision: 'approved' | 'rejected') => {
    setBusy(id); setError('');
    try { await api(`/admin/payments/${id}/review`, 'POST', { decision }); load(); }
    catch (x) { setError(msg(x)); } finally { setBusy(null); }
  };
  if (!data) return <p className={err ? 'error' : 'muted'}>{err || t('dash_loading')}</p>;
  return (<>
    {error && <p className="error" role="alert">{error}</p>}
    {data.length === 0 ? <p className="muted">{t('dash_none')}</p> : (
      <ul className="rows">{data.map((p) => (
        <li key={p.id}>
          <img className="thumb" src={`/api/admin/payments/${p.id}/screenshot`} alt={t('pay_screenshot')} />
          <span className="title">{p.email} &middot; {t(`pay_plan_${p.requested_plan}`)} ({p.amount} EGP) &middot; {p.phone_from}
            {p.note && <> &middot; {p.note}</>}
          </span>
          <span className="status">
            <span className={`tag ${p.status === 'approved' ? 'confirmed' : p.status === 'rejected' ? 'critical' : 'potential'}`}>{t(`pay_status_${p.status}`)}</span>
            {' '}{new Date(p.created_at).toLocaleString()}
          </span>
          {p.status === 'pending' && (
            <div className="actions">
              <button disabled={busy === p.id} onClick={() => review(p.id, 'approved')}>{t('admin_pay_approve')}</button>
              <button className="ghost" disabled={busy === p.id} onClick={() => review(p.id, 'rejected')}>{t('admin_pay_reject')}</button>
            </div>)}
        </li>))}
      </ul>
    )}
  </>);
}

function AdminTargets() {
  const { t } = useLang();
  const { data, err, load } = useData<import('./api').AdminTarget[]>('/admin/targets');
  const [busy, setBusy] = useState<number | null>(null); const [error, setError] = useState('');
  const review = async (id: number, decision: 'approved' | 'rejected') => {
    setBusy(id); setError('');
    try { await api(`/admin/targets/${id}/review`, 'POST', { decision }); load(); }
    catch (x) { setError(msg(x)); } finally { setBusy(null); }
  };
  if (!data) return <p className={err ? 'error' : 'muted'}>{err || t('dash_loading')}</p>;
  return (<>
    {error && <p className="error" role="alert">{error}</p>}
    {data.length === 0 ? <p className="muted">{t('dash_none')}</p> : (
      <ul className="rows">{data.map((tg) => (
        <li key={tg.id}>
          <span className="title">{tg.host} &middot; {tg.email}</span>
          <span className="status">
            <span className={`tag ${tg.status === 'approved' ? 'confirmed' : tg.status === 'rejected' ? 'critical' : 'potential'}`}>{t(`tgt_status_${tg.status}`)}</span>
            {' '}{new Date(tg.created_at).toLocaleString()}
          </span>
          {tg.status === 'pending' && (
            <div className="actions">
              <a className="ghost button" href={`https://${tg.host}`} target="_blank" rel="noreferrer noopener">{t('admin_tgt_visit')}</a>
              <button disabled={busy === tg.id} onClick={() => review(tg.id, 'approved')}>{t('admin_tgt_approve')}</button>
              <button className="ghost" disabled={busy === tg.id} onClick={() => review(tg.id, 'rejected')}>{t('admin_tgt_reject')}</button>
            </div>)}
        </li>))}
      </ul>
    )}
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
    <h2>{t('admin_tgt_requests')}</h2>
    <AdminTargets />
    <h2>{t('admin_payments')}</h2>
    <AdminPayments />
  </>);
}

function Report({ id }: { id: number }) {
  const { t } = useLang();
  const [scan, setScan] = useState<Scan | null>(null); const [err, setErr] = useState('');
  const [pick, setPick] = useState<Severity | null>(null);
  const [aiReport, setAiReport] = useState<{ source: string; text: string } | null>(null);
  const [aiReportErr, setAiReportErr] = useState('');
  const lastStage = useRef<string | undefined>(undefined);
  const announced = useRef(false);
  const [flash, setFlash] = useState<'' | 'flash-ok' | 'flash-warn'>('');
  const [recheckBusy, setRecheckBusy] = useState(false);
  const [recheckErr, setRecheckErr] = useState('');
  useEffect(() => {
    let live = true, timer = 0;
    const poll = () => api<Scan>(`/scans/${id}`).then((s) => {
      if (!live) return;
      // Real backend-reported stage text -- only cue a sound when it actually
      // advances, never on a fixed timer, so this never fakes progress.
      if (s.stage && s.stage !== lastStage.current) { lastStage.current = s.stage; if (s.status === 'running') playSound('scan_stage'); }
      if (s.result && !announced.current) {
        announced.current = true;
        const counts = s.result.summary.counts as Record<string, number>;
        const bad = !!(counts.Critical || counts.High);
        playSound(bad ? 'scan_warning' : 'scan_success');
        setFlash(bad ? 'flash-warn' : 'flash-ok');
      }
      setScan(s);
      if (s.status === 'queued' || s.status === 'running') timer = window.setTimeout(poll, 1000);
    }).catch((e) => live && setErr(msg(e)));
    setScan(null); setErr(''); lastStage.current = undefined; announced.current = false; setFlash(''); poll();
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
    <div className="head">
      <h1>{scan.host}</h1>
      <div className="actions">
        <button className="ghost" disabled={recheckBusy} onClick={async () => {
          setRecheckBusy(true); setRecheckErr('');
          try {
            const targets = await api<Target[]>('/targets');
            const tg = targets.find((x) => x.host === scan.host && x.status === 'approved');
            if (!tg) throw new Error(t('rpt_recheck_no_target'));
            playSound('scan_start');
            const r = await api<{ id: number }>('/scans', 'POST', { target_id: tg.id });
            location.hash = `scan/${r.id}`;
          } catch (e) { setRecheckErr(msg(e)); } finally { setRecheckBusy(false); }
        }}>{t('rpt_recheck')}</button>
        <a className="button" href={`/api/scans/${scan.id}/report.pdf`}>{t('rpt_download')}</a>
      </div>
    </div>
    {recheckErr && <p className="error" role="alert">{recheckErr}</p>}
    <section className={`card overview ${flash}`}>
      <ScoreRing score={res.summary.score} />
      <SeverityBars counts={res.summary.counts} active={pick} onPick={setPick} />
    </section>
    <section className="card">
      {aiReport ? <p className="explain"><b>{aiReport.source === 'ai' ? t('find_ai') : t('find_builtin')}:</b> {aiReport.text}</p> : (
        <button className="ghost" onClick={() => api<{ source: string; text: string }>(`/scans/${scan.id}/explain-report`).then(setAiReport).catch((e) => setAiReportErr(msg(e)))}>
          {t('rpt_ai_summary')}
        </button>
      )}
      {aiReportErr && <p className="error" role="alert">{aiReportErr}</p>}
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

export function Settings() {
  const { t } = useLang();
  const [s, setS] = useState<ExperienceSettings>(getSettings());
  useEffect(() => subscribe(setS), []);
  return (<>
    <h1>{t('set_title')}</h1>
    <section className="card">
      <label className="check"><input type="checkbox" checked={s.sound} onChange={(e) => setSettings({ sound: e.target.checked })} />{t('set_sound')}</label>
      <label>{t('set_volume')}
        <input type="range" min={0} max={100} value={Math.round(s.volume * 100)} disabled={!s.sound}
          onChange={(e) => setSettings({ volume: Number(e.target.value) / 100 })}
          onMouseUp={() => playSound('click')} onKeyUp={() => playSound('click')} />
      </label>
      <label className="check"><input type="checkbox" checked={s.notifySound} disabled={!s.sound} onChange={(e) => setSettings({ notifySound: e.target.checked })} />{t('set_notify_sound')}</label>
      <label className="check"><input type="checkbox" checked={s.anim} onChange={(e) => setSettings({ anim: e.target.checked })} />{t('set_anim')}</label>
      <p className="muted">{t('set_hint')}</p>
    </section>
  </>);
}

// Global, delegated UI click/nav sound -- one listener instead of touching
// every button, so new buttons anywhere automatically get the right cue.
function useGlobalUiSound() {
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      const target = e.target as Element | null;
      if (!target) return;
      if (target.closest('nav a, .rows a, a.button')) { playSound('nav'); return; }
      if (target.closest('button:not(:disabled)')) playSound('click');
    };
    document.addEventListener('click', onClick, true);
    return () => document.removeEventListener('click', onClick, true);
  }, []);
}

function AppInner() {
  const { t } = useLang();
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const [navOpen, setNavOpen] = useState(false);
  const route = useRoute();
  const site = useSite();
  const signIn = (u: User) => { setCsrf(u.csrf); setUser(u); };
  useGlobalUiSound();
  useEffect(() => { setNavOpen(false); }, [route]);
  useEffect(() => { api<User>('/me').then(signIn).catch(() => setUser(null)); }, []);
  const resetToken = /^reset\/(.+)$/.exec(route)?.[1];
  if (resetToken) return <ResetPassword token={resetToken} onDone={() => { location.hash = 'login'; }} />;
  if (user === undefined) return <p className="muted pad">{t('dash_loading')}</p>;
  if (!user) {
    if (route === 'login') return <Auth onUser={signIn} />;
    return (<div className="shell"><header><a href="#" className="nolink"><Brand /></a><nav><a href="#about">{t('nav_about')}</a><a href="#login">{t('nav_signin')}</a><LangToggle /></nav></header>
      <main key={route}>{PAGES.includes(route) ? <Page route={route} site={site} /> : <Home site={site} />}</main><Footer /></div>);
  }
  const scanId = /^scan\/(\d+)$/.exec(route)?.[1];
  const historyId = /^history\/(\d+)$/.exec(route)?.[1];
  return (
    <div className="shell">
      <header>
        <Brand />
        <button className="hamburger" aria-label={t('nav_menu')} aria-expanded={navOpen} onClick={() => setNavOpen((v) => !v)}>
          <span /><span /><span />
        </button>
        <nav className={navOpen ? 'open' : ''} onClick={(e) => { if ((e.target as Element).closest('a,button')) setNavOpen(false); }}>
          <a href="#dashboard" aria-current={route === 'dashboard' ? 'page' : undefined}>{t('nav_dashboard')}</a>
          <a href="#targets" aria-current={route === 'targets' ? 'page' : undefined}>{t('nav_targets')}</a>
          <a href="#payment" aria-current={route === 'payment' ? 'page' : undefined}>{t('nav_payment')}</a>
          {user.role === 'admin' && <a href="#admin" aria-current={route === 'admin' ? 'page' : undefined}>{t('nav_admin')}</a>}
          <a href="#settings" aria-current={route === 'settings' ? 'page' : undefined}>{t('nav_settings')}</a>
          <button className="link" onClick={() => api('/logout', 'POST').finally(() => { setUser(null); location.hash = ''; })}>{t('nav_signout')}</button>
          <LangToggle />
        </nav>
      </header>
      <main key={route}>{scanId ? <Report id={Number(scanId)} /> : historyId ? <History id={Number(historyId)} /> : route === 'targets' ? <Targets user={user} /> : route === 'payment' ? <Payment site={site} user={user} /> : route === 'admin' && user.role === 'admin' ? <Admin /> : route === 'settings' ? <Settings /> : PAGES.includes(route) ? <Page route={route} site={site} /> : <><Dashboard /><AdSlot site={site} /></>}</main>
      <Footer />
    </div>
  );
}

export function App() {
  return (<LangProvider><AppInner /></LangProvider>);
}
