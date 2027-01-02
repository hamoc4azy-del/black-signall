import React, { useEffect, useRef, useState } from 'react';
import { api, type SiteConfig } from './api';
import { useLang } from './i18n';

const Icon = ({ d }: { d: string }) => (
  <svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true"><path d={d} fill="currentColor" /></svg>
);
const ICONS = {
  tls: 'M12 1 4 4v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V4l-8-3zm0 2.2 6 2.3v4.5c0 4-2.6 7.7-6 8.9-3.4-1.2-6-4.9-6-8.9V5.5l6-2.3zM11 11V8h2v3h3v2h-3v3h-2v-3H8v-2h3z',
  headers: 'M3 4h18v2H3V4zm0 7h18v2H3v-2zm0 7h12v2H3v-2z',
  dns: 'M12 2 2 7l10 5 10-5-10-5zM2 17l10 5 10-5v-6l-10 5-10-5v6z',
  panel: 'M4 4h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zm0 10h10a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1zm13 1h4v4h-4v-4z',
  shield: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3zm-1.2 13.2L7 11.4l1.4-1.4 2.4 2.4 5-5L17.2 8.8l-6.4 6.4z',
  report: 'M6 2h9l5 5v15a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zm8 1.5V8h4.5L14 3.5zM7 12h10v2H7v-2zm0 4h10v2H7v-2zm0-8h5v2H7V8z',
};

export function CapabilityRow() {
  const { t } = useLang();
  const items: [keyof typeof ICONS, string, string][] = [
    ['tls', t('cap_tls_t'), t('cap_tls_s')],
    ['headers', t('cap_headers_t'), t('cap_headers_s')],
    ['dns', t('cap_dns_t'), t('cap_dns_s')],
    ['panel', t('cap_panel_t'), t('cap_panel_s')],
  ];
  return (
    <div className="caprow">
      {items.map(([k, title, sub]) => (
        <div className="cap" key={k}><div className="cap-icon"><Icon d={ICONS[k]} /></div><b>{title}</b><span>{sub}</span></div>
      ))}
    </div>
  );
}

// Real plan prices and per-plan target limits -- kept in sync by hand with the same
// constants in backend/app/main.py (PLAN_PRICES_EGP / PLAN_TARGET_LIMITS), which is what
// actually validates and enforces them server-side. Never invent a number here that the
// backend wouldn't also charge or allow.
export const PLAN_PRICES_EGP: Record<string, number> = { pro: 99, advanced: 199, business: 399 };
const PLAN_TARGET_LIMITS: Record<string, number> = { free: 3, pro: 10, advanced: 25, business: 100 };

export function useSite() {
  const [site, setSite] = useState<SiteConfig>({ contact_email: '', adsense_client: '', adsense_slot: '', payment_receive_number: '' });
  useEffect(() => { api<SiteConfig>('/config').then(setSite).catch(() => undefined); }, []);
  return site;
}

/** Renders nothing unless approved ads are configured on the server. */
export function AdSlot({ site }: { site: SiteConfig }) {
  const pushed = useRef(false);
  useEffect(() => {
    if (!site.adsense_client || !site.adsense_slot || pushed.current) return;
    pushed.current = true;
    if (!document.querySelector('script[data-adsense]')) {
      const s = document.createElement('script');
      s.async = true; s.crossOrigin = 'anonymous'; s.dataset.adsense = '1';
      s.src = `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${encodeURIComponent(site.adsense_client)}`;
      document.head.appendChild(s);
    }
    try { ((window as unknown as { adsbygoogle: unknown[] }).adsbygoogle ||= []).push({}); } catch { /* blocked by an ad blocker */ }
  }, [site]);
  if (!site.adsense_client || !site.adsense_slot) return null;
  return (
    <aside className="ad" aria-label="Advertisement">
      <small>Advertisement</small>
      <ins className="adsbygoogle ad-unit" data-ad-client={site.adsense_client} data-ad-slot={site.adsense_slot} data-ad-format="auto" data-full-width-responsive="true" />
    </aside>
  );
}

export const Footer = () => {
  const { t } = useLang();
  return (
    <footer className="foot">
      <a href="#about">{t('footer_about')}</a><a href="#contact">{t('footer_contact')}</a>
      <a href="#privacy">{t('footer_privacy')}</a><a href="#terms">{t('footer_terms')}</a>
      <span>{t('footer_rights')}</span>
    </footer>
  );
};

export function Home({ site }: { site: SiteConfig }) {
  const { t } = useLang();
  return (<>
    <section className="hero">
      <img className="hero-logo" src="/static/logo-512.png" alt="BLACK SIGNAL" width={128} height={128} />
      <div className="hero-badge"><Icon d={ICONS.shield} /><span>{t('hero_badge')}</span></div>
      <h1>{t('hero_title_1')} <span className="accent">{t('hero_title_2')}</span></h1>
      <p>{t('hero_p')}</p>
      <div className="actions"><a className="button" href="#login">{t('hero_cta')}</a><a className="button ghost" href="#about">{t('hero_how')}</a></div>
    </section>
    <CapabilityRow />
    <section className="grid3">
      <div className="card glow"><div className="card-icon"><Icon d={ICONS.shield} /></div><h3>{t('card1_t')}</h3><p>{t('card1_p')}</p></div>
      <div className="card glow"><div className="card-icon"><Icon d={ICONS.report} /></div><h3>{t('card2_t')}</h3><p>{t('card2_p')}</p></div>
      <div className="card glow"><div className="card-icon"><Icon d={ICONS.panel} /></div><h3>{t('card3_t')}</h3><p>{t('card3_p')}</p></div>
    </section>
    <h2>{t('checks_title')}</h2>
    <ul className="plain">
      <li>{t('checks_1')}</li><li>{t('checks_2')}</li><li>{t('checks_3')}</li>
      <li>{t('checks_4')}</li><li>{t('checks_5')}</li><li>{t('checks_6')}</li><li>{t('checks_7')}</li>
    </ul>
    <h2>{t('about_how')}</h2>
    <ol className="steps">
      <li><b>{t('about_step1')}</b></li>
      <li><b>{t('about_step2')}</b></li>
      <li><b>{t('about_step3')}</b></li>
    </ol>
    <h2>{t('home_pricing_title')}</h2>
    <p className="muted">{t('home_pricing_sub')}</p>
    <div className="pricing">
      <div className="price-card">
        <h3>{t('pay_plan_free')}</h3>
        <div className="price-amount">{t('home_plan_price_free')}</div>
        <p className="muted">{t('home_plan_sites').replace('{n}', String(PLAN_TARGET_LIMITS.free))}</p>
      </div>
      {(['pro', 'advanced', 'business'] as const).map((p) => (
        <div className="price-card" key={p}>
          <h3>{t(`pay_plan_${p}`)}</h3>
          <div className="price-amount">{t('home_plan_price').replace('{price}', String(PLAN_PRICES_EGP[p]))}</div>
          <p className="muted">{t('home_plan_sites').replace('{n}', String(PLAN_TARGET_LIMITS[p]))}</p>
        </div>
      ))}
    </div>
    <div className="actions"><a className="button" href="#login">{t('home_plan_cta')}</a></div>
    <h2>{t('home_faq_title')}</h2>
    <div className="faq">
      <div className="faq-item"><b>{t('home_faq_q1')}</b><p>{t('home_faq_a1')}</p></div>
      <div className="faq-item"><b>{t('home_faq_q2')}</b><p>{t('home_faq_a2')}</p></div>
      <div className="faq-item"><b>{t('home_faq_q3')}</b><p>{t('home_faq_a3')}</p></div>
    </div>
    <AdSlot site={site} />
  </>);
}

export const About = ({ site }: { site: SiteConfig }) => {
  const { t } = useLang();
  return (<>
    <h1>{t('about_title')}</h1>
    <CapabilityRow />
    <p>{t('about_p')}</p>
    <h2>{t('about_how')}</h2>
    <ol><li>{t('about_step1')}</li><li>{t('about_step2')}</li><li>{t('about_step3')}</li></ol>
    <h2>{t('about_not')}</h2>
    <p>{t('about_not_p')}</p>
    <AdSlot site={site} />
  </>);
};

export const Contact = ({ site }: { site: SiteConfig }) => {
  const { t } = useLang();
  return (<>
    <h1>{t('contact_title')}</h1>
    {site.contact_email
      ? <p>{t('contact_text')} <a href={`mailto:${site.contact_email}`}>{site.contact_email}</a>.</p>
      : <p>{t('contact_not_set')}</p>}
  </>);
};

export const Privacy = ({ site }: { site: SiteConfig }) => {
  const { t } = useLang();
  return (<>
    <h1>{t('privacy_title')}</h1>
    <p className="muted">{t('privacy_updated')}</p>
    <h2>{t('privacy_collect')}</h2>
    <ul><li>{t('privacy_collect_1')}</li>
      <li>{t('privacy_collect_2')}</li>
      <li>{t('privacy_collect_3')}</li>
      <li>{t('privacy_collect_4')}</li></ul>
    <h2>{t('privacy_use')}</h2>
    <p>{t('privacy_use_p')}</p>
    <h2>{t('privacy_where')}</h2>
    <p>{t('privacy_where_p')}</p>
    <h2>{t('privacy_ads')}</h2>
    <p>{site.adsense_client ? t('privacy_ads_on') : t('privacy_ads_off')}</p>
    <h2>{t('privacy_rights')}</h2>
    <p>{t('privacy_rights_p1')}{site.contact_email
      ? <> {t('privacy_rights_p2')} <a href={`mailto:${site.contact_email}`}>{site.contact_email}</a></>
      : <> {t('privacy_rights_p3')}</>}.</p>
  </>);
};

export const Terms = () => {
  const { t } = useLang();
  return (<>
    <h1>{t('terms_title')}</h1>
    <p className="muted">{t('terms_updated')}</p>
    <h2>{t('terms_auth')}</h2><p>{t('terms_auth_p')}</p>
    <h2>{t('terms_accept')}</h2><p>{t('terms_accept_p')}</p>
    <h2>{t('terms_guarantee')}</h2><p>{t('terms_guarantee_p')}</p>
    <h2>{t('terms_changes')}</h2><p>{t('terms_changes_p')}</p>
  </>);
};

export const PAGES = ['about', 'contact', 'privacy', 'terms'];
export function Page({ route, site }: { route: string; site: SiteConfig }) {
  return route === 'about' ? <About site={site} /> : route === 'contact' ? <Contact site={site} /> : route === 'privacy' ? <Privacy site={site} /> : <Terms />;
}
