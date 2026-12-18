import React, { useEffect, useRef, useState } from 'react';
import { api, type SiteConfig } from './api';

export function useSite() {
  const [site, setSite] = useState<SiteConfig>({ contact_email: '', adsense_client: '', adsense_slot: '' });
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

export const Footer = () => (
  <footer className="foot">
    <a href="#about">About</a><a href="#contact">Contact</a><a href="#privacy">Privacy Policy</a><a href="#terms">Terms of Service</a>
    <span>© BLACK SIGNAL VULN SCOPE</span>
  </footer>
);

export function Home({ site }: { site: SiteConfig }) {
  return (<>
    <section className="hero">
      <h1>Find the weak spots in your website before attackers do.</h1>
      <p>BLACK SIGNAL VULN SCOPE runs safe, non-destructive security checks on sites you own and explains every finding with evidence and step-by-step fixes.</p>
      <div className="actions"><a className="button" href="#login">Sign in or create an account</a><a className="button ghost" href="#about">How it works</a></div>
    </section>
    <section className="grid3">
      <div className="card"><h3>Prove ownership first</h3><p>You can only scan a domain after proving you control it with a DNS record or a file. No exceptions.</p></div>
      <div className="card"><h3>Evidence, not guesses</h3><p>Each finding shows what was observed, its impact, how to fix it and how to verify the fix. Unconfirmed items are labelled as potential risks.</p></div>
      <div className="card"><h3>Reports you can keep</h3><p>Download a PDF report and compare scans over time in your history.</p></div>
    </section>
    <h2>What we check</h2>
    <ul className="plain"><li>TLS certificate validity and expiry</li><li>HTTP security headers (HSTS, CSP, frame and content-type protection)</li><li>Cookie flags</li><li>Exposed files such as .env and .git</li><li>DNS email protections (SPF, DMARC), CAA and DNSSEC</li><li>CORS and mixed-content problems</li></ul>
    <AdSlot site={site} />
  </>);
}

export const About = ({ site }: { site: SiteConfig }) => (<>
  <h1>About</h1>
  <p>BLACK SIGNAL VULN SCOPE is a website security assessment tool. It performs passive, non-destructive checks of one host's home page and a few fixed paths, then explains the results in plain language.</p>
  <h2>How it works</h2>
  <ol><li>Create an account and add your website.</li><li>Prove you control it with a DNS TXT record or a small text file.</li><li>Start a scan and read the report.</li></ol>
  <h2>What it does not do</h2>
  <p>It does not log in to your site, crawl it, test for injection, or try to exploit anything. A clean report does not mean a site is secure, and the score is only a rough guide.</p>
  <AdSlot site={site} />
</>);

export const Contact = ({ site }: { site: SiteConfig }) => (<>
  <h1>Contact</h1>
  {site.contact_email
    ? <p>For support, security reports or privacy requests, email <a href={`mailto:${site.contact_email}`}>{site.contact_email}</a>.</p>
    : <p>A contact address has not been configured for this site yet.</p>}
</>);

export const Privacy = ({ site }: { site: SiteConfig }) => (<>
  <h1>Privacy Policy</h1>
  <p className="muted">Last updated: December 2026</p>
  <h2>What we collect</h2>
  <ul><li>Your email address and a hashed (Argon2id) password. We never store your password in readable form.</li>
    <li>The websites you add, scan results and reports.</li>
    <li>A session cookie that keeps you signed in. It is strictly necessary for the service.</li>
    <li>An audit log of sign-ins and scans, including your IP address, used for security and abuse prevention.</li></ul>
  <h2>How we use it</h2>
  <p>To run the service, protect it from abuse and show you your own history. We do not sell your data. Your scan data is visible only to your account.</p>
  <h2>Where it is stored</h2>
  <p>On our hosting provider and managed database. Scanned sites receive requests from our servers during a scan.</p>
  <h2>Advertising</h2>
  {site.adsense_client
    ? <p>This site shows ads served by Google AdSense. Google and its partners may use cookies to serve and measure ads. You can manage ad personalisation in your Google ad settings.</p>
    : <p>This site does not currently show advertising. If that changes, this policy will be updated first.</p>}
  <h2>Your rights</h2>
  <p>You can ask to access or delete your account and data{site.contact_email ? <> by emailing <a href={`mailto:${site.contact_email}`}>{site.contact_email}</a></> : ' through the contact page'}.</p>
</>);

export const Terms = () => (<>
  <h1>Terms of Service</h1>
  <p className="muted">Last updated: December 2026</p>
  <h2>Authorized use only</h2>
  <p>You may scan only websites you own or have explicit written permission to test. You are responsible for that authorization. Scanning anyone else's site is prohibited and may be illegal.</p>
  <h2>Acceptable use</h2>
  <p>Do not use the service to attack, overload or disrupt any system, to bypass the ownership check, or to scan internal or private networks. We may rate-limit, suspend or remove accounts that break these rules.</p>
  <h2>No guarantee</h2>
  <p>Results come from automated, limited checks and may contain errors or miss problems. The service is provided as is, without warranties, and a clean report is not proof that a site is secure. To the extent allowed by law, we are not liable for losses arising from its use.</p>
  <h2>Changes</h2>
  <p>We may update these terms. Continued use means you accept the updated terms.</p>
</>);

export const PAGES = ['about', 'contact', 'privacy', 'terms'];
export function Page({ route, site }: { route: string; site: SiteConfig }) {
  return route === 'about' ? <About site={site} /> : route === 'contact' ? <Contact site={site} /> : route === 'privacy' ? <Privacy site={site} /> : <Terms />;
}
