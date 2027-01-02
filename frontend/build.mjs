import { build } from 'esbuild';
import { writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
const out = '../backend/app/static';
mkdirSync(out, { recursive: true });
await build({ entryPoints: ['src/main.tsx'], bundle: true, minify: true, outdir: out, entryNames: 'app', define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'linked' });
for (const f of ['logo-128.png', 'logo-512.png', 'favicon.png']) copyFileSync(`assets/${f}`, `${out}/${f}`);

const SITE_URL = 'https://black-signall.vercel.app';
const TITLE = 'BLACK SIGNAL — VULN SCOPE';
const DESCRIPTION = 'Black Signal scans your website and returns a report you can act on: each finding, what it means for your site, and the exact fix. Written for the person who owns the site, not for a security team.';
const OG_IMAGE = SITE_URL + '/static/og.png';

writeFileSync(out + '/index.html', `<!doctype html><html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${TITLE}</title>
<meta name="description" content="${DESCRIPTION}">
<link rel="canonical" href="${SITE_URL}/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="BLACK SIGNAL">
<meta property="og:title" content="${TITLE}">
<meta property="og:description" content="${DESCRIPTION}">
<meta property="og:url" content="${SITE_URL}/">
<meta property="og:image" content="${OG_IMAGE}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${TITLE}">
<meta name="twitter:description" content="${DESCRIPTION}">
<meta name="twitter:image" content="${OG_IMAGE}">
<link rel="icon" href="/static/favicon.png">
<link rel="stylesheet" href="/static/app.css"></head><body><div id="root"></div><script src="/static/app.js"></script></body></html>\n`);
