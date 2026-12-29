import { build } from 'esbuild';
import { writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
const out = '../backend/app/static';
mkdirSync(out, { recursive: true });
await build({ entryPoints: ['src/main.tsx'], bundle: true, minify: true, outdir: out, entryNames: 'app', define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'linked' });
for (const f of ['logo-128.png', 'logo-512.png', 'favicon.png']) copyFileSync(`assets/${f}`, `${out}/${f}`);
writeFileSync(out + '/index.html', '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BLACK SIGNAL — VULN SCOPE</title><link rel="icon" href="/static/favicon.png"><link rel="stylesheet" href="/static/app.css"></head><body><div id="root"></div><script src="/static/app.js"></script></body></html>\n');
