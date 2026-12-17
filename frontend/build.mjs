import { build } from 'esbuild';
import { writeFileSync, mkdirSync } from 'node:fs';
const out = '../backend/app/static';
mkdirSync(out, { recursive: true });
await build({ entryPoints: ['src/main.tsx'], bundle: true, minify: true, outdir: out, entryNames: 'app', define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'linked' });
writeFileSync(out + '/index.html', '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BLACK SIGNAL — VULN SCOPE</title><link rel="icon" href="data:,"><link rel="stylesheet" href="/static/app.css"></head><body><div id="root"></div><script src="/static/app.js"></script></body></html>\n');
