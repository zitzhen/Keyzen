// @license AGPL-3.0-only
// Guard the static build. Runs in CI after `astro build`.
//
// These are the properties the deployment depends on, not style preferences:
// if the build silently starts emitting a framework bundle, or drops a page,
// the site still "works" locally but the cost and the surface change.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const DIST = 'dist';
const REQUIRED_PAGES = [
  'index.html',
  'docs/index.html',
  'policy/index.html',
  'verify/index.html',
  'search/index.html',
];
const MAX_HTML_BYTES = 120 * 1024; // per page, uncompressed
const MAX_TOTAL_BYTES = 512 * 1024;

const problems = [];
const notes = [];

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

let files;
try {
  files = walk(DIST);
} catch {
  console.error(`check-build: no ${DIST}/ directory. Run "npm run build" first.`);
  process.exit(1);
}

// 1. Every expected page must exist.
for (const page of REQUIRED_PAGES) {
  if (!files.includes(join(DIST, page))) problems.push(`missing page: ${page}`);
}

// 2. No external JavaScript bundles. The site is documentation; a framework
//    bundle would add weight and, more importantly, imply hydration the
//    deployment does not enable.
for (const f of files) {
  if (f.endsWith('.js') || f.endsWith('.mjs')) {
    problems.push(`unexpected JS bundle in output: ${relative(DIST, f)}`);
  }
}

// 3. Size budgets.
let total = 0;
for (const f of files) {
  const size = statSync(f).size;
  total += size;
  if (f.endsWith('.html') && size > MAX_HTML_BYTES) {
    problems.push(`${relative(DIST, f)} is ${(size / 1024).toFixed(1)} KiB (limit ${MAX_HTML_BYTES / 1024} KiB)`);
  }
}
if (total > MAX_TOTAL_BYTES) {
  problems.push(`total output is ${(total / 1024).toFixed(0)} KiB (limit ${MAX_TOTAL_BYTES / 1024} KiB)`);
}

// 4. The submission page must be in one of two consistent states: either the
//    Turnstile widget is rendered with a site key, or the page explicitly says
//    uploads are closed. A half-configured build -- widget script loaded with an
//    empty key -- produces a form that can never be submitted.
const submitPath = join(DIST, 'submit/index.html');
if (files.includes(submitPath)) {
  const html = readFileSync(submitPath, 'utf8');
  const hasWidget = /data-sitekey=""/.test(html) || /data-sitekey="\s*"/.test(html);
  const saysClosed = /Uploads are not open/i.test(html);
  if (hasWidget) {
    problems.push('submit/index.html renders a Turnstile widget with an empty site key');
  }
  if (!saysClosed && !/data-sitekey="0x[^"]+"/.test(html)) {
    problems.push(
      'submit/index.html neither carries a site key nor says uploads are closed; ' +
        'set PUBLIC_TURNSTILE_SITEKEY or build without it deliberately'
    );
  }
}

// 5. The copy must not contradict the shipped feature.
//
// The submission page existed and worked while the homepage still said uploads
// were not accepted. A visitor who stopped at the landing page would never learn
// the feature was there, and nothing in the build caught the mismatch because
// both pages were individually valid.
const homePath = join(DIST, 'index.html');
if (files.includes(homePath) && files.includes(submitPath)) {
  const home = readFileSync(homePath, 'utf8');
  if (/does not accept public uploads/i.test(home)) {
    problems.push(
      'index.html still says uploads are not accepted, but submit/index.html exists'
    );
  }
  if (!/href="\/submit\//.test(home)) {
    problems.push('index.html does not link to the submission page that exists');
  }
}

// 6. No absolute localhost references: they only work in development and break
//    once the Worker serves the site.
for (const f of files.filter((f) => f.endsWith('.html'))) {
  const html = readFileSync(f, 'utf8');
  if (/https?:\/\/(localhost|127\.0\.0\.1)/.test(html)) {
    problems.push(`${relative(DIST, f)} references localhost`);
  }
  if (!/<html[^>]*lang="/.test(html)) {
    problems.push(`${relative(DIST, f)} has no <html lang>`);
  }
}

// 7. Branding must actually be wired up.
//
// Every one of these files is referenced from the layout, and a missing or
// renamed asset does not break the build -- it produces a page that renders
// fine with a blank tab and a broken logo. That is exactly the class of failure
// this script exists to catch, so check the references, not just the files.
const BRAND_ASSETS = [
  'favicon.svg',
  'favicon.ico',
  'favicon-32.png',
  'favicon-16.png',
  'apple-touch-icon.png',
  'logo/logo-on-light.png',
  'logo/logo-on-dark.png',
  'og-image.jpg',
];
for (const asset of BRAND_ASSETS) {
  if (!files.includes(join(DIST, asset))) problems.push(`missing brand asset: ${asset}`);
}

// The homepage shows the lockup instead of a text h1, so the two variants and
// the <picture> that switches between them are what makes it legible in both
// themes. A single variant would be invisible in one of them.
if (files.includes(homePath)) {
  const home = readFileSync(homePath, 'utf8');
  for (const variant of ['logo/logo-on-light.png', 'logo/logo-on-dark.png']) {
    if (!home.includes(variant)) problems.push(`index.html does not reference ${variant}`);
  }
  if (!/<picture[\s\S]{0,400}?prefers-color-scheme/.test(home)) {
    problems.push('index.html logo has no prefers-color-scheme <source>');
  }
  // The mark is an image now; without alt text the page has no accessible name
  // for it, and the h1 would be an empty heading to a screen reader.
  if (!/<h1[^>]*>[\s\S]{0,400}?alt="[^"]+"/.test(home)) {
    problems.push('index.html hero heading has no alt text on the logo');
  }
}

// 8. The tab icon must stay transparent. A white mark on a white plate is
//    invisible in a light tab strip, and an opaque icon would hide the browser's
//    own background in dark mode -- the whole reason the transparent artwork is
//    the one used here.
const svgIcon = join(DIST, 'favicon.svg');
if (files.includes(svgIcon)) {
  const svg = readFileSync(svgIcon, 'utf8');
  if (!/prefers-color-scheme/.test(svg)) {
    problems.push('favicon.svg does not adapt to the colour scheme');
  }
  if (!/base64,/.test(svg)) {
    problems.push('favicon.svg carries no image data');
  }
}

notes.push(`${files.length} files, ${(total / 1024).toFixed(0)} KiB total`);

if (problems.length > 0) {
  console.error('check-build: FAILED');
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

console.log(`check-build: ok (${notes.join(', ')})`);
