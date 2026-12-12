// @license AGPL-3.0-only
// Public, non-secret configuration shared by the site and the Worker.
//
// Everything here is safe to publish: these values end up in HTML, in URLs, or
// in the deploy output. Secrets (ADMIN_TOKEN, SMTP_PASS, TURNSTILE_SECRET) live
// only in Cloudflare and must never be added to this file.
//
// Why this file exists at all: Astro inlines PUBLIC_* values at BUILD time.
// wrangler.jsonc `vars` are bound by Wrangler at UPLOAD time, which is after the
// site has already been built, so a site key that existed only in vars produced a
// submission page rendered without its widget. Keeping the default here means a
// plain `git clone && npm run build` produces a working page, with no untracked
// .env required.

/**
 * Turnstile site key.
 *
 * Public by design -- it identifies the widget in the page source, like a
 * reCAPTCHA site key. The matching secret is TURNSTILE_SECRET, set with
 * `wrangler secret put`, and is what actually makes a challenge meaningful.
 *
 * The public test key documented by Cloudflare is
 * `1x00000000000000000000AA` (always passes). This is a real key, so the widget
 * will actually challenge visitors.
 */
export const TURNSTILE_SITEKEY = '0x4AAAAAAGr_dp7FCJLatIZI';
