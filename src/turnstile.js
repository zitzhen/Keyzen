// @license AGPL-3.0-only
// Server-side Turnstile validation.
//
// A widget on the page proves nothing on its own: the token is an opaque string
// that anyone can POST to the form endpoint without completing a challenge. The
// only thing that makes it evidence is calling Siteverify from the server and
// checking the reply.
//
// Two properties shape the code below, both from the Turnstile documentation:
//   - tokens expire after 300 seconds, so a user who leaves the tab open gets a
//     timeout-or-duplicate failure rather than a silent pass
//   - tokens are single use, but reuse detection is eventually consistent, so
//     this is a speed bump for a human, never a defense against a script. The
//     per-network quota is what actually bounds load.

const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

/**
 * Validate one token.
 *
 * @param {object} env     needs TURNSTILE_SECRET
 * @param {object} params  { token, remoteip }
 * @param {Function} [fetchImpl] test seam
 * @returns {Promise<{ok:boolean, reason?:string, skipped?:boolean}>}
 */
export async function verifyTurnstile(env, { token, remoteip }, fetchImpl = fetch) {
  const secret = env.TURNSTILE_SECRET;

  // An unconfigured deployment must not refuse uploads forever, but it must be
  // visible in the response rather than failing silently.
  if (!secret) return { ok: false, reason: 'turnstile-not-configured' };
  if (typeof token !== 'string' || token.length === 0) {
    return { ok: false, reason: 'missing-token' };
  }
  if (token.length > 2048) return { ok: false, reason: 'token-too-long' };

  const body = new FormData();
  body.append('secret', secret);
  body.append('response', token);
  if (remoteip) body.append('remoteip', remoteip);

  let result;
  try {
    const res = await fetchImpl(SITEVERIFY, { method: 'POST', body });
    if (!res.ok) return { ok: false, reason: `siteverify-http-${res.status}` };
    result = await res.json();
  } catch {
    // A network failure must not be read as a pass.
    return { ok: false, reason: 'siteverify-unreachable' };
  }

  if (result.success === true) return { ok: true };

  const codes = Array.isArray(result['error-codes']) ? result['error-codes'] : [];
  return { ok: false, reason: codes[0] || 'rejected' };
}
