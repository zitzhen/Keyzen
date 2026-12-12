// @license AGPL-3.0-only
// Outbound SMTP over a third-party relay.
//
// Workers can open outbound TCP sockets on any port EXCEPT 25
// (https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/).
// So the relay must offer 465 (implicit TLS) or 587 (STARTTLS).
//
// Cost note: the whole exchange is I/O wait, which does not consume CPU time,
// so it fits the Free plan's 10 ms budget. It must still run inside
// ctx.waitUntil() so the HTTP response is not held open for seconds.

const CRLF = '\r\n';

// `cloudflare:sockets` only resolves inside the Workers runtime. Loading it
// lazily keeps this module importable under plain Node for tests, and lets the
// SMTP code be swapped out entirely when SMTP_* is not configured.
let socketImpl = null;

/** Test seam: swap the TCP layer for a fake, or reset it with null. */
export function setSocketImpl(impl) {
  socketImpl = impl;
}

async function sockets() {
  if (socketImpl) return { connect: socketImpl };
  return import('cloudflare:sockets');
}

/** Read a full SMTP reply (handles multi-line `250-...` continuations). */
async function readReply(reader, decoder) {
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) throw new Error('smtp: connection closed');
    buf += decoder.decode(value, { stream: true });
    // A reply ends with "NNN <text>" (space, not hyphen).
    const m = buf.match(/(\d{3}) [^\r\n]*(?:\r\n|$)/);
    if (m) return { code: Number(m[1]), text: buf };
    if (buf.length > 8192) throw new Error('smtp: reply too long');
  }
}

class SmtpSession {
  constructor(socket) {
    this.socket = socket;
    this.writer = socket.writable.getWriter();
    this.reader = socket.readable.getReader();
    this.decoder = new TextDecoder();
  }

  async cmd(line, expect) {
    // The write must be awaited: WritableStream.write resolves only once the
    // chunk is accepted, and reading a reply before the command has actually
    // been flushed can return a stale or missing response.
    await this.writer.write(new TextEncoder().encode(line + CRLF));
    const reply = await readReply(this.reader, this.decoder);
    if (expect && !expect.includes(reply.code)) {
      throw new Error(`smtp: ${line.split(' ')[0]} returned ${reply.code}: ${reply.text.trim()}`);
    }
    return reply;
  }

  async close() {
    try {
      await this.writer.close();
    } catch {
      // already closed
    }
    try {
      this.socket.close();
    } catch {
      // ignore
    }
  }
}

function b64(s) {
  if (typeof btoa === 'function') return btoa(unescape(encodeURIComponent(s)));
  return Buffer.from(s, 'utf8').toString('base64');
}

/**
 * Send one plain-text message.
 *
 * @param {object} cfg  { host, port, user, pass, from }
 * @param {object} mail { to, subject, text }
 */
/**
 * Validate the SMTP configuration before touching the network.
 *
 * Without this, a missing SMTP_PORT reached connect() as NaN and surfaced as
 * "The value cannot be converted because it is not an integer." -- an error
 * about integer conversion that says nothing about which variable is missing,
 * and that arrives after the HTTP response has already returned 202.
 *
 * @param {object} cfg
 * @throws {Error} naming the offending variable
 */
export function validateSmtpConfig(cfg) {
  const missing = [];
  if (!cfg.host) missing.push('SMTP_HOST');
  if (!cfg.from) missing.push('MAIL_FROM');
  if (missing.length > 0) {
    throw new Error(`SMTP is not configured: ${missing.join(', ')} ${missing.length === 1 ? 'is' : 'are'} not set`);
  }

  if (cfg.port === undefined || cfg.port === null || String(cfg.port).trim() === '') {
    throw new Error('SMTP is not configured: SMTP_PORT is not set (expected 465 or 587)');
  }

  const port = Number(cfg.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `SMTP_PORT must be a port number, got ${JSON.stringify(cfg.port)} ` +
        '(expected 465 for implicit TLS or 587 for STARTTLS)'
    );
  }
  if (port === 25) {
    throw new Error('SMTP_PORT 25 is not usable: Workers cannot open outbound connections on port 25');
  }
  return port;
}

export async function sendMail(cfg, mail) {
  // Validate before touching the runtime: a configuration mistake should be
  // reported as one, not as a module-resolution failure that depends on
  // whether `cloudflare:sockets` happens to be importable.
  const port = validateSmtpConfig(cfg);
  const { connect } = await sockets();
  const implicitTls = port === 465;
  const socket = connect(
    { hostname: cfg.host, port },
    { secureTransport: implicitTls ? 'on' : 'starttls' }
  );

  let session = new SmtpSession(socket);
  let active = session;
  let secureSocket = socket;
  try {
    await socket.opened;
    await readReply(active.reader, active.decoder); // 220 greeting

    if (!implicitTls) {
      await active.cmd('EHLO keyzen', [250]);
      await active.cmd('STARTTLS', [220]);
      secureSocket = socket.startTls();
      // startTls() returns a NEW socket; the old one is closed and its streams
      // must not be touched again. Building a fresh session is the only correct
      // move -- reusing the old readers throws "ReadableStream is locked".
      active = new SmtpSession(secureSocket);
      await active.cmd('EHLO keyzen', [250]);
    } else {
      await active.cmd('EHLO keyzen', [250]);
    }

    if (cfg.user) {
      await active.cmd('AUTH LOGIN', [334]);
      await active.cmd(b64(cfg.user), [334]);
      await active.cmd(b64(cfg.pass), [235]);
    }

    await active.cmd(`MAIL FROM:<${cfg.from}>`, [250]);
    await active.cmd(`RCPT TO:<${mail.to}>`, [250, 251]);
    await active.cmd('DATA', [354]);

    const body = [
      `From: ${cfg.from}`,
      `To: ${mail.to}`,
      `Subject: ${mail.subject}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${crypto.randomUUID()}@${cfg.from.split('@')[1] || 'keyzen'}>`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: 8bit',
      '',
      mail.text.replace(/\r?\n/g, CRLF),
    ].join(CRLF);

    await active.cmd(body + CRLF + '.', [250]);
    await active.cmd('QUIT', [221]).catch(() => {});
    return { ok: true };
  } finally {
    await session.close();
  }
}

/** Compose the verification message. */
export function verificationMail({ to, link, siteName, ttlHours }) {
  return {
    to,
    subject: `[${siteName}] Confirm your address to publish a key`,
    text: [
      `Someone submitted ${to} at ${siteName}, asking for it to be published as a`,
      'verified identity on an OpenPGP key.',
      '',
      'If that was you, open the link below to confirm:',
      link,
      '',
      `The link expires in ${ttlHours} hours and can be used once.`,
      'If you did not request this, ignore this message. Nothing will change.',
    ].join('\n'),
  };
}
