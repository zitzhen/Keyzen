// @license AGPL-3.0-only
// Bridges `cloudflare:sockets` onto node:net so src/mail.js can be exercised
// by the real test suite. Only the surface that mail.js uses is implemented.

import { connect as netConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';

/**
 * @param {object} defaults
 * @param {boolean} [defaults.rejectUnauthorized] false for the self-signed cert
 * @param {boolean} [defaults.allowPlainTls] accept secureTransport:'on' to plain port
 */
export function makeSocketImpl({ rejectUnauthorized = false } = {}) {
  return (addr, opts = {}) => {
    const { hostname, port } = typeof addr === 'string' ? parseAddr(addr) : addr;
    const mode = opts.secureTransport || 'off';
    let sock;
    let secured = null;

    const openPlain = () => {
      sock = netConnect(Number(port), hostname);
      sock.on('error', () => {});
      return sock;
    };
    const openTls = () => {
      sock = tlsConnect(
        { host: hostname, port: Number(port), rejectUnauthorized },
        () => {}
      );
      sock.on('error', () => {});
      return sock;
    };

    if (mode === 'on') openTls();
    else openPlain();

    const build = (sock) => ({
      // Use a pull-free producer: enqueue from the socket event, not from
      // pull(), because the consumer may read repeatedly without the stream
      // asking again.
      readable: new ReadableStream({
        start(c) {
          sock.on('data', (d) => {
            try { c.enqueue(new Uint8Array(d)); } catch { /* closed */ }
          });
          sock.on('end', () => {
            try { c.close(); } catch { /* already closed */ }
          });
          sock.on('error', (e) => {
            try { c.error(e); } catch { /* already closed */ }
          });
          sock.on('close', () => {
            try { c.close(); } catch { /* already closed */ }
          });
        },
      }),
      writable: new WritableStream({
        write(chunk) { sock.write(Buffer.from(chunk)); },
        close() { sock.end(); },
      }),
      // For 'starttls' the TCP connection is what `opened` reports: TLS is
      // negotiated later, via startTls(). Only 'on' waits for the handshake.
      opened: new Promise((resolve, reject) => {
        if (mode === 'on') {
          sock.once('secureConnect', () => resolve({})).once('error', reject);
        } else {
          sock.once('connect', () => resolve({})).once('error', reject);
        }
      }),
      closed: new Promise((resolve) => sock.once('close', () => resolve())),
      close: () => sock.destroy(),
      startTls() {
        if (mode !== 'starttls') throw new Error('startTls requires secureTransport:starttls');
        secured = tlsConnect(
          { socket: sock, servername: hostname, rejectUnauthorized },
          () => {}
        );
        secured.on('error', () => {});
        return build(secured);
      },
    });

    return build(sock);
  };
}

function parseAddr(str) {
  const m = String(str).match(/^([^:]+):(\d+)$/);
  if (!m) throw new Error(`bad address: ${str}`);
  return { hostname: m[1], port: m[2] };
}
