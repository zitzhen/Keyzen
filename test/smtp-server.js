// @license AGPL-3.0-only
// A small but protocol-correct SMTP server for end-to-end tests.
//
// It is not a stub that blindly answers 250: it parses one command per line,
// enforces the expected order, supports AUTH LOGIN and STARTTLS, and captures
// the DATA body. Real relay behaviour is what exposes bugs in src/mail.js --
// wrong reply codes, broken CRLF handling, or a mid-stream TLS upgrade that
// leaves stale readers behind.

import { createServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';

const CRLF = '\r\n';

export function startSmtpServer({
  port = 0,
  user = 'keyzen',
  pass = 'secret',
  requireAuth = true,
  tls = null, // { key, cert } enables STARTTLS
} = {}) {
  const messages = [];
  let seq = 0;

  const server = createServer((socket) => {
    seq++;
    attach(socket, {
      id: seq,
      relay: { messages },
      cfg: { user, pass, requireAuth, tls },
    });
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        messages,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

/** Wire the SMTP state machine onto a (possibly TLS) socket. */
function attach(socket, session) {
  const { cfg, relay } = session;
  const state = session.state || {
    greeted: false,
    authed: !cfg.requireAuth,
    authUser: null,
    mailFrom: null,
    rcptTo: [],
    secure: false,
  };
  session.state = state;

  let buffer = '';
  let mode = 'command'; // command | auth-user | auth-pass | data

  const send = (line) => socket.write(line + CRLF);

  if (!session.skipGreeting) send('220 fake-smtp ready');
  session.skipGreeting = false;

  socket.on('data', (chunk) => {
    buffer += chunk.toString('utf8');

    for (;;) {
      if (mode === 'data') {
        const end = buffer.indexOf(CRLF + '.' + CRLF);
        if (end === -1) break;
        const raw = buffer.slice(0, end);
        buffer = buffer.slice(end + 3 + CRLF.length);
        relay.messages.push({
          from: state.mailFrom,
          to: state.rcptTo.slice(),
          raw,
          body: stripDotStuffing(raw),
          secure: state.secure,
        });
        state.mailFrom = null;
        state.rcptTo = [];
        mode = 'command';
        send('250 2.0.0 Ok: queued');
        continue;
      }

      const nl = buffer.indexOf(CRLF);
      if (nl === -1) break;
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 2);

      if (mode === 'auth-user') {
        state.authUser = Buffer.from(line, 'base64').toString('utf8');
        mode = 'auth-pass';
        send('334 UGFzc3dvcmQ6');
        continue;
      }
      if (mode === 'auth-pass') {
        const given = Buffer.from(line, 'base64').toString('utf8');
        mode = 'command';
        if (state.authUser === cfg.user && given === cfg.pass) {
          state.authed = true;
          send('235 2.7.0 Authentication successful');
        } else {
          send('535 5.7.8 Authentication credentials invalid');
        }
        continue;
      }

      const spaceAt = line.indexOf(' ');
      const verb = (spaceAt === -1 ? line : line.slice(0, spaceAt)).toUpperCase();
      const arg = spaceAt === -1 ? '' : line.slice(spaceAt + 1);

      switch (verb) {
        case 'EHLO':
        case 'HELO':
          state.greeted = true;
          send('250-fake-smtp');
          if (cfg.tls && !state.secure) send('250-STARTTLS');
          send('250-AUTH LOGIN PLAIN');
          send('250 8BITMIME');
          break;

        case 'STARTTLS': {
          if (!cfg.tls) {
            send('502 5.5.1 STARTTLS not available');
            break;
          }
          if (state.secure) {
            send('503 5.5.1 Already using TLS');
            break;
          }
          send('220 2.0.0 Ready to start TLS');
          // Drop the plaintext listener before handing the socket to TLS.
          socket.removeAllListeners('data');
          const secure = new TLSSocket(socket, {
            isServer: true,
            secureContext: createSecureContext(cfg.tls),
          });
          state.secure = true;
          state.greeted = false;
          state.authed = !cfg.requireAuth;
          // RFC 3207: after STARTTLS the client re-issues EHLO on the secured
          // channel. The server must NOT send another 220 banner.
          session.state = state;
          session.skipGreeting = true;
          attach(secure, session);
          break;
        }

        case 'AUTH':
          if (!arg.toUpperCase().startsWith('LOGIN')) {
            send('504 5.5.4 Unrecognized authentication type');
            break;
          }
          mode = 'auth-user';
          send('334 VXNlcm5hbWU6');
          break;

        case 'MAIL': {
          if (!state.greeted) { send('503 5.5.1 Send EHLO first'); break; }
          if (!state.authed) { send('530 5.7.0 Authentication required'); break; }
          const m = arg.match(/FROM:\s*<([^>]*)>/i);
          state.mailFrom = m ? m[1] : arg;
          state.rcptTo = [];
          send('250 2.1.0 Ok');
          break;
        }

        case 'RCPT': {
          if (!state.mailFrom) { send('503 5.5.1 Need MAIL first'); break; }
          const m = arg.match(/TO:\s*<([^>]*)>/i);
          if (!m) { send('501 5.1.3 Bad recipient'); break; }
          state.rcptTo.push(m[1]);
          send('250 2.1.5 Ok');
          break;
        }

        case 'DATA':
          if (state.rcptTo.length === 0) { send('503 5.5.1 Need RCPT first'); break; }
          mode = 'data';
          send('354 End data with <CR><LF>.<CR><LF>');
          break;

        case 'RSET':
          state.mailFrom = null;
          state.rcptTo = [];
          send('250 2.0.0 Ok');
          break;

        case 'NOOP':
          send('250 2.0.0 Ok');
          break;

        case 'QUIT':
          send('221 2.0.0 Bye');
          socket.end();
          break;

        default:
          send('502 5.5.2 Command not implemented');
      }
    }
  });

  socket.on('error', () => {});
}

/** Undo SMTP dot-stuffing and return just the text body. */
function stripDotStuffing(raw) {
  const sep = raw.indexOf(CRLF + CRLF);
  const body = sep === -1 ? '' : raw.slice(sep + 4);
  return body.replace(/\r\n\.\./g, '\r\n.');
}
