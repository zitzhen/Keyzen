// @license AGPL-3.0-only
// Validate wrangler.jsonc against constraints the Cloudflare API enforces at
// deploy time rather than at parse time.
//
// The failure this exists to prevent is expensive: a config the build accepts,
// that CI's dry run accepts, and that the API then rejects minutes into a
// deploy. A dry run does not catch plan-dependent rejections, so it has to be
// checked statically.

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const problems = [];

// Strip line comments so the file can be parsed as plain JSON.
const raw = readFileSync('wrangler.jsonc', 'utf8');
const stripped = raw.replace(/^\s*\/\/.*$/gm, '');

let config;
try {
  config = JSON.parse(stripped);
} catch (e) {
  console.error(`check-config: wrangler.jsonc is not valid JSON: ${e.message}`);
  process.exit(1);
}

// 1. limits.cpu_ms is paid-plan only.
//
// Confirmed against the API: deploying with it on a Free account fails with
// error 100328 after the upload begins. `wrangler deploy --dry-run` does not
// catch it, so it must be caught here.
if (config.limits && 'cpu_ms' in config.limits) {
  problems.push(
    'limits.cpu_ms is set. The Free plan rejects this at deploy time ' +
      '(error 100328). Remove it, or switch the account to a paid plan first.'
  );
}

// 2. Placeholders must not ship. They deploy fine and fail at request time.
const placeholders = [
  ['d1_databases', 'database_id', 'REPLACE_WITH'],
  ['kv_namespaces', 'id', 'REPLACE_WITH'],
];
for (const [section, field, marker] of placeholders) {
  for (const entry of config[section] ?? []) {
    if (typeof entry[field] === 'string' && entry[field].includes(marker)) {
      problems.push(`${section}[].${field} still contains a placeholder (${entry[field]})`);
    }
  }
}

// 3. Workers Cache bills static assets, which is why it is off here. Re-enabling
//    it silently costs one daily request per page view, so it should be a
//    deliberate edit with the comment updated.
if (config.cache?.enabled === true && (config.assets?.directory ?? '') !== '') {
  problems.push(
    'cache.enabled is true alongside static assets. Enabling Workers Cache ' +
      'bills every static asset request at the Worker rate, which costs one ' +
      'daily request per page view on the Free plan. See wrangler.jsonc.'
  );
}

// 4. run_worker_first must stay narrow: on the Free plan a matching request
//    returns 429 when the daily quota is spent instead of falling back to assets.
const rwf = config.assets?.run_worker_first;
if (Array.isArray(rwf)) {
  for (const pattern of rwf) {
    if (pattern === '/*' || pattern === '/') {
      problems.push(`assets.run_worker_first includes "${pattern}", which sends the whole site through the Worker`);
    }
  }
}

// 5. D1 rejects SQL transaction control statements.
//
// D1 is built on Durable Objects and refuses BEGIN/COMMIT/SAVEPOINT through the
// binding and the REST API: "To execute a transaction, please use the
// state.storage.transaction() ... APIs instead". `d1 execute --file` already
// wraps a file in one transaction, so these statements are both illegal and
// redundant. Any .sql file we ship is subject to this.
const TXN_RE = /^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i;
const sqlDirs = ['migrations', '.'];
for (const dir of sqlDirs) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    continue;
  }
  for (const name of entries) {
    if (!name.endsWith('.sql')) continue;
    const path = join(dir, name);
    const lines = readFileSync(path, 'utf8').split('\n');
    lines.forEach((line, i) => {
      // Ignore the inside of a -- comment.
      const code = line.replace(/--.*$/, '');
      if (TXN_RE.test(code)) {
        problems.push(
          `${path}:${i + 1}: SQL transaction control (${code.trim()}). ` +
            'D1 rejects BEGIN/COMMIT; --file already runs in one transaction.'
        );
      }
    });
  }
}

if (problems.length > 0) {
  console.error(`check-config: ${problems.length} problem(s)`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

console.log('check-config: ok');
