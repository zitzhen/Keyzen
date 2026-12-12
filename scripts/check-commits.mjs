// @license AGPL-3.0-only
// Validate commit messages against the project's Conventional Commits rules.
//
// Run over a range in CI; run over HEAD~n..HEAD locally. Kept dependency-free so
// the check costs nothing and cannot break on a lockfile update.
//
// Usage:
//   node scripts/check-commits.mjs              # the current branch vs merge base
//   node scripts/check-commits.mjs origin/main..HEAD

import { execFileSync } from 'node:child_process';

const TYPES = [
  'feat', 'fix', 'docs', 'test', 'ci', 'chore',
  'refactor', 'perf', 'build', 'i18n', 'revert',
];
const SCOPES = new Set(['pgp', 'worker', 'site', 'mail', 'db', 'ci', 'config', 'tools', 'turnstile']);

// Types may contain digits (i18n).
const SUBJECT_RE = /^([a-z][a-z0-9]*)(?:\(([a-z0-9._-]+)\))?: (\S.*)$/;
const MAX_SUBJECT = 72;
const SIGN_OFF_RE = /^Signed-off-by: (.+) <(.+)>$/m;

const range = process.argv[2] || defaultRange();

function defaultRange() {
  // On CI, compare against the base branch. Locally, fall back to the last
  // commit, which is what a contributor is about to push.
  const base = process.env.GITHUB_BASE_REF;
  if (base) {
    try {
      execFileSync('git', ['rev-parse', '--verify', `origin/${base}`], { stdio: 'ignore' });
      return `origin/${base}..HEAD`;
    } catch {
      // fall through
    }
  }
  return 'HEAD~1..HEAD';
}

function git(args, opts = {}) {
  return execFileSync('git', args, { encoding: 'utf8', ...opts });
}

let commits;
try {
  const out = git(['log', '--format=%H%x1f%an%x1f%ae%x1f%B%x1e', range]);
  commits = out
    .split('\x1e')
    .map((c) => c.trim())
    .filter(Boolean)
    .map((c) => {
      const [hash, an, ae, body] = c.split('\x1f');
      return { hash, author: an, email: ae, body: body ?? '' };
    });
} catch {
  console.error(`check-commits: cannot read range ${range}`);
  process.exit(1);
}

const problems = [];

for (const { hash, author, email, body } of commits) {
  const short = hash.slice(0, 8);
  const lines = body.split('\n');
  const subject = (lines[0] ?? '').trim();
  const where = `${short} "${subject.slice(0, 60)}"`;

  // Merge commits are generated, not authored.
  if (subject.startsWith('Merge ')) continue;

  const m = subject.match(SUBJECT_RE);
  if (!m) {
    problems.push(`${where}: subject must be "<type>(<scope>): <subject>"`);
  } else {
    const [, type, scope] = m;
    if (!TYPES.includes(type)) {
      problems.push(`${where}: unknown type "${type}" (allowed: ${TYPES.join(', ')})`);
    }
    // `ci`, `docs` and `test` cover areas that need arbitrary subdivision
    // (ci(commits), docs(deploy), test(e2e)), so their scopes stay free-form.
    const freeScopes = ['ci', 'docs', 'test', 'chore'];
    if (scope && !SCOPES.has(scope) && !freeScopes.includes(type)) {
      problems.push(`${where}: unknown scope "${scope}" (allowed: ${[...SCOPES].join(', ')})`);
    }
    if (subject.length > MAX_SUBJECT) {
      problems.push(`${where}: subject is ${subject.length} chars, limit ${MAX_SUBJECT}`);
    }
    if (subject.endsWith('.')) {
      problems.push(`${where}: subject must not end with a period`);
    }
    const bodyText = subject.replace(SUBJECT_RE, '$3');
    if (/^[A-Z]/.test(bodyText)) {
      problems.push(`${where}: subject should be lowercase after the colon`);
    }
  }

  // The blank line between subject and body is what git tooling keys on.
  if (lines.length > 1 && lines[1] !== '') {
    problems.push(`${where}: second line must be blank`);
  }

  const signOff = body.match(SIGN_OFF_RE);
  if (!signOff) {
    problems.push(`${where}: missing "Signed-off-by:" trailer`);
  } else if (signOff[1].trim() !== author || signOff[2].trim() !== email) {
    problems.push(
      `${where}: Signed-off-by (${signOff[1]} <${signOff[2]}>) does not match author (${author} <${email}>)`
    );
  }

  for (const line of lines) {
    if (line.length > 100) {
      problems.push(`${where}: line exceeds 100 chars: "${line.slice(0, 50)}…"`);
    }
  }
}

if (problems.length > 0) {
  console.error(`check-commits: ${problems.length} problem(s) in ${commits.length} commit(s)`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

console.log(`check-commits: ok (${commits.length} commits)`);
