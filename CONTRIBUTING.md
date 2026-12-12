# Contributing

Thanks for taking the time to look at this. The project is small and the rules
are short.

## Ground rules

**This is a protocol implementation, so claims need evidence.** A change that
says "dirmngr accepts X" should come with either a citation to the GnuPG source,
a link to an HKP draft, or a transcript from an actual run. The documentation in
`docs/` was built that way and should stay that way.

**Do not weaken the publication guarantee.** A key becomes searchable only after
its address has been confirmed. There is no `trust=1` bypass and no plan to add
one. If you need bulk imports, script `request-verify`.

**Do not reintroduce third-party signatures.** They are dropped on purpose;
accepting them brings back certificate flooding. See
[docs/roadmap.md](docs/roadmap.md) for the reasoning.

## Getting started

```bash
git clone <repo>
cd keyzen
npm install
npm test
```

Requirements:

- Node 22 or newer
- `gpg` on `PATH` for the end-to-end tests — they skip automatically if absent
- `openssl` for the STARTTLS test certificate — likewise skipped if absent

## What CI enforces

`.github/workflows/ci.yml` runs on every push and pull request:

| Job | Command | What it catches |
|---|---|---|
| commits | `node scripts/check-commits.mjs` | non-conventional subjects, missing DCO sign-off (pull requests only) |
| tests | `npm test` | logic errors, and the real `gpg` and SMTP journeys |
| build | `npm run build` | broken Astro page or config |
| build guards | `node scripts/check-build.mjs` | missing pages or brand assets, unexpected JS bundles, size budget regressions, `localhost` links, a tab icon that no longer adapts to the colour scheme |
| worker | `wrangler deploy --dry-run` | binding mistakes, oversized bundle |

Run `npm run check` locally to get the test and build jobs in one command. The
commit check runs separately so it can be scoped to your branch:

```bash
node scripts/check-commits.mjs origin/main..HEAD
```

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <subject>

<body>

Signed-off-by: Your Name <you@example.com>
```

The subject is lowercase, imperative, and has no trailing period. Keep it under
72 characters; the body wraps at 72.

**Types in use:** `feat`, `fix`, `docs`, `test`, `ci`, `chore`, `refactor`,
`perf`, `build`, `i18n`, `revert`.

**Scopes** name the part of the tree that changed: `pgp`, `worker`, `site`,
`mail`, `db`, `ci`, `config`, `tools`, `turnstile`. Omit the scope when the
change is repository-wide.

For `ci`, `docs`, `test` and `chore`, the scope is free-form, because those
changes need subdivision the fixed list cannot anticipate: `ci(commits)`,
`docs(deploy)`, `test(e2e)`.

```
feat(worker): refuse short key IDs with 404
fix(mail): rebuild the session after STARTTLS
docs: record the measured dirmngr behaviour
test: cover the full import-to-search journey
```

One commit does one thing. If the subject needs the word "and", it is probably
two commits. A commit should also stand on its own: it must build and its tests
must pass in isolation, because `git bisect` depends on that.

The body explains *why* when the reason is not obvious from the diff. For
anything touching protocol behaviour, cite the evidence.

### Sign-off

Every commit carries a [Developer Certificate of Origin](https://developercertificate.org/)
trailer. Use `git commit -s` to add it. The trailer must match the commit
author. Commits without a valid `Signed-off-by` are rejected.

```bash
git commit -s -m "fix(mail): rebuild the session after STARTTLS"
```

## Tests

New behaviour needs a test. There are four layers, and the right one depends on
what you changed:

| Layer | File | Use when |
|---|---|---|
| Unit | `test/openpgp.test.js` | packet parsing, fingerprinting, index rendering |
| Unit | `test/verify.test.js` | signature verification, including forged-user-ID cases |
| Integration | `test/api.test.js` | routing, HKP responses, status codes, cache headers |
| Integration | `test/verify-email.test.js` | publication states, rate limits, WKD timing |
| Protocol | `test/e2e.test.js` | anything a real `gpg` binary must accept |
| Protocol | `test/mail.test.js` | SMTP behaviour |
| Journey | `test/flow.test.js` | the end-to-end path a user actually walks |

`test/fakes.js` provides in-memory D1 and R2 stand-ins. When you add a query,
extend the fake to match — the fakes are written to mirror the real SQL, and a
divergence there hides bugs rather than catching them.

### Testing SMTP without a relay

`test/smtp-server.js` is a protocol-correct SMTP server, not a stub. It handles
multi-line EHLO, STARTTLS, AUTH LOGIN, and DATA. `test/socket-bridge.js` bridges
`cloudflare:sockets` onto `node:net` so `src/mail.js` runs unmodified under
plain Node.

A mock that returns fixed strings will not catch the bugs that matter here. Two
of the real ones found during development — a discarded `startTls()` return
value, and a duplicate greeting after the TLS upgrade — were invisible to
anything that did not speak the actual protocol.

### Fixtures

Keys in `test/fixtures/` are generated for tests. The SMTP certificate is
generated at test time by `test/make-cert.js` rather than committed, so the
repository never contains a private key that a scanner would flag.

## Brand assets

The favicons, the homepage lockup, and the link-preview image are committed
under `src/site/public/`. Do not edit them by hand: they are generated from the
artwork in the [`keyzen-icon`](https://github.com/zitzhen/keyzen-icon)
repository, which is kept separate so the PSDs are not part of this clone.

```bash
git clone --depth 1 https://github.com/zitzhen/keyzen-icon .icon-src
node scripts/make-site-icons.mjs .icon-src
git add src/site/public
```

`.icon-src/` is ignored. Regeneration is deterministic, so a rerun with no
artwork change produces no diff — if it does, the artwork moved.

The script has to key the lockup out of its black background, and the mark is
white, so two variants come out: one for light backgrounds and one for dark.
`node scripts/check-build.mjs` fails if a page stops referencing either of them,
if the tab icon stops adapting to the colour scheme, or if a referenced asset is
missing — all of which build cleanly and only show up as a blank tab or an
invisible logo in the browser.

## Style

There is no linter configured, and that is deliberate: the codebase is small
enough that consistency comes from reading it. A few conventions are worth
following:

- Comments explain **why**, not what. The diff already shows what changed.
- Prefer explicit over clever. This code runs in a constrained runtime where a
  surprising allocation can cost the CPU budget.
- Comment anything that looks like a bug but is not, especially protocol quirks.
- Keep the Worker bundle small. Every dependency is paid for on every cold start.

## Documentation language

All documentation, code comments, commit messages, and user-facing strings are
in English. Test data may contain non-ASCII text where the test is about UTF-8
handling.

## Security issues

Do not open a public issue for a security problem. Contact the maintainer
directly and give a reproduction. Anything that lets a key be published without
address confirmation, or that lets one key's data overwrite another's, is in
scope.

## License

Contributions are accepted under AGPL-3.0-only, matching [LICENSE](LICENSE).
By submitting a pull request you confirm you have the right to license the work
under those terms.
