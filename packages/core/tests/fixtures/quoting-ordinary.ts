// Ordinary values that are not a plain name, a semver range or a URL, with
// the messages each had before the quoting rule existed (issue 209), recorded
// from 0.23.1's code: [site in quoting-sites.ts, value, messages]. Every one
// prints unchanged.

const INDEX = 'pypi existence: private index skipped';
const INDEX_OPTION = 'pypi existence: index option of a requirements file';
const RESOLVED = 'hygiene: resolved versions';
const AGE = 'publish-age: version';
const SPECIFIER = 'delta: ambiguous lockfile entry, specifier';
const MANAGER = 'workspace link not confirmed: packageManager';
const KEY = 'unknown-package online: pnpm key, unreachable';
const KEY_HOST = 'tamper: pnpm key from another host';

const index = (origin: string, option = '--index-url'): string[] => [
  'requirements.txt: 1 Python name(s) not checked for existence on PyPI, because requirements.txt declares the package index ' +
    `${origin} (${option}). This is a coverage gap, not a safety property`,
];
const resolved = (from: string, to: string): string[] => [
  '"left-pad" is specified as "latest", which pins no version at all. The spec in package.json did not change; the lockfile ' +
    `resolved it from ${from} to ${to}.`,
];
const future = (release: string): string[] => [
  `"${release}" has a publish timestamp of 2026-09-27T00:00:00.000Z, which is in the future; the configured minimum publish ` +
    'age is 7 day(s), so any future-dated publish is refused regardless of the floor.',
];
const ambiguous = (specifier: string): string[] => [
  `ws: specifier "${specifier}" matches 0 of 2 after entries in package-lock.json; using version 9.0.0`,
];
const manager = (declared: string): string[] => [
  `package-lock.json: records "link": true for "ui" (package.json declares "packageManager": "${declared}"), so that name is ` +
    'not treated as a workspace package: a registry dependency or registry lock entry of that name is name-checked like any other',
];
const unreachable = (name: string, encoded: string): string[] => [
  `unknown-package online resolution: could not reach the npm registry for "${name}" (request failed: 400 Bad Request for ` +
    `https://registry.npmjs.org/${encoded}); 1 finding(s) kept their offline severity`,
];
const otherHost = (name: string): string[] => [
  `"${name}" resolves from a url source ("files.example"), a host that is not a registry this project names, and nothing on ` +
    'this scan vouches for the bytes it serves. If it is a private registry you use, declare its host in the project .npmrc ' +
    '(a "registry=" line for the default registry, or an "@scope:registry=" line for a scoped package) and it will be recognised.',
];
const unknown = (name: string): string[] => [
  `"${name}" is not in the known-package corpus built 2026-01-01. It may be hallucinated, or published after that date.`,
];

export const ORDINARY_AS_WRITTEN: ReadonlyArray<[string, string, string[]]> = [
  [INDEX_OPTION, '--no-index', index('no index', '--no-index')],
  [INDEX, 'my wheels', index('my wheels')],
  [INDEX, 'vendor/caf\u00e9 wheels', index('vendor/caf\u00e9 wheels')],
  ['pypi existence: origin a lockfile records', 'acme pypi', ['recorded from index "acme pypi" by uv.lock']],
  [RESOLVED, 'file:vendor/my app/ui.tgz', resolved('file:vendor/my app/ui.tgz', 'file:vendor/my app/ui.tgz.1')],
  [RESOLVED, 'file:vendor/caf\u00e9/ui.tgz', resolved('file:vendor/caf\u00e9/ui.tgz', 'file:vendor/caf\u00e9/ui.tgz.1')],
  [RESOLVED, "file:vendor/it's/ui.tgz", resolved("file:vendor/it's/ui.tgz", "file:vendor/it's/ui.tgz.1")],
  [AGE, 'file:vendor/my app/ui.tgz', future('ws@file:vendor/my app/ui.tgz')],
  [AGE, 'file:vendor/caf\u00e9/ui.tgz', future('ws@file:vendor/caf\u00e9/ui.tgz')],
  [AGE, "file:vendor/it's/ui.tgz", future("ws@file:vendor/it's/ui.tgz")],
  [
    'tamper: tarball of another version',
    'vendor/my app/ui.tgz',
    [
      '"ws" is recorded at version vendor/my app/ui.tgz but resolves to the tarball of version 9.0.0 on the registry host ' +
        '"registry.npmjs.org".',
    ],
  ],
  [
    'deny: lockfile key and version',
    "file:vendor/it's my app/ui.tgz",
    [
      '"event-stream" is on this repository\'s deny list (entry "event-stream"): refused here. Found package-lock.json at ' +
        "node_modules/file:vendor/it's my app/ui.tgz/node_modules/event-stream, version file:vendor/it's my app/ui.tgz.",
      '"event-stream" is on both the deny list and the allow list; allow never clears a denied-package finding, so the ban stands',
    ],
  ],
  ...[
    'github:acme/ui#semver:>=1.0.0',
    'git+https://${GITHUB_TOKEN}:x-oauth-basic@github.com/acme/ui.git',
    '>=1.2.3<9.0.0',
    'workspace:^1.0.0 || ^2.0.0',
    'workspace:>=1.0.0 <2',
    'acme/ui#semver:^1.0.0 || ^2.0.0',
    'patch:typescript@^5.0.0#optional!builtin<compat/typescript>',
    '..\\ui',
    'my ui.tgz',
  ].map((value): [string, string, string[]] => [SPECIFIER, value, ambiguous(value)]),
  ...['pnpm@^9.0.0', 'pnpm@>=9', 'pnpm@*', 'pnpm@9 || 10'].map((value): [string, string, string[]] => [MANAGER, value, manager(value)]),
  [
    'tamper: Python file at a URL',
    'pkg-1!2.0-py3-none-any.whl',
    [
      '"h.example/pkg-1!2.0-py3-none-any.whl" resolves via a url source ("h.example") instead of the registry, on a reference ' +
        'that is not a pinned commit, so the code it installs can change without this manifest changing.',
    ],
  ],
  ['existence: subject', 'excited!', unknown('excited!')],
  ['existence: subject', "jquery(!)~it's*", unknown("jquery(!)~it's*")],
  [KEY, '@files.example/dl/ui-1.0.0+build.5.tgz', unreachable('@files.example/dl/ui-1.0.0+build.5.tgz', '%40files.example%2Fdl%2Fui-1.0.0%2Bbuild.5.tgz')],
  [KEY, '@files.example/dl/ui.tgz?a=1&b=2', unreachable('@files.example/dl/ui.tgz?a=1&b=2', '%40files.example%2Fdl%2Fui.tgz%3Fa%3D1%26b%3D2')],
  [KEY, '@localhost/dl/ui.tgz?a=1', unreachable('@localhost/dl/ui.tgz?a=1', '%40localhost%2Fdl%2Fui.tgz%3Fa%3D1')],
  [KEY_HOST, '@files.example/dl/ui-1.0.0+build.5.tgz', otherHost('@files.example/dl/ui-1.0.0+build.5.tgz')],
  [KEY_HOST, '@localhost/dl/ui.tgz?a=1', otherHost('@localhost/dl/ui.tgz?a=1')],
  // A key or an allowlist entry that is a local path, in a directory with a space.
  [KEY, 'file:../my app/ui.tgz', unreachable('file:../my app/ui.tgz', 'file%3A..%2Fmy%20app%2Fui.tgz')],
  [KEY_HOST, 'file:../my app/ui.tgz', otherHost('file:../my app/ui.tgz')],
  [
    'install-script: pnpm allowlist entry',
    'file:../my app',
    ['"file:../my app" was newly added to pnpm\'s onlyBuiltDependencies allowlist, so pnpm will now run its install scripts.'],
  ],
  [
    'install-script: pnpm allowlist entry, audit',
    'file:../my app',
    [
      '"file:../my app" is in pnpm\'s onlyBuiltDependencies allowlist, so pnpm runs its install scripts; this scan has no earlier ' +
        'revision to compare against, so it cannot say whether that is new.',
    ],
  ],
];
