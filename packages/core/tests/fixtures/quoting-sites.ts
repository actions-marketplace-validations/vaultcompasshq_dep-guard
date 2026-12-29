// Every place a finding message or a diagnostic prints a name, key,
// specifier, version or location a manifest or lockfile supplied (issue
// 209). Each site builds the smallest input that reaches that place with
// `value` in it, and hands back what was said. bounded-quoting.test.ts runs
// one hostile set through all of them, so a site added here is held to the
// same rule as the rest.
//
// The checks are passed in rather than imported, so the same table can be
// run against another build when messages are compared before and after.

/* eslint-disable @typescript-eslint/no-explicit-any */
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

export type Core = Record<string, (...args: any[]) => any>;

export interface Said {
  messages: string[];
  findings: any[];
}

export interface QuotingSite {
  site: string;
  // A well-shaped value for this site; its message is pinned as a literal.
  benign: string;
  // 'python' names are validated by the parsers, so only length is open.
  only?: 'length';
  // The value lands in a place that is not a package name: a path or a
  // lockfile key ('path'), or a version, a specifier, an origin and the like
  // ('line'). Any one line of text prints whole there. Without it the value
  // is a package name, held to a name's shape.
  text?: 'path' | 'line';
  // The input is parsed or stripped on its way to the message, so a hostile
  // value may arrive as another one.
  transforms?: true;
  run: (value: string) => Said | Promise<Said>;
}

// Paths a repository or a lockfile can hold, with the message each had before
// the rule existed: [site, value, messages]. Every one prints unchanged.
export const PATHS_AS_WRITTEN: ReadonlyArray<[string, string, string[]]> = [
  [
    'npm lockfile: entry that is not an object',
    'a/node_modules/my app/node_modules/ws',
    ['package-lock.json: packages["node_modules/a/node_modules/my app/node_modules/ws"] is not an object; skipped'],
  ],
  [
    'npm lockfile: entry that is not an object',
    'caf\u00e9/node_modules/ws',
    ['package-lock.json: packages["node_modules/caf\u00e9/node_modules/ws"] is not an object; skipped'],
  ],
  [
    'tamper: unread location path',
    'packages/my app/node_modules/ws',
    [
      '"packages/my app/node_modules/ws" in package-lock.json states where it installs from in a form dep-guard cannot judge ' +
        '(a "resolved" that is not a URL or a link path), so its source was not checked. Regenerate the lockfile with npm.',
    ],
  ],
  [
    'tamper: unread location path',
    'packages/caf\u00e9 (old), "v1"/node_modules/ws',
    [
      '"packages/caf\u00e9 (old), "v1"/node_modules/ws" in package-lock.json states where it installs from in a form dep-guard ' +
        'cannot judge (a "resolved" that is not a URL or a link path), so its source was not checked. Regenerate the lockfile with npm.',
    ],
  ],
  [
    'pnpm lockfile: key with an invalid name',
    'a/b/c',
    ['pnpm-lock.yaml: packages key "a/b/c/x y@1.0.0" did not split into a valid package name ("a/b/c/x y"); skipped'],
  ],
  [
    'deny: skipped pnpm key',
    'file:../my app/event-stream.tgz',
    [
      '"event-stream" is on this repository\'s deny list (entry "event-stream"): refused here. Found pnpm-lock.yaml at ' +
        'file:../my app/event-stream.tgz (an entry the parser skipped).',
      '"event-stream" is on both the deny list and the allow list; allow never clears a denied-package finding, so the ban stands',
    ],
  ],
  [
    'workspace link not confirmed: linked path outside the repository',
    'my \u00fci',
    [
      'package-lock.json: records "link": true for "ui" (it links to "../my \u00fci", outside the repository), so that name is not ' +
        'treated as a workspace package: a registry dependency or registry lock entry of that name is name-checked like any other',
    ],
  ],
  [
    'workspace link not confirmed: linked directory',
    'my \u00fci',
    [
      'package-lock.json: records "link": true for "ui" (this scan read no package.json named "ui" at packages/my \u00fci), so that ' +
        'name is not treated as a workspace package: a registry dependency or registry lock entry of that name is name-checked like any other',
    ],
  ],
  [
    'delta: ambiguous lockfile entry, specifier',
    'file:../my app',
    ['ws: specifier "file:../my app" matches 0 of 2 after entries in package-lock.json; using version 9.0.0'],
  ],
  [
    'pypi existence: private index skipped',
    './my wheels',
    [
      'requirements.txt: 1 Python name(s) not checked for existence on PyPI, because requirements.txt declares the package index ' +
        './my wheels (--index-url). This is a coverage gap, not a safety property',
    ],
  ],
];

// What an audit says, or refuses with, for a root package.json holding one
// workspaces pattern. `root` is an empty directory the caller made.
export async function workspacePatternSaid(core: Core, root: string, pattern: string): Promise<string> {
  await writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'root', version: '1.0.0', workspaces: [pattern] }));
  await mkdir(path.join(root, 'packages', 'a'), { recursive: true });
  return core.loadStates(root, { kind: 'audit' }).then(
    ({ diagnostics }: any) => diagnostics.map((entry: any) => entry.message).join('\n'),
    (err: Error) => err.message
  );
}

export const PATTERN_FORMS: ReadonlyArray<[string, (text: string) => string]> = [
  ['a parent segment', (text) => `packages/../a${text}`],
  ['a path outside', (text) => `../a${text}`],
  ['a dot segment', (text) => `packages/./a${text}`],
  ['glob syntax that is not expanded', (text) => `packages/{a${text}}`],
  ['glob syntax below nothing', (text) => `none/{a${text}}`],
  ['an exclusion', (text) => `!packages/{a${text}}/**/b`],
];

// The same for patterns, as above: [pattern, message].
export const PATTERNS_AS_WRITTEN: ReadonlyArray<[string, string]> = [
  [
    'my packages/./a',
    'workspace pattern "my packages/./a": has a "." segment, which npm maps to no workspace; it was ignored',
  ],
  [
    'caf\u00e9/{a, b}',
    'workspace pattern "caf\u00e9/{a, b}": uses glob syntax this tool does not expand, and "caf\u00e9" has no subdirectories for it to match',
  ],
  [
    '!my packages/{a}/**/b',
    'workspace exclusion "!my packages/{a}/**/b": this tool cannot apply it exactly, so it was not applied and the directories it names were scanned',
  ],
];

const CONFIG = {
  failOn: 'medium',
  allow: [],
  internalScopes: [],
  internalPrefixes: [],
  extraAliases: {},
  ignorePaths: [],
  online: true,
  minAgeDays: 7,
  minAgeAllow: [],
};

const NOW = Date.parse('2026-09-26T00:00:00.000Z');
const FRESH = '2026-09-20T00:00:00.000Z';
const NPM = 'https://registry.npmjs.org';

function corpusWith(overrides: any = {}): any {
  return {
    hasName: () => false,
    topRank: () => null,
    aliasTargets: () => [],
    topNames: [],
    builtAt: '2026-01-01',
    ...overrides,
  };
}

function ctxWith(delta: any = {}, overrides: any = {}): any {
  const { config, ...rest } = overrides;
  return {
    corpus: corpusWith(),
    config: { ...CONFIG, ...config },
    delta: {
      changes: [],
      lockEntryChanges: [],
      onlyBuiltAdded: [],
      lockfileFormat: 'npm',
      lockfilePath: 'package-lock.json',
      hasComparisonBase: true,
      workspaceLocalNames: new Set(),
      diagnostics: [],
      ...delta,
    },
    npmrcRegistryPins: new Map(),
    diagnostics: [],
    allowed: [],
    ...rest,
  };
}

function change(name: string, overrides: any = {}): any {
  return {
    name,
    registryName: name,
    specifier: '1.0.0',
    kind: 'added',
    depType: 'dependencies',
    protocol: 'registry',
    manifestPath: 'package.json',
    ...overrides,
  };
}

function lockChange(name: string, after: any, overrides: any = {}): any {
  return {
    name,
    packageName: name,
    kind: 'added',
    manifestPath: 'package.json',
    lockfilePath: 'package-lock.json',
    after,
    ...overrides,
  };
}

function said(findings: any[], diagnostics: any[] = []): Said {
  return {
    messages: [...findings, ...diagnostics].map((entry) => entry.message as string),
    findings,
  };
}

// A check's findings and what it noted in the context.
function checked(check: (ctx: any) => any[], ctx: any): Said {
  return said(check(ctx), ctx.diagnostics);
}

function typosquatFinding(name: string): any {
  return {
    ruleId: 'typosquat',
    severity: 'low',
    packageName: name,
    message: 'resemblance',
    manifestPath: 'package.json',
    details: {},
  };
}

function unknownFinding(name: string): any {
  return {
    ruleId: 'unknown-package',
    severity: 'high',
    packageName: name,
    message: 'offline',
    manifestPath: 'package.json',
    details: { corpusBuiltAt: '2026-01-01' },
  };
}

const OPEN_DEADLINE = { expired: () => false, remainingMs: () => 1000, budgetMs: 1000 };

function pyInfo(overrides: any = {}): any {
  return {
    kind: 'pyproject',
    exclusions: [],
    unread: [],
    invalidNames: [],
    includes: [],
    index: { wide: [], named: [], perName: [] },
    uvSources: [],
    ...overrides,
  };
}

function pyDep(name: string): any {
  return { name, registryName: name, specifier: '*', depType: 'dependencies', protocol: 'pypi' };
}

function pythonFacts(overrides: any = {}): any {
  return {
    lockNames: [],
    judgedNames: new Set(),
    comparisonNames: new Set(),
    manifests: 1,
    lockfiles: 0,
    unreadableLockfiles: [],
    exclusions: {},
    ...overrides,
  };
}

function sideWith(manifests: any[], lockfile: any = null): any {
  return {
    manifests,
    lockfile,
    onlyBuilt: [],
    npmrcRegistryPins: new Map(),
    npmrcDefaultRegistry: null,
    workspaceLocalNames: new Set(),
  };
}

// The error the registry client raises names the URL it asked.
function registryError(name: string): Error {
  let encoded = '';
  try {
    encoded = encodeURIComponent(name);
  } catch {
    encoded = 'malformed';
  }
  return new Error(`request failed: 400 Bad Request for ${NPM}/${encoded}`);
}

export function quotingSites(core: Core): QuotingSite[] {
  const bump = (name: string, before: any, after: any, extra: any = {}): Said =>
    checked(core.tamperCheck, ctxWith({ lockEntryChanges: [lockChange(name, after, { kind: 'changed', before, ...extra })] }));
  const tarball = (name: string, version: string): string =>
    `${NPM}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`;
  const publishAge = async (value: string, version: string, answer: any, config: any = {}): Promise<Said> => {
    const ctx = ctxWith({ lockEntryChanges: [lockChange(value, { version })] }, { config });
    const findings = await core.findPublishAgeFindings(
      ctx,
      {
        fetchPackument: async () => {
          if (answer instanceof Error) {
            throw answer;
          }
          return answer;
        },
      },
      ctx.diagnostics,
      OPEN_DEADLINE,
      () => NOW
    );
    return said(findings, ctx.diagnostics);
  };
  const deny = (judged: any, entry: any): Said => {
    const ctx = ctxWith(
      {},
      {
        config: { deny: [{ reason: 'refused here', ...entry }], allow: [entry.name] },
        judged: { manifests: [], lockfiles: [], pythonLockfiles: [], lockfileInventory: [], ...judged },
      }
    );
    return checked(core.denyFindings, ctx);
  };
  const npmLockfile = (entries: Array<[string, any]>, extra: any = {}): any => ({
    format: 'npm',
    path: 'package-lock.json',
    entries: new Map(entries.map(([name, entry]) => [name, [entry]])),
    diagnostics: [],
    workspaceLocalNames: new Set(),
    ...extra,
  });

  return [
    // --- the subject name of each npm check -------------------------------
    {
      site: 'existence: subject',
      benign: '@acme/ws-client',
      run: (value) => checked(core.existenceCheck, ctxWith({ changes: [change(value)] })),
    },
    {
      site: 'typosquat: subject',
      benign: 'raect',
      run: (value) =>
        checked(
          core.typosquatCheck,
          ctxWith({ changes: [change(value)] }, { corpus: corpusWith({ aliasTargets: () => ['react'] }) })
        ),
    },
    {
      site: 'confusion: subject, internal name',
      benign: 'acme-billing',
      run: (value) =>
        checked(
          core.confusionCheck,
          ctxWith({ changes: [change(value)] }, { config: { internalPrefixes: [value.slice(0, 1)] } })
        ),
    },
    {
      site: 'confusion: subject, pin mismatch',
      benign: 'billing',
      run: (value) =>
        checked(
          core.confusionCheck,
          ctxWith(
            { lockEntryChanges: [lockChange(`@acme/${value}`, { version: '1.0.0', resolvedUrl: tarball('@acme/billing', '1.0.0') })] },
            { npmrcRegistryPins: new Map([['@acme', 'https://npm.acme.example/']]) }
          )
        ),
    },
    {
      // The scope is written by the change as well, with a pin to match.
      site: 'confusion: scope, pin mismatch',
      benign: 'acme',
      run: (value) =>
        checked(
          core.confusionCheck,
          ctxWith(
            { lockEntryChanges: [lockChange(`@${value}/x`, { version: '1.0.0', resolvedUrl: tarball('@acme/x', '1.0.0') })] },
            { npmrcRegistryPins: new Map([[`@${value}`.split('/')[0], 'https://npm.acme.example/']]) }
          )
        ),
    },
    {
      site: 'confusion: scope, pin that is not a URL',
      benign: 'acme',
      run: (value) =>
        checked(
          core.confusionCheck,
          ctxWith(
            { lockEntryChanges: [lockChange(`@${value}/x`, { version: '1.0.0', resolvedUrl: tarball('@acme/x', '1.0.0') })] },
            { npmrcRegistryPins: new Map([[`@${value}`.split('/')[0], 'not a url']]) }
          )
        ),
    },
    {
      site: 'existence: scope pinned to a private registry',
      benign: 'acme',
      run: (value) =>
        checked(
          core.existenceCheck,
          ctxWith(
            { changes: [change(`@${value}/x`)] },
            { npmrcRegistryPins: new Map([[`@${value}`.split('/')[0], 'https://npm.acme.example/']]) }
          )
        ),
    },
    {
      site: 'hygiene: subject',
      benign: 'left-pad',
      run: (value) => checked(core.hygieneCheck, ctxWith({ changes: [change(value, { specifier: '*' })] })),
    },
    {
      site: 'hygiene: specifier',
      text: 'line',
      benign: '@acme/left-pad',
      run: (value) =>
        checked(
          core.hygieneCheck,
          ctxWith({ changes: [change('left-pad', { specifier: `npm:${value}@*`, protocol: 'alias' })] })
        ),
    },
    {
      site: 'hygiene: resolved versions',
      text: 'line',
      benign: '1.2.3-rc.1+build.5',
      run: (value) =>
        checked(
          core.hygieneCheck,
          ctxWith({
            changes: [
              change('left-pad', {
                specifier: 'latest',
                kind: 'changed',
                specifierHeld: true,
                before: { version: value },
                after: { version: `${value}.1` },
              }),
            ],
          })
        ),
    },
    {
      site: 'install-script: subject, manifest',
      benign: 'esbuild',
      run: (value) =>
        checked(
          core.installScriptCheck,
          ctxWith({ changes: [change(value, { after: { version: '1.0.0', hasInstallScript: true } })] })
        ),
    },
    {
      site: 'install-script: subject, lockfile audit',
      benign: 'esbuild',
      run: (value) =>
        checked(
          core.installScriptCheck,
          ctxWith({
            hasComparisonBase: false,
            lockEntryChanges: [lockChange(value, { version: '1.0.0', hasInstallScript: true })],
          })
        ),
    },
    {
      site: 'install-script: pnpm allowlist entry',
      benign: 'esbuild@0.25.0 || 0.25.1',
      run: (value) =>
        checked(core.installScriptCheck, ctxWith({ lockfileFormat: 'pnpm', onlyBuiltAdded: [value] })),
    },
    {
      site: 'install-script: pnpm allowlist entry, audit',
      benign: '@acme/*',
      run: (value) =>
        checked(
          core.installScriptCheck,
          ctxWith({ lockfileFormat: 'pnpm', onlyBuiltAdded: [value], hasComparisonBase: false })
        ),
    },
    {
      site: 'install-script: suppressed by pairing',
      benign: 'esbuild',
      run: (value) =>
        checked(
          core.installScriptCheck,
          ctxWith({
            lockEntryChanges: [
              lockChange(
                value,
                { version: '3.0.0', hasInstallScript: true },
                {
                  kind: 'changed',
                  beforeCandidates: [{ version: '1.0.0', hasInstallScript: true }, { version: '2.0.0' }],
                }
              ),
            ],
          })
        ),
    },
    {
      site: 'install-script: unknown earlier entry',
      text: 'path',
      benign: 'esbuild',
      run: (value) => {
        const lockPath = `node_modules/${value}`;
        return checked(
          core.installScriptCheck,
          ctxWith({
            lockEntryChanges: [
              lockChange(
                value,
                { version: '1.0.0', hasInstallScript: true, lockPath },
                { kind: 'changed', before: { version: '1.0.0', lockPath } }
              ),
            ],
          })
        );
      },
    },
    {
      site: 'install-script: new lockfile summary',
      benign: 'esbuild',
      run: (value) => {
        const finding = (packageName: string): any => ({
          ruleId: 'install-script',
          severity: 'high',
          packageName,
          message: 'one',
          manifestPath: 'package.json',
          fingerprint: 'x',
          details: { signal: 'added' },
        });
        return said(
          core.collapseInstallScriptFindings([finding(value), finding('zzz-other')], {
            hasComparisonBase: true,
            lockfileWhollyNew: true,
            lockfilePath: 'package-lock.json',
            baseline: new Set(),
          }).findings
        );
      },
    },

    // --- tamper -----------------------------------------------------------
    {
      site: 'tamper: subject, manifest git source',
      benign: '@acme/tool',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ changes: [change(value, { protocol: 'git', specifier: 'git+https://git.example/o/r.git#main' })] })
        ),
    },
    {
      site: 'tamper: source host',
      benign: 'git.example:8443',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({
            changes: [change('tool', { protocol: 'git', specifier: `git+https://${value.replace(/[^a-z0-9.:]/gi, 'x')}/o/r.git` })],
          })
        ),
      only: 'length',
    },
    {
      site: 'tamper: subject, integrity removed',
      benign: 'ws',
      run: (value) => bump(value, { version: '1.0.0', integrity: 'sha512-a' }, { version: '1.0.0' }),
    },
    {
      site: 'tamper: subject, integrity removed, several candidates',
      benign: 'ws',
      run: (value) =>
        bump(value, undefined, { version: '1.0.0' }, {
          beforeCandidates: [
            { version: '1.0.0', integrity: 'sha512-a' },
            { version: '2.0.0', integrity: 'sha512-b' },
          ],
        }),
    },
    {
      site: 'tamper: subject, tarball repointed',
      benign: 'ws',
      run: (value) =>
        bump(
          value,
          { version: '1.0.0', integrity: 'sha512-a', resolvedUrl: `${NPM}/ws/-/ws-1.0.0.tgz` },
          { version: '1.0.0', integrity: 'sha512-b', resolvedUrl: `${NPM}/ws/-/ws-1.0.0-evil.tgz` }
        ),
    },
    {
      site: 'tamper: subject, integrity rewritten',
      benign: 'ws',
      run: (value) => bump(value, { version: '1.0.0', integrity: 'sha512-a' }, { version: '1.0.0', integrity: 'sha512-b' }),
    },
    {
      site: 'tamper: subject, integrity downgraded',
      benign: 'ws',
      run: (value) => bump(value, { version: '1.0.0', integrity: 'sha512-a' }, { version: '1.0.0', integrity: 'sha1-b' }),
    },
    {
      site: 'tamper: subject, integrity rewritten, one location',
      benign: 'ws',
      run: (value) =>
        bump(
          value,
          { version: '1.0.0', integrity: 'sha512-a' },
          { version: '1.0.0', integrity: 'sha512-b', resolvedUrl: `${NPM}/ws/-/ws-1.0.0.tgz` }
        ),
    },
    {
      site: 'tamper: subject, hashless repoint',
      benign: 'ws',
      run: (value) =>
        bump(
          value,
          { version: '1.0.0', resolvedUrl: `${NPM}/ws/-/ws-1.0.0.tgz` },
          { version: '1.0.0', resolvedUrl: `${NPM}/ws/-/ws-1.0.0-evil.tgz` }
        ),
    },
    {
      site: 'tamper: subject, unreadable location',
      benign: 'ws',
      run: (value) =>
        bump(
          value,
          { version: '1.0.0', integrity: 'sha512-a', resolvedUrl: 'vendor/a.tgz' },
          { version: '1.0.0', integrity: 'sha512-b', resolvedUrl: 'vendor/b.tgz' }
        ),
    },
    {
      site: 'tamper: subject, host changed',
      benign: 'ws',
      run: (value) =>
        bump(
          value,
          { version: '1.0.0', resolvedUrl: `${NPM}/ws/-/ws-1.0.0.tgz` },
          { version: '1.0.0', resolvedUrl: 'https://evil.example/ws/-/ws-1.0.0.tgz' }
        ),
    },
    {
      // An opaque URL path keeps its spaces, so an origin can carry a phrase.
      site: 'tamper: resolved origins',
      text: 'line',
      transforms: true,
      benign: 'vendor/ws-1.0.0.tgz',
      // A "#" would start the URL's fragment, which the origin leaves out.
      run: (value) => {
        const text = value.replace(/#/g, '');
        return bump('ws', { version: '1.0.0', resolvedUrl: `vendored:${text}a` }, { version: '1.0.0', resolvedUrl: `vendored:${text}b` });
      },
    },
    {
      site: 'tamper: subject, critical against some candidates',
      benign: 'ws',
      run: (value) =>
        bump(value, undefined, { version: '1.0.0', integrity: 'sha512-c' }, {
          beforeCandidates: [
            { version: '1.0.0', integrity: 'sha512-a' },
            { version: '1.0.0', integrity: 'sha1-b' },
          ],
        }),
    },
    {
      site: 'tamper: subject, unreadable tarball path',
      benign: 'ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ lockEntryChanges: [lockChange(value, { version: '1.0.0', resolvedUrl: `${NPM}/some/where.tgz` })] })
        ),
    },
    {
      site: 'tamper: tarball of another package, both names',
      benign: '@acme/ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({
            lockEntryChanges: [lockChange(value, { version: '1.0.0', resolvedUrl: `${NPM}/${encodeURIComponent(value)}x/-/ws-1.0.0.tgz` })],
          })
        ),
    },
    {
      site: 'tamper: tarball of another version',
      text: 'line',
      transforms: true,
      benign: '1.0.0-rc.1',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({
            lockEntryChanges: [lockChange('ws', { version: value.replace(/:/g, ''), resolvedUrl: `${NPM}/ws/-/ws-9.0.0.tgz` })],
          })
        ),
    },
    {
      site: 'tamper: unvouched name field',
      benign: 'ws-real',
      run: (value) =>
        checked(core.tamperCheck, ctxWith({ lockEntryChanges: [lockChange('ws', { version: '1.0.0', nameField: value })] })),
    },
    {
      site: 'tamper: added lockfile entry, url source',
      benign: 'ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ lockEntryChanges: [lockChange(value, { version: '1.0.0', resolvedUrl: 'https://evil.example/x.tgz' })] })
        ),
    },
    {
      site: 'tamper: added lockfile entry, git source',
      benign: 'ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ lockEntryChanges: [lockChange(value, { resolvedUrl: 'git+https://git.example/o/r.git#main' })] })
        ),
    },
    {
      site: 'tamper: scripts key path',
      text: 'path',
      benign: 'packages/app/node_modules/@acme/ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ lockfileScriptKeys: [{ lockfilePath: 'package-lock.json', entryPath: value, name: 'ws', valueHash: 'h' }] })
        ),
    },
    {
      site: 'tamper: install flag path',
      text: 'path',
      benign: 'node_modules/ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({ lockfileInstallFlagShapes: [{ lockfilePath: 'package-lock.json', entryPath: value, name: 'ws', valueHash: 'h' }] })
        ),
    },
    {
      site: 'tamper: unread location path',
      text: 'path',
      benign: 'node_modules/ws',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({
            lockfileUnreadLocations: [
              { lockfilePath: 'package-lock.json', entryPath: value, name: 'ws', valueHash: 'h', fields: ['resolved'] },
            ],
          })
        ),
    },

    // --- deny -------------------------------------------------------------
    {
      site: 'deny: subject',
      benign: 'tool',
      run: (value) => deny({ lockfiles: [npmLockfile([[`@evil/${value}`, { version: '1.0.0' }]])] }, { name: '@evil/*' }),
    },
    {
      site: 'deny: lockfile key and version',
      text: 'path',
      benign: '1.0.0',
      run: (value) =>
        deny(
          { lockfiles: [npmLockfile([['event-stream', { version: value, lockPath: `node_modules/${value}/node_modules/event-stream` }]])] },
          { name: 'event-stream' }
        ),
    },
    {
      site: 'deny: skipped pnpm key',
      text: 'path',
      benign: 'github.com/evil/event-stream/0123abc',
      run: (value) =>
        deny(
          { lockfiles: [npmLockfile([], { format: 'pnpm', path: 'pnpm-lock.yaml', skippedEntries: [{ key: value, name: 'event-stream' }] })] },
          { name: 'event-stream' }
        ),
    },
    {
      site: 'deny: link entry',
      text: 'path',
      benign: 'tool',
      run: (value) => deny({ lockfiles: [npmLockfile([], { workspaceLinks: [{ name: `@evil/${value}` }] })] }, { name: '@evil/*' }),
    },
    {
      site: 'deny: Python lockfile version',
      text: 'line',
      benign: '1!2.0.post1',
      run: (value) =>
        deny(
          {
            pythonLockfiles: [
              { path: 'uv.lock', format: 'uv', invalidNames: [], entries: [{ written: 'evil', name: 'evil', version: value, source: { kind: 'pypi' } }] },
            ],
          },
          { name: 'pypi:evil' }
        ),
    },

    // --- Python -----------------------------------------------------------
    {
      site: 'python typosquat: written name and target',
      benign: 'Reqeusts',
      only: 'length',
      run: (value) => {
        const name = value.toLowerCase();
        return checked(
          core.pythonTyposquatCheck,
          ctxWith({
            changes: [change(value, { registryName: name, protocol: 'pypi', manifestPath: 'pyproject.toml' })],
            python: pythonFacts({ judgedNames: new Set([name, `${name}x`]), comparisonNames: new Set([`${name}x`]) }),
          })
        );
      },
    },
    {
      site: 'uv workspace source, member covered only by the change',
      benign: 'tool',
      only: 'length',
      run: (value) => {
        const diagnostics: any[] = [];
        const workspace = { members: ['libs/*'], exclude: [] };
        const root = {
          path: 'pyproject.toml',
          deps: [pyDep(value)],
          pnpmOnlyBuilt: [],
          python: pyInfo({ uvSources: [{ dep: value, written: value, sources: [{ kind: 'workspace', value: '' }] }] }),
        };
        const member = { path: 'libs/a/pyproject.toml', deps: [], pnpmOnlyBuilt: [], python: pyInfo({ projectName: value }) };
        core.applyUvSources(
          [root, member],
          { label: null, declarations: () => ({ wide: [], named: [], perName: [] }), workspace: () => undefined, judgedWorkspace: (at: string) => (at === 'pyproject.toml' ? workspace : undefined) },
          diagnostics
        );
        return said([], diagnostics);
      },
    },
    {
      site: 'uv source entry, manifest outside its scope',
      benign: 'tool',
      only: 'length',
      run: (value) => {
        const diagnostics: any[] = [];
        const workspace = { members: ['libs/*'], exclude: [] };
        const root = {
          path: 'pyproject.toml',
          deps: [],
          pnpmOnlyBuilt: [],
          python: pyInfo({ uvSources: [{ dep: value, written: value, sources: [{ kind: 'path', value: 'x' }] }] }),
        };
        const member = { path: 'libs/a/pyproject.toml', deps: [pyDep(value)], pnpmOnlyBuilt: [], python: pyInfo() };
        core.applyUvSources(
          [root, member],
          { label: null, declarations: () => ({ wide: [], named: [], perName: [] }), workspace: () => undefined, judgedWorkspace: (at: string) => (at === 'pyproject.toml' ? workspace : undefined) },
          diagnostics
        );
        return said([], diagnostics);
      },
    },

    // --- the online steps -------------------------------------------------
    {
      site: 'pypi existence: absent',
      benign: 'Not_Real',
      only: 'length',
      run: async (value) => {
        const ctx = ctxWith();
        const name = value.toLowerCase().replace(/_/g, '-');
        const { findings } = await core.checkPypiExistence(
          [{ name, written: value, anchorPath: 'pyproject.toml', source: 'manifest', specifier: '*', depType: 'dependencies', recordedOrigin: null }],
          ctx,
          null,
          { fetchPypiProject: async () => 'absent' },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'pypi existence: unreachable',
      benign: 'not-real',
      only: 'length',
      run: async (value) => {
        const ctx = ctxWith();
        await core.checkPypiExistence(
          [{ name: value, written: value, anchorPath: 'pyproject.toml', source: 'manifest', specifier: '*', depType: 'dependencies', recordedOrigin: null }],
          ctx,
          null,
          {
            fetchPypiProject: async () => {
              throw registryError(value);
            },
          },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'registered-squat: finding',
      benign: '@acme/new-thing',
      run: async (value) => {
        const ctx = ctxWith({ changes: [change(value)] });
        const findings = await core.findRegisteredSquats(
          ctx,
          {
            fetchWeeklyDownloads: async (names: string[]) => ({ counts: new Map(names.map((name) => [name, 1])), noRecord: new Set() }),
            fetchPackument: async () => ({ createdAt: FRESH }),
          },
          ctx.diagnostics,
          OPEN_DEADLINE,
          () => NOW
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'registered-squat: registry unreachable',
      benign: '@acme/new-thing',
      run: async (value) => {
        const ctx = ctxWith({ changes: [change(value)] });
        const findings = await core.findRegisteredSquats(
          ctx,
          {
            fetchWeeklyDownloads: async (names: string[]) => ({ counts: new Map(names.map((name) => [name, 1])), noRecord: new Set() }),
            fetchPackument: async (name: string) => {
              throw registryError(name);
            },
          },
          ctx.diagnostics,
          OPEN_DEADLINE,
          () => NOW
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'registered-squat: downloads unreachable',
      benign: '@acme/new-thing',
      run: async (value) => {
        const ctx = ctxWith({ changes: [change(value)] });
        const findings = await core.findRegisteredSquats(
          ctx,
          {
            fetchWeeklyDownloads: async (names: string[]) => {
              throw registryError(names[0] ?? '');
            },
            fetchPackument: async () => null,
          },
          ctx.diagnostics,
          OPEN_DEADLINE,
          () => NOW
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'registered-squat: private origin',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith({ changes: [change(value)] }, { npmrcDefaultRegistry: 'https://npm.acme.example/' });
        await core.findRegisteredSquats(ctx, {}, ctx.diagnostics, OPEN_DEADLINE, () => NOW);
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'publish-age: finding',
      benign: '@acme/new-thing',
      run: (value) => publishAge(value, '1.0.0', { versionTimes: { '1.0.0': FRESH } }),
    },
    {
      site: 'publish-age: version',
      text: 'line',
      benign: '1.0.0-rc.1',
      run: (value) => publishAge('ws', value, { versionTimes: { [value]: '2026-09-27T00:00:00.000Z' } }),
    },
    {
      site: 'publish-age: version not in the record',
      benign: '@acme/new-thing',
      run: (value) => publishAge(value, '1.0.0', { versionTimes: {} }),
    },
    {
      site: 'publish-age: package unknown',
      benign: '@acme/new-thing',
      run: (value) => publishAge(value, '1.0.0', null),
    },
    {
      site: 'publish-age: allowed release',
      benign: '@acme/new-thing',
      run: (value) => publishAge(value, '1.0.0', { versionTimes: {} }, { minAgeAllow: [`${value}@1.0.0`] }),
    },
    {
      site: 'publish-age: registry unreachable',
      benign: '@acme/new-thing',
      run: (value) => publishAge(value, '1.0.0', registryError(value)),
    },
    {
      site: 'publish-age: private origin',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith({ lockEntryChanges: [lockChange(value, { version: '1.0.0', resolvedUrl: 'https://npm.acme.example/x.tgz' })] });
        await core.findPublishAgeFindings(ctx, {}, ctx.diagnostics, OPEN_DEADLINE, () => NOW);
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'asymmetry: private origin',
      benign: 'raect',
      run: async (value) => {
        const ctx = ctxWith({}, { npmrcDefaultRegistry: 'https://npm.acme.example/' });
        await core.applyTyposquatAsymmetry([typosquatFinding(value)], ctx, {}, ctx.diagnostics);
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'asymmetry: downloads unreachable',
      benign: 'raect',
      run: async (value) => {
        const ctx = ctxWith();
        await core.applyTyposquatAsymmetry(
          [typosquatFinding(value)],
          ctx,
          {
            fetchWeeklyDownloads: async () => {
              throw registryError(value);
            },
          },
          ctx.diagnostics
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'unknown-package online: present',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith();
        const findings = await core.resolveUnknownPackages(
          [unknownFinding(value)],
          ctx,
          { fetchPackument: async () => ({ latestVersion: '1.0.0', unpublished: false, securityHolder: false }) },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'unknown-package online: absent',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith();
        const findings = await core.resolveUnknownPackages(
          [unknownFinding(value)],
          ctx,
          { fetchPackument: async () => null },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said(findings, ctx.diagnostics);
      },
    },
    {
      site: 'unknown-package online: unreachable',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith();
        await core.resolveUnknownPackages(
          [unknownFinding(value)],
          ctx,
          {
            fetchPackument: async () => {
              throw registryError(value);
            },
          },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'unknown-package online: private origin',
      benign: 'new-thing',
      run: async (value) => {
        const ctx = ctxWith({}, { npmrcDefaultRegistry: 'https://npm.acme.example/' });
        await core.resolveUnknownPackages([unknownFinding(value)], ctx, {}, ctx.diagnostics, OPEN_DEADLINE);
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'online: a name this repository defines',
      benign: '@acme/new-thing',
      run: (value) => {
        const diagnostics: any[] = [];
        core.withholdLocalName(ctxWith(), value, 'npm', 'publish-age', 'the "name" of package.json', diagnostics, () => {});
        return said([], diagnostics);
      },
    },
    {
      site: 'online: names not checked',
      benign: '@acme/new-thing',
      run: (value) =>
        said([], [{ message: core.uncheckedMessage([{ name: value, ecosystem: 'npm', step: 'publish-age', reason: 'budget' }]) }]),
    },
    {
      site: 'online: local names not confirmed',
      benign: '@acme/new-thing',
      run: (value) =>
        said([], [
          { message: core.unconfirmedLocalMessage([{ name: value, ecosystem: 'npm', step: 'publish-age', reason: 'local-name-unconfirmed' }]) },
        ]),
    },

    {
      // A pnpm key that stands in for a name: any text with no space in it.
      site: 'unknown-package online: pnpm key, unreachable',
      benign: '@files.example/dl/ui-1.0.0.tgz',
      run: async (value) => {
        const ctx = ctxWith({ lockEntryChanges: [lockChange(value, { version: '1.0.0', pnpmRawKey: value }, { lockfilePath: 'pnpm-lock.yaml' })] });
        await core.resolveUnknownPackages(
          [unknownFinding(value)],
          ctx,
          {
            fetchPackument: async () => {
              throw registryError(value);
            },
          },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'tamper: pnpm key from another host',
      benign: '@files.example/dl/ui-1.0.0.tgz',
      run: (value) =>
        checked(
          core.tamperCheck,
          ctxWith({
            lockfileFormat: 'pnpm',
            lockfilePath: 'pnpm-lock.yaml',
            lockEntryChanges: [
              lockChange(value, { version: '1.0.0', pnpmRawKey: value, resolvedUrl: 'https://files.example/dl/ui-1.0.0.tgz' }, { lockfilePath: 'pnpm-lock.yaml' }),
            ],
          })
        ),
    },
    {
      site: 'tamper: Python file at a URL',
      text: 'line',
      transforms: true,
      benign: 'pkg-1.0-py3-none-any.whl',
      run: (value) => {
        const line = `https://h.example/dl/${value}`;
        const { deps } = core.parsePythonManifest('requirements.txt', `${line}\n`);
        return checked(
          core.tamperCheck,
          ctxWith({ changes: deps.map((dep: any) => ({ ...dep, kind: 'added', manifestPath: 'requirements.txt', python: true })) })
        );
      },
    },

    // --- parser and delta notes -------------------------------------------
    {
      site: 'npm lockfile: unverifiable name, key and field',
      text: 'path',
      benign: 'string-width-cjs',
      run: (value) =>
        said(
          [],
          core.parseNpmLockfile(
            'package-lock.json',
            JSON.stringify({ lockfileVersion: 3, packages: { [`node_modules/${value}`]: { version: '1.0.0', name: `${value}x` } } })
          ).diagnostics
        ),
    },
    {
      site: 'npm lockfile: entry that is not an object',
      text: 'path',
      benign: '@acme/ws',
      run: (value) =>
        said([], core.parseNpmLockfile('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { [`node_modules/${value}`]: 1 } })).diagnostics),
    },
    {
      site: 'pnpm lockfile: key that does not split',
      text: 'path',
      benign: 'no-version-here',
      run: (value) =>
        said([], core.parsePnpmLockfile('pnpm-lock.yaml', JSON.stringify({ lockfileVersion: '6.0', packages: { [value]: {} } })).diagnostics),
    },
    {
      site: 'pnpm lockfile: key with an invalid name',
      benign: 'a/b/c',
      run: (value) =>
        said([], core.parsePnpmLockfile('pnpm-lock.yaml', JSON.stringify({ lockfileVersion: '6.0', packages: { [`${value}/x y@1.0.0`]: {} } })).diagnostics),
      only: 'length',
    },
    {
      site: 'pnpm lockfile: entry that is not a mapping',
      text: 'path',
      benign: 'react-dom@18.2.0(react@18.2.0)',
      run: (value) =>
        said([], core.parsePnpmLockfile('pnpm-lock.yaml', JSON.stringify({ lockfileVersion: '9.0', packages: { [value]: 1 } })).diagnostics),
    },
    {
      site: 'delta: ambiguous lockfile entry, name',
      benign: '@acme/ws',
      run: (value) => ambiguous(core, value, '^3.0.0 || >= 4.0.0 < 5'),
    },
    {
      site: 'delta: ambiguous lockfile entry, specifier',
      text: 'line',
      benign: '^3.0.0 || >= 4.0.0 < 5',
      run: (value) => ambiguous(core, 'ws', value),
    },
    {
      site: 'delta: unknown earlier entry note',
      text: 'path',
      benign: 'ws',
      run: (value) =>
        said([], [
          core.unknownEarlierEntryNote(value, { lockPath: `node_modules/a/node_modules/${value}` }, 'package-lock.json', 'nothing was reported'),
        ]),
    },
    {
      site: 'workspace link not confirmed: name',
      benign: '@acme/ui',
      run: (value) => {
        const diagnostics: any[] = [];
        core.confirmWorkspaceLocalNames(
          [npmLockfile([], { workspaceLocalNames: new Set([value]), workspaceLinks: [{ name: value }] })],
          ['package-lock.json'],
          [],
          diagnostics
        );
        return said([], diagnostics);
      },
    },
    {
      site: 'workspace link not confirmed: packageManager',
      text: 'line',
      benign: 'pnpm@9.15.9+sha512.0123abc',
      run: (value) => {
        const diagnostics: any[] = [];
        core.confirmWorkspaceLocalNames(
          [npmLockfile([], { workspaceLocalNames: new Set(['ui']), workspaceLinks: [{ name: 'ui' }] })],
          ['package-lock.json'],
          [{ path: 'package.json', packageManager: value, deps: [], pnpmOnlyBuilt: [] }],
          diagnostics
        );
        return said([], diagnostics);
      },
    },
    {
      site: 'workspace link not confirmed: linked path outside the repository',
      text: 'path',
      benign: 'ui',
      run: (value) => said([], linkNotes(core, { name: 'ui', resolved: `../${value}` })),
    },
    {
      site: 'workspace link not confirmed: linked directory',
      text: 'path',
      benign: 'ui',
      run: (value) => said([], linkNotes(core, { name: 'ui', resolved: `packages/${value}` })),
    },
    {
      site: 'pypi existence: origin a lockfile records',
      text: 'line',
      benign: 'simple',
      run: (value) =>
        said([], [
          {
            message: core.pypiLocalReason(ctxWith(), {
              name: 'a',
              written: 'a',
              anchorPath: 'uv.lock',
              source: 'lockfile',
              specifier: '*',
              depType: 'dependencies',
              recordedOrigin: `index "${value}"`,
            }),
          },
        ]),
    },
    {
      site: 'pypi existence: private index skipped',
      text: 'line',
      benign: 'https://${HOST}/simple',
      run: async (value) => {
        const ctx = ctxWith();
        await core.checkPypiExistence(
          [{ name: 'a', written: 'a', anchorPath: 'requirements.txt', source: 'manifest', specifier: '*', depType: 'dependencies', recordedOrigin: null }],
          ctx,
          { skipFor: () => ({ origin: value, option: '--index-url', alsoPypi: false, declaredIn: 'requirements.txt' }), lockfileSkip: () => null },
          { fetchPypiProject: async () => 'exists' },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'pypi existence: index option of a requirements file',
      text: 'line',
      transforms: true,
      benign: '--no-index',
      run: async (value) => {
        const [wide] = core.parsePythonManifest('requirements.txt', `${value}\n`).python.index.wide;
        if (wide === undefined) {
          return said([]);
        }
        const ctx = ctxWith();
        await core.checkPypiExistence(
          [{ name: 'a', written: 'a', anchorPath: 'requirements.txt', source: 'manifest', specifier: '*', depType: 'dependencies', recordedOrigin: null }],
          ctx,
          { skipFor: () => ({ ...wide, declaredIn: 'requirements.txt' }), lockfileSkip: () => null },
          { fetchPypiProject: async () => 'exists' },
          ctx.diagnostics,
          OPEN_DEADLINE
        );
        return said([], ctx.diagnostics);
      },
    },
    {
      site: 'pyproject.toml: Poetry dependency that could not be read',
      benign: 'requests',
      only: 'length',
      run: (value) => {
        try {
          core.parsePythonManifest('pyproject.toml', `[tool.poetry.dependencies]\n${value} = 3\n`);
        } catch (err) {
          return said([], [err]);
        }
        return said([]);
      },
    },
  ];
}

function linkNotes(core: Core, link: { name: string; resolved: string }): any[] {
  const diagnostics: any[] = [];
  const lockfile = {
    format: 'npm',
    path: 'package-lock.json',
    entries: new Map(),
    diagnostics: [],
    workspaceLocalNames: new Set([link.name]),
    workspaceLinks: [link],
  };
  core.confirmWorkspaceLocalNames(
    [lockfile],
    ['package-lock.json'],
    [{ path: 'package.json', deps: [], pnpmOnlyBuilt: [] }],
    diagnostics
  );
  return diagnostics;
}

function ambiguous(core: Core, name: string, specifier: string): Said {
  const entries = [
    { version: '8.0.0', integrity: 'sha512-a' },
    { version: '9.0.0', integrity: 'sha512-b' },
  ];
  const lockfile = {
    format: 'npm',
    path: 'package-lock.json',
    entries: new Map([[name, entries]]),
    diagnostics: [],
    workspaceLocalNames: new Set(),
  };
  const manifest = {
    path: 'package.json',
    pnpmOnlyBuilt: [],
    deps: [{ name, registryName: name, specifier, depType: 'dependencies', protocol: 'registry' }],
  };
  const delta = core.computeDelta(sideWith([{ ...manifest, deps: [] }]), sideWith([manifest], lockfile));
  return said([], delta.diagnostics.filter((entry: any) => entry.code === 'delta-ambiguous-lock-entry'));
}
