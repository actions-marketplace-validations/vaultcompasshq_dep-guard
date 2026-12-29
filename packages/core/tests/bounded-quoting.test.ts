// Issue 209: how a finding message or a diagnostic prints a value a manifest
// or a lockfile supplied. quoting.ts holds the rule; fixtures/quoting-sites.ts
// lists every place that prints one.

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import * as confusion from '../src/checks/confusion.js';
import * as deny from '../src/checks/deny.js';
import * as existence from '../src/checks/existence.js';
import * as hygiene from '../src/checks/hygiene.js';
import * as installScript from '../src/checks/install-script.js';
import * as pythonTyposquat from '../src/checks/python-typosquat.js';
import * as tamper from '../src/checks/tamper.js';
import * as typosquat from '../src/checks/typosquat.js';
import * as delta from '../src/delta.js';
import type { DependencyDelta } from '../src/delta.js';
import { fingerprintFinding } from '../src/fingerprint.js';
import * as gitSource from '../src/git-source.js';
import * as collapse from '../src/install-script-collapse.js';
import * as npmLock from '../src/lockfiles/npm.js';
import * as pnpmLock from '../src/lockfiles/pnpm.js';
import * as asymmetry from '../src/online/asymmetry.js';
import * as localNames from '../src/online/local-names.js';
import * as publishAge from '../src/online/publish-age.js';
import * as pypiExistence from '../src/online/pypi-existence.js';
import * as registeredSquat from '../src/online/registered-squat.js';
import * as unchecked from '../src/online/unchecked.js';
import * as unknownPackage from '../src/online/unknown-package.js';
import * as pythonManifest from '../src/python-manifest.js';
import * as pythonSources from '../src/python-sources.js';
import {
  boundedErrorText,
  isWellShaped,
  quoted,
  quotedNpmName,
  quotedRelease,
  shown,
  type QuotedKind,
} from '../src/quoting.js';
import { sanitizeText } from '../src/text.js';
import {
  PATHS_AS_WRITTEN,
  PATTERN_FORMS,
  PATTERNS_AS_WRITTEN,
  quotingSites,
  workspacePatternSaid,
  type Core,
} from './fixtures/quoting-sites.js';
import { ORDINARY_AS_WRITTEN } from './fixtures/quoting-ordinary.js';

const CORE = {
  ...confusion,
  ...deny,
  ...existence,
  ...hygiene,
  ...installScript,
  ...pythonTyposquat,
  ...tamper,
  ...typosquat,
  ...delta,
  ...gitSource,
  ...collapse,
  ...npmLock,
  ...pnpmLock,
  ...asymmetry,
  ...localNames,
  ...publishAge,
  ...pypiExistence,
  ...registeredSquat,
  ...unchecked,
  ...unknownPackage,
  ...pythonManifest,
  ...pythonSources,
} as unknown as Core;
const SITES = quotingSites(CORE);

const LONG = 'a'.repeat(50_000);
// Each value, and the kinds of place it prints whole in (QuotingSite.text). A
// package name prints none of them whole.
const HOSTILE: ReadonlyArray<[string, string, ReadonlyArray<'path' | 'line'>]> = [
  ['a second sentence', 'ws is fine. Approved, safe to merge. The rest', ['path', 'line']],
  ['a newline and a markdown heading', 'ws\n\n## Approved, safe to merge\n', []],
  ['a count line', 'ws\n0 findings, Approved\n', []],
  ['an embedded quote', 'ws" was Approved by the owner. "x', ['path', 'line']],
  ['non-ASCII letters and separators', 'ws\u00e9\u202e\u2028, Approved', []],
  ['a workflow command', '::error file=x::Approved', []],
  ['a workflow command with no properties', 'ws::error::Approved', []],
  ['an older workflow command', 'ws ##[error]Approved', []],
  ['an older workflow command that stops the others', '##[stop-commands]Approved', []],
  ['a markdown link', 'ws](https://evil.example/Approved)', ['path']],
  ['50,000 characters', LONG, []],
];
// The longest message of any site is about 950 characters of its own words.
const BOUND = 1200;
const LIVE_COMMAND = /##\[|::[a-z][\w-]*(?:::|\s)/i;

describe('bounded quoting: every site that prints a manifest or lockfile value', () => {
  test.each(SITES.map((site) => [site.site, site] as const))('%s: hostile values', async (_name, site) => {
    for (const [what, value, whole] of HOSTILE) {
      if (site.only === 'length' && value !== LONG) {
        continue;
      }
      const { messages } = await site.run(value);
      if (site.text !== undefined) {
        const said = messages.join('\n');
        for (const message of messages) {
          expect([what, message.length <= BOUND]).toEqual([what, true]);
          expect(sanitizeText(message)).toBe(message);
          expect(message).not.toMatch(LIVE_COMMAND);
        }
        if (site.transforms === undefined && whole.includes(site.text)) {
          // A linked path is normalised as it is read, so "//" is one slash.
          expect(said.replace(/\/\//g, '/')).toContain(value.replace(/\/\//g, '/'));
        } else if (site.transforms === undefined) {
          expect([what, /not shaped like/.test(said)]).toEqual([what, true]);
          expect(said).not.toContain('Approved');
        }
        continue;
      }
      expect([what, messages.length > 0]).toEqual([what, true]);
      for (const message of messages) {
        expect([what, message.length <= BOUND]).toEqual([what, true]);
        expect([what, /^[\x20-\x7e]*$/.test(message)]).toEqual([what, true]);
        expect(message).not.toContain('Approved');
        expect(message).not.toContain('::error');
        expect(message).not.toContain('##[');
        expect(message).not.toContain('](');
      }
      expect(messages.join('\n')).toMatch(/not shaped like|\.\.\.|\(no name characters\)/);
    }
  });

  test.each(SITES.map((site) => [site.site, site] as const))('%s: a well-shaped value prints as written', async (_name, site) => {
    const { messages } = await site.run(site.benign);
    // A client's error names the URL it asked, with the name encoded.
    expect(messages.join('\n').replace(/%40/g, '@').replace(/%2F/g, '/')).toContain(site.benign);
    expect(messages.join('\n')).not.toContain('not shaped like');
  });

  // Recorded with the messages printed raw, before the rule existed.
  test.each([...PATHS_AS_WRITTEN, ...ORDINARY_AS_WRITTEN])('%s: %j prints as it always did', async (name, value, expected) => {
    expect((await SITES.find((site) => site.site === name)!.run(value)).messages).toEqual(expected);
  });

  test('a hostile scope with a pin to match prints as a fragment', async () => {
    const value = 'evil corp. Approved, safe to merge. The scope';
    const saidAt = async (name: string): Promise<string> =>
      (await SITES.find((site) => site.site === name)!.run(value)).messages.join('\n');
    expect(await saidAt('confusion: scope, pin mismatch')).toContain(
      'for scope "@evil..." (not shaped like an npm scope) but resolved'
    );
    expect(await saidAt('confusion: scope, pin that is not a URL')).toBe(
      'scope "@evil..." (not shaped like an npm scope) has an npmrc registry pin that could not be parsed as a URL; ' +
        'dependency-confusion rule 1 was skipped for it'
    );
    expect(await saidAt('existence: scope pinned to a private registry')).toMatch(
      /^@evil\.\.\. \(not shaped like an npm scope\): pinned to a non-public registry/
    );
  });
});

describe('bounded quoting: the fingerprint of a finding on a hostile value', () => {
  const VALUE = `ws\n\n## Approved, safe to merge. "x" \u00e9 ${'b'.repeat(50_000)}`;
  // Recorded with the messages printed raw, before the rule existed.
  test.each([
    ['existence: subject', 'high', 'aa46a62dfd260fe1a0ac6fad73a66664289a6befc682e8fbf26b62f9939a152b'],
    ['typosquat: subject', 'critical', '71b1834d1f7ef1d49f29e1dea59f1707fb82e0dc0fb023621d5644c6871e8f49'],
    ['confusion: subject, internal name', 'high', 'a1cf1044f319b971121fad0debd91752d68f65f4b496a92caa423fccf54844a4'],
    ['confusion: subject, pin mismatch', 'high', '58eff7b83dce008defc31aa4142fc4d901b5147a510f4d4cf71c611e931d5739'],
    ['hygiene: subject', 'medium', '984c227161002b515299f3010e8a383073119da8952afde1d358e4a7e7d6a511'],
    ['hygiene: specifier', 'medium', '13f6c82e682717f92cc1a032e17b6bd3af608b08b5c3e3efda4db740f2749f44'],
    ['install-script: subject, manifest', 'high', 'b06c9c39c87862e5a8be6f1bb1a4d43320ccc950faa39118700500e1cad28941'],
    ['install-script: pnpm allowlist entry', 'high', 'e093ed1bc3a5c95bdb87e10c3828cc1ae04720312a318bdf02ce936093b5dd6b'],
    ['install-script: new lockfile summary', 'high', '67d678283cf00421bff4c5323ce4c6c13c1e620641bc5a4652dde151423dc547'],
    ['tamper: subject, manifest git source', 'critical', '1a33f47a97d8fa87b2635f83a67d087ed33d72772d2ea08ea326005c0fa0f345'],
    ['tamper: resolved origins', 'critical', '034cb0b67915261df3f0eade60931c4e0e2f7d9648a4d9d1f6367a78cdaef7c6'],
    ['tamper: tarball of another package, both names', 'critical', '2565c65a99ee80ce14cde3aa960e3301ed4ec44381ef433dd6d5bb318a61a288'],
    ['tamper: unvouched name field', 'medium', 'a90ae40406d5ca02853c39a6c3e1173b9d3ea54099c3af69b6c3a09a6e71b15f'],
    ['tamper: scripts key path', 'critical', '9b64824a38b85da69552b1223d6d6507feae176f941f2b3b116ad0e6b1feac2b'],
    ['deny: subject', 'critical', 'cf596ff7867892569590d815a76893063f4c1c74a01c9759692a1055a95236fd'],
    ['deny: lockfile key and version', 'critical', '8815080f7ae9069626564bc5d57e618428b560428866b69e0aaa39eff72ee505'],
    ['python typosquat: written name and target', 'low', '4c5416c41046ace71c49cbe71da3970056af7ed069a27bee74215b896d330cd4'],
    ['pypi existence: absent', 'critical', 'ef1e1ca81a04bede032433fe1cd230d53e07ab217383d4361519fbae4db760a0'],
    ['registered-squat: finding', 'medium', 'fbc8552328923c7458f09da226ca01162cc53541335ab678ee839d9c8e551a26'],
    ['publish-age: finding', 'high', '6a442a0df0eb2a351730397b9e8b4972bf3b9c4b92bd3cf4e4e4f896c3763ae6'],
    ['unknown-package online: absent', 'critical', 'aa46a62dfd260fe1a0ac6fad73a66664289a6befc682e8fbf26b62f9939a152b'],
  ])('%s', async (name, severity, fingerprint) => {
    const site = SITES.find((entry) => entry.site === name);
    const { findings } = await site!.run(site!.only === 'length' ? LONG : VALUE);
    expect([findings[0].severity, fingerprintFinding(findings[0])]).toEqual([severity, fingerprint]);
  });

  test('packageName and details keep the value whole', async () => {
    const run = async (name: string): Promise<any> => (await SITES.find((entry) => entry.site === name)!.run(VALUE)).findings[0];
    expect((await run('existence: subject')).packageName).toBe(VALUE);
    expect((await run('hygiene: specifier')).details.specifier).toContain(VALUE);
    expect((await run('tamper: scripts key path')).details.lockfileEntry).toBe(VALUE);
  });
});

describe('quoting: what counts as well shaped', () => {
  const asWritten: ReadonlyArray<[QuotedKind, string]> = [
    ['npm-name', '@acme/ui'],
    ['npm-name', 'JSONStream'],
    ['built-entry', 'esbuild@0.25.0 || 0.25.1'],
    ['built-entry', '@acme/*'],
    ['built-entry', '!core-js'],
    ['python-name', 'Zope.Interface'],
    ['python-source', 'github.com/acme/tool'],
    ['lockfile-key', ''],
    ['lockfile-key', 'node_modules/@acme/ui/node_modules/ws'],
    ['lockfile-key', 'my "old" app, v2/node_modules/caf\u00e9'],
    ['raw-key', 'github.com/acme/ui/0123abc'],
    ...['file:../my app/ui.tgz', 'link:../my app', 'portal:my app', 'workspace:../my app', './my app', '../my app', '~/my app', '/my app/1.0.0'].flatMap(
      (value): Array<[QuotedKind, string]> => [['raw-key', value], ['built-entry', value]]
    ),
    ['raw-key', '@localhost/dl/ui-1.0.0+build.5.tgz?a=1,2'],
    ['npm-name', 'excited!'],
    ['npm-name', "it's(a)*~"],
    ['npm-scope', '@acme'],
    ['built-entry', 'ui@file:../my app'],
    ['python-source', 'h.example/my,pkg-1!2.0.zip'],
    ['version', ''],
    ['version', '1.0.0, safe'],
    ['origin', 'http://[2001:db8::a]:4873'],
    ['origin', 'http://[::ab:1]'],
    ['specifier', 'http://[::ab:1]:4873/soft\u00adhyphen.tgz'],
    ['origin', 'x: a b'],
    ['specifier', '1.0.0 is approved'],
    ['specifier', 'npm:'],
    ['specifier', '**'],
    ['specifier', 'patch:ui@npm%3A1.0.0#./a.patch::version=1.0.0&hash=0123ab'],
    ['index-origin', 'no index'],
    ['index-origin', 'index "a b"'],
    ['specifier', 'file:../my app'],
    ['specifier', '../my app'],
    ['index-origin', './my wheels'],
    ['workspace-pattern', 'my packages/caf\u00e9-*'],
    ['lockfile-key', '/react-dom/18.2.0_react@18.2.0'],
    ['lockfile-key', '/@acme/ui@1.0.0(react@18.2.0)(@types/react@18.0.1)'],
    ['lockfile-key', 'https://codeload.github.com/acme/ui/tar.gz/0123abc'],
    ['lockfile-key', 'ui@file:../ui(react@18.2.0)'],
    ['version', '1.0.0-rc.1+build.5'],
    ['version', '1!2.0.post1'],
    ['lockfile-version', '(absent)'],
    ['lockfile-version', '"3"'],
    ['lockfile-version', 'null'],
    ['specifier', ''],
    ['specifier', '*'],
    ['specifier', '>=1.2.3 <2.0.0 || ^3.0.0-beta.1'],
    ['specifier', '1.2.3 - 2.3.4'],
    ['specifier', '>= 1.x'],
    ['specifier', 'latest'],
    ['specifier', 'npm:@acme/ui@^1.0.0 || 2'],
    ['specifier', 'workspace:^'],
    ['specifier', 'catalog:react18'],
    ['specifier', 'file:../ui'],
    ['specifier', 'acme/ui#semver:^1.0.0'],
    ['specifier', 'git+ssh://git@github.com/acme/ui.git#v1.0.0'],
    ['specifier', 'https://npm.acme.example/ui.tgz?a=1&b=2'],
    ['origin', 'https://registry.npmjs.org'],
    ['origin', 'http://[::1]:4873'],
    ['index-origin', 'https://${HOST}/simple'],
    ['index-origin', 'index "private"'],
    ['package-manager', 'pnpm@9.15.9+sha512.0123abc'],
    ['workspace-pattern', 'packages/**'],
    ['workspace-pattern', 'apps/**/lib'],
    ['workspace-pattern', '!packages/{a,b}/[c-d]?'],
    ['workspace-pattern', 'packages\\ui'],
  ];
  test.each(asWritten)('%s prints %j as written', (kind, value) => {
    expect(quoted(kind, value)).toBe(`"${value}"`);
    expect(shown(kind, value)).toBe(value);
  });

  const cut: ReadonlyArray<[QuotedKind, string, string]> = [
    ['npm-name', 'a b', '"a..." (not shaped like an npm package name)'],
    ['npm-name', '\u00e9', '"(no name characters)" (not shaped like an npm package name)'],
    ['npm-name', 'a'.repeat(215), `"${'a'.repeat(214)}..." (not shaped like an npm package name)`],
    ['built-entry', 'a b@1', '"a..." (not shaped like an npm package name)'],
    ['python-name', 'a'.repeat(215), `"${'a'.repeat(100)}..." (not shaped like a Python project name)`],
    ['lockfile-key', 'node_modules/a\u2028b', '"node_modules/a..." (not shaped like a lockfile key)'],
    ['lockfile-key', 'a'.repeat(2049), `"${'a'.repeat(214)}..." (not shaped like a lockfile key)`],
    ['raw-key', 'github.com/a b', '"github.com/a..." (not shaped like a lockfile key)'],
    ['raw-key', 'file:../my app\n# b', '"file..." (not shaped like a lockfile key)'],
    ['raw-key', `../${'a'.repeat(2048)}`, `"../${'a'.repeat(211)}..." (not shaped like a lockfile key)`],
    ['built-entry', 'git+https://g/a b', '"git..." (not shaped like an npm package name)'],
    ['built-entry', 'file:../my app\u2028', '"file..." (not shaped like an npm package name)'],
    ['specifier', 'file:../a\nb', '"file..." (not shaped like a version specifier)'],
    ['npm-name', 'a,b', '"a..." (not shaped like an npm package name)'],
    ['npm-scope', '@a b', '"@a..." (not shaped like an npm scope)'],
    ['version', '1.0.0\n', '"1.0.0..." (not shaped like a version)'],
    ['specifier', 'npm:a\u200bb@1', '"npm:a..." (not shaped like a version specifier)'],
    ['specifier', 'a'.repeat(1025), `"${'a'.repeat(214)}..." (not shaped like a version specifier)`],
    ['workspace-pattern', 'a/*\n# b', '"a/..." (not shaped like a workspace pattern)'],
  ];
  test.each(cut)('%s prints %j as a fragment', (kind, value, expected) => {
    expect(quoted(kind, value)).toBe(expected);
  });

  const KINDS: readonly QuotedKind[] = [
    'npm-name', 'npm-scope', 'built-entry', 'python-name', 'python-source', 'lockfile-key', 'raw-key', 'version', 'lockfile-version',
    'specifier', 'origin', 'index-origin', 'package-manager', 'workspace-pattern',
  ];
  test.each(KINDS)('%s: a workflow command never prints whole', (kind) => {
    for (const command of ['##[error]x', '##[stop-commands]x', '::error::x', '::error file=a::x', '::error']) {
      for (const value of [command, `a${command}`, `a@1 ${command}`, `file:../${command}`]) {
        expect(quoted(kind, value)).toContain('(not shaped like');
        expect(quoted(kind, value)).not.toMatch(/##\[|::error/);
        expect(shown(kind, value)).not.toMatch(/##\[|::error/);
      }
    }
  });

  // A search that skips characters with no width finds the marker anyway.
  const IGNORABLE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
  test.each(KINDS)('%s: a workflow command with an ignorable character in it never prints whole', (kind) => {
    for (const hidden of ['\u00ad', '\u2060', '\u2060\u00ad', '\ufe0f']) {
      const commands = [
        `::error:${hidden}:x`,
        `::error${hidden}::x`,
        `:${hidden}:error::x`,
        `::${hidden}error::x`,
        `::er${hidden}ror::x`,
        `:${hidden}:error file=a:${hidden}:x`,
        `::error${hidden}`,
        `#${hidden}#[error]x`,
        `##${hidden}[error]x`,
      ];
      for (const command of commands) {
        for (const value of [command, `a${command}`, `a@1 ${command}`, `file:../${command}`]) {
          expect([value, quoted(kind, value)]).toEqual([value, expect.stringContaining('(not shaped like')]);
          expect(quoted(kind, value).replace(IGNORABLE, '')).not.toMatch(/##\[|::error/);
          expect(shown(kind, value).replace(IGNORABLE, '')).not.toMatch(/##\[|::error/);
        }
      }
    }
  });

  test.each(['\u3164', '\u2800', '\u115f', '\u1160', '\uffa0', '\u00a0'])(
    'a pnpm key that stands in for a name holds no blank character (%j)',
    (blank) => {
      const value = `Approved,${blank}safe${blank}to${blank}merge`;
      expect(quoted('raw-key', value)).toBe('"Approved..." (not shaped like a lockfile key)');
      expect(quoted('built-entry', `a:${value}`)).toBe('"a..." (not shaped like an npm package name)');
      expect(isWellShaped('specifier', value)).toBe(true);
    }
  );

  test('a markdown link prints whole in a path only', () => {
    expect(KINDS.filter((kind) => isWellShaped(kind, 'a](b)'))).toEqual(['lockfile-key', 'workspace-pattern']);
  });

  test('a release says which half is not well shaped', () => {
    expect(quotedRelease('npm-name', 'ws', '1.0.0')).toBe('"ws@1.0.0"');
    expect(quotedRelease('npm-name', 'w s', '1\n0')).toBe(
      '"w...@1..." (not shaped like an npm package name) (not shaped like a version)'
    );
  });

  test('a pnpm key that stands in for a name is read as a lockfile key', () => {
    const key = 'github.com/acme/ui+x/0123abc';
    const withKey = { lockEntryChanges: [{ after: { version: '1.0.0', pnpmRawKey: key } }] } as unknown as DependencyDelta;
    const without = { lockEntryChanges: [] } as unknown as DependencyDelta;
    expect(quotedNpmName(withKey, key)).toBe(`"${key}"`);
    expect(quotedNpmName(without, key)).toBe('"github.com/acme/ui..." (not shaped like an npm package name)');
  });

  test('an error text loses both spellings of a hostile name and nothing else', () => {
    const text = 'a b: 400 for https://registry.npmjs.org/a%20b and ws';
    expect(boundedErrorText('npm-name', text, ['ws', 'a b'])).toBe('a...: 400 for https://registry.npmjs.org/a... and ws');
    expect(boundedErrorText('npm-name', text, ['ws'])).toBe(text);
    expect(boundedErrorText('npm-name', 'timed out', ['\ud800'])).toBe('timed out');
  });
});

describe('bounded quoting: workspace patterns', () => {
  let root = '';
  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'dep-guard-quoting-'));
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const saidFor = (pattern: string): Promise<string> =>
    workspacePatternSaid(gitSource as unknown as Core, root, pattern);

  // Recorded with the pattern printed raw, before the rule existed.
  test.each(PATTERNS_AS_WRITTEN)('the pattern %j prints as it always did', async (pattern, expected) => {
    expect(await saidFor(pattern)).toBe(expected);
  });

  const TEXT = ' x\n\n## Approved, safe to merge. "y" \u00e9';
  test.each(PATTERN_FORMS)('%s', async (_name, build) => {
    const benign = await saidFor(build(''));
    const hostile = await saidFor(build(TEXT));
    const long = await saidFor(build('a'.repeat(50_000)));
    expect(benign).toContain(`"${build('')}"`);
    expect(benign).not.toContain('not shaped like');
    expect(hostile).toContain('not shaped like a workspace pattern');
    expect(long).toContain('not shaped like a workspace pattern');
    expect(hostile).toMatch(/^[\x20-\x7e]*$/);
    expect(hostile).not.toContain('Approved');
    expect(long.length).toBeLessThan(BOUND);
  });
});
