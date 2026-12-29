import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ACKNOWLEDGEABLE_LOCKFILE_NAMES, loadConfig } from '../src/config.js';
import { LOCKFILE_FILE_NAMES } from '../src/git-source.js';
import { DepGuardError } from '../src/types.js';

function makeRepo(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'depguard-config-'));
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

describe('loadConfig', () => {
  test('absent config files yield the documented defaults', () => {
    const repoRoot = makeRepo();
    expect(loadConfig(repoRoot)).toEqual({
      failOn: 'medium',
      allow: [],
      internalScopes: [],
      internalPrefixes: [],
      extraAliases: {},
      ignorePaths: [],
      online: false,
      minAgeDays: 7,
      minAgeAllow: [],
      acknowledgedLockfiles: [],
      deny: [],
      denyUnreadAcknowledged: [],
    });
  });

  test('absent config files default online to false', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-config-'));
    expect(loadConfig(dir).online).toBe(false);
  });

  test('online can be turned on in .dep-guard.json', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-config-'));
    writeFileSync(path.join(dir, '.dep-guard.json'), JSON.stringify({ online: true }));
    expect(loadConfig(dir).online).toBe(true);
  });

  test('a non-boolean online value throws config-invalid', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-config-'));
    writeFileSync(path.join(dir, '.dep-guard.json'), JSON.stringify({ online: 'yes' }));
    expect(() => loadConfig(dir)).toThrow(/online.*must be a boolean/);
  });

  test('reads values from .dep-guard.json', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({
        failOn: 'high',
        allow: ['left-pad'],
        internalScopes: ['@acme'],
        internalPrefixes: ['acme-'],
        extraAliases: { foo: ['bar'] },
        ignorePaths: ['vendor/'],
      }),
    });
    expect(loadConfig(repoRoot)).toEqual({
      failOn: 'high',
      allow: ['left-pad'],
      internalScopes: ['@acme'],
      internalPrefixes: ['acme-'],
      extraAliases: { foo: ['bar'] },
      ignorePaths: ['vendor/'],
      online: false,
      minAgeDays: 7,
      minAgeAllow: [],
      acknowledgedLockfiles: [],
      deny: [],
      denyUnreadAcknowledged: [],
    });
  });

  test('an absent .dep-guard.json but present .dep-guard.local.json still resolves', () => {
    const repoRoot = makeRepo({
      '.dep-guard.local.json': JSON.stringify({ failOn: 'low' }),
    });
    expect(loadConfig(repoRoot).failOn).toBe('low');
  });

  // Shallow merge, local wins: a key present in both files takes the local
  // value; a key present only in the base file survives the overlay.
  test('the local config overlay wins over the base config for a shared key', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ failOn: 'high', allow: ['left-pad'] }),
      '.dep-guard.local.json': JSON.stringify({ failOn: 'low' }),
    });
    const config = loadConfig(repoRoot);
    expect(config.failOn).toBe('low');
    expect(config.allow).toEqual(['left-pad']);
  });

  test('allow supports an exact name and a "@scope/*" pattern together', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ allow: ['left-pad', '@acme/*'] }),
    });
    expect(loadConfig(repoRoot).allow).toEqual(['left-pad', '@acme/*']);
  });

  test('an unknown key in the base config throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ notARealKey: true }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
      throw new Error('expected loadConfig to throw');
    } catch (error) {
      expect(error).toBeInstanceOf(DepGuardError);
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('an unknown key in the local overlay throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({}),
      '.dep-guard.local.json': JSON.stringify({ notARealKey: true }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('an invalid failOn value throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ failOn: 'catastrophic' }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test.each(['critical', 'high', 'medium', 'low', 'none'])('failOn "%s" is accepted', (failOn) => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ failOn }) });
    expect(loadConfig(repoRoot).failOn).toBe(failOn);
  });

  test('a non-array allow value throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ allow: 'left-pad' }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('an allow array containing a non-string throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ allow: ['left-pad', 42] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('internalScopes must be a string array', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ internalScopes: { '@acme': true } }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('ignorePaths must be a string array', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ ignorePaths: [1, 2] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('minAgeDays defaults to 7', () => {
    const repoRoot = makeRepo();
    expect(loadConfig(repoRoot).minAgeDays).toBe(7);
  });

  test('minAgeDays can be overridden in .dep-guard.json', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ minAgeDays: 14 }) });
    expect(loadConfig(repoRoot).minAgeDays).toBe(14);
  });

  test('minAgeDays of 0 is accepted (only future-dated publishes are refused)', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ minAgeDays: 0 }) });
    expect(loadConfig(repoRoot).minAgeDays).toBe(0);
  });

  test('a negative minAgeDays throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ minAgeDays: -1 }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('a non-integer minAgeDays throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ minAgeDays: 1.5 }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a non-numeric minAgeDays throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ minAgeDays: '7' }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('minAgeAllow defaults to an empty array', () => {
    const repoRoot = makeRepo();
    expect(loadConfig(repoRoot).minAgeAllow).toEqual([]);
  });

  // onlineBudgetMs (issue #75): unset by default, so scan.ts can tell "no
  // opinion configured" apart from an explicit override and pick between
  // the hook default and the much larger pull-request default itself.
  // onlineUnchecked (0.16.0, audit B2): "fail" or "note", absent by default
  // (which reads as "fail"); anything else is invalid config.
  test.each(['fail', 'note'])('onlineUnchecked %s is accepted', (value) => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineUnchecked: value }) });
    expect(loadConfig(repoRoot).onlineUnchecked).toBe(value);
  });

  test.each([['off'], [true], [0]])('onlineUnchecked %p is refused as config-invalid', (value) => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineUnchecked: value }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('onlineUnchecked is undefined by default', () => {
    expect(loadConfig(makeRepo()).onlineUnchecked).toBeUndefined();
  });

  test('onlineBudgetMs is undefined by default', () => {
    const repoRoot = makeRepo();
    expect(loadConfig(repoRoot).onlineBudgetMs).toBeUndefined();
  });

  test('onlineBudgetMs can be set in .dep-guard.json', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineBudgetMs: 60000 }) });
    expect(loadConfig(repoRoot).onlineBudgetMs).toBe(60000);
  });

  test('onlineBudgetMs of 0 is accepted (no online time at all)', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineBudgetMs: 0 }) });
    expect(loadConfig(repoRoot).onlineBudgetMs).toBe(0);
  });

  test('a negative onlineBudgetMs throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineBudgetMs: -1 }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('a non-integer onlineBudgetMs throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineBudgetMs: 1.5 }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a non-numeric onlineBudgetMs throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ onlineBudgetMs: '60000' }) });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('minAgeAllow accepts exact name@version strings, scoped and unscoped', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({
        minAgeAllow: ['left-pad@1.0.0', '@acme/widget@2.3.4'],
      }),
    });
    expect(loadConfig(repoRoot).minAgeAllow).toEqual(['left-pad@1.0.0', '@acme/widget@2.3.4']);
  });

  test('a minAgeAllow entry with no version half throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ minAgeAllow: ['left-pad'] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('a scoped minAgeAllow entry with no version half throws config-invalid', () => {
    // The scope's own leading "@" must not be mistaken for the name@version
    // separator -- "@acme/widget" alone has no version half either.
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ minAgeAllow: ['@acme/widget'] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a non-array minAgeAllow value throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ minAgeAllow: 'left-pad@1.0.0' }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a minAgeAllow entry with a caret range throws config-invalid', () => {
    // An entry has to name one exact release, never a range -- "^1.2.3"
    // would silence every future release matching that range too, the same
    // much-bigger-door problem a bare name has.
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ minAgeAllow: ['left-pad@^1.2.3'] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('a minAgeAllow entry with an "x" wildcard range throws config-invalid', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ minAgeAllow: ['left-pad@1.x'] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('extraAliases must be an object', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ extraAliases: ['not', 'an', 'object'] }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('an extraAliases entry must be an array of strings', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ extraAliases: { foo: 'bar' } }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a prototype-polluting extraAliases key is rejected', () => {
    // Written as a raw JSON string rather than JSON.stringify(objectLiteral):
    // `{ __proto__: [...] }` as a JS object literal sets the prototype
    // instead of creating an own "__proto__" property, which would not
    // exercise this path at all.
    const repoRoot = makeRepo({
      '.dep-guard.json': '{"extraAliases":{"__proto__":["bar"]}}',
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('a constructor extraAliases key is rejected', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ extraAliases: { constructor: ['bar'] } }),
    });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  test('malformed JSON throws config-invalid rather than a raw parse error', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': '{ not json' });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    try {
      loadConfig(repoRoot);
    } catch (error) {
      expect((error as DepGuardError).code).toBe('config-invalid');
    }
  });

  test('a JSON array instead of an object throws config-invalid', () => {
    const repoRoot = makeRepo({ '.dep-guard.json': '[1, 2, 3]' });
    expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
  });

  // If DEFAULT_CONFIG's array/object fields were reused by reference
  // across calls, mutating one caller's result would pollute every later
  // loadConfig() call that fell back to a default.
  test('default array and object fields are not shared by reference across calls', () => {
    const repoRootA = makeRepo();
    const repoRootB = makeRepo();
    const configA = loadConfig(repoRootA);
    configA.allow.push('should-not-leak');
    configA.internalScopes.push('@should-not-leak');
    configA.internalPrefixes.push('should-not-leak-');
    configA.ignorePaths.push('should-not-leak/');
    configA.extraAliases.leak = ['should-not-leak'];

    const configB = loadConfig(repoRootB);
    expect(configB.allow).toEqual([]);
    expect(configB.internalScopes).toEqual([]);
    expect(configB.internalPrefixes).toEqual([]);
    expect(configB.ignorePaths).toEqual([]);
    expect(configB.extraAliases).toEqual({});
  });

  // allow refuses a bare star on the stated grounds that a security gate
  // should not have a quiet off switch. Without the same refusal,
  // ignorePaths would accept one, and it would drop findings before the
  // gate ever saw their severity.
  describe('a whole-tree ignorePaths entry is refused', () => {
    // If the refusal named only two spellings, a pattern built only out
    // of wildcards and separators would walk straight around it: "**/**",
    // "**/*" and "*/**" all match every manifest path there is. Any
    // pattern with nothing in it but wildcards and separators is the same
    // off switch spelled differently.
    test.each(['*', '**', ' ** ', './**', '**/', '**/**', '**/*', '*/**', './**/*', '*/*'])(
      'refuses %p',
      (entry) => {
        const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ ignorePaths: [entry] }) });
        let caught: unknown;
        try {
          loadConfig(repoRoot);
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(DepGuardError);
        expect((caught as DepGuardError).code).toBe('config-invalid');
        expect((caught as DepGuardError).message).toContain('ignorePaths');
      }
    );

    test('refuses it from the local overlay as well', () => {
      const repoRoot = makeRepo({
        '.dep-guard.local.json': JSON.stringify({ ignorePaths: ['**'] }),
      });
      expect(() => loadConfig(repoRoot)).toThrow(DepGuardError);
    });

    test('a scoped wildcard entry is still allowed', () => {
      const repoRoot = makeRepo({
        '.dep-guard.json': JSON.stringify({ ignorePaths: ['vendor/**', 'packages/*'] }),
      });
      expect(loadConfig(repoRoot).ignorePaths).toEqual(['vendor/**', 'packages/*']);
    });

    // A bare root manifest is a legitimate thing to ignore: a monorepo
    // whose root package.json holds only tooling, where the dependencies
    // that matter live in the workspace packages. It names one file and
    // hides nothing else, so it is not an off switch.
    test('a bare package.json is still allowed', () => {
      const repoRoot = makeRepo({
        '.dep-guard.json': JSON.stringify({ ignorePaths: ['package.json'] }),
      });
      expect(loadConfig(repoRoot).ignorePaths).toEqual(['package.json']);
    });
  });

  test('unrelated files in the repo root do not affect the result', () => {
    const repoRoot = makeRepo({ 'package.json': JSON.stringify({ name: 'x' }) });
    expect(loadConfig(repoRoot)).toEqual({
      failOn: 'medium',
      allow: [],
      internalScopes: [],
      internalPrefixes: [],
      extraAliases: {},
      ignorePaths: [],
      online: false,
      minAgeDays: 7,
      minAgeAllow: [],
      acknowledgedLockfiles: [],
      deny: [],
      denyUnreadAcknowledged: [],
    });
  });
});

describe('loadConfig acknowledgedLockfiles', () => {
  const SHA1 = 'a'.repeat(40);
  const SHA256 = 'b'.repeat(64);

  test('a root lockfile name and a full lowercase blob id are accepted, split on the last colon', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ acknowledgedLockfiles: [`yarn.lock:${SHA1}`, `bun.lockb:${SHA256}`] }),
    });
    expect(loadConfig(repoRoot).acknowledgedLockfiles).toEqual([`yarn.lock:${SHA1}`, `bun.lockb:${SHA256}`]);
  });

  const malformed: Array<[string, unknown]> = [
    ['a path that is not a root lockfile name', `apps/web/yarn.lock:${SHA1}`],
    ['an uppercase blob id', `yarn.lock:${'A'.repeat(40)}`],
    ['a short blob id', 'yarn.lock:abc123'],
    ['no colon', 'yarn.lock'],
    ['an empty path', `:${SHA1}`],
    ['a non-string entry', 7],
  ];
  for (const [label, entry] of malformed) {
    test(`${label} is invalid config`, () => {
      const repoRoot = makeRepo({ '.dep-guard.json': JSON.stringify({ acknowledgedLockfiles: [entry] }) });
      expect(() => loadConfig(repoRoot)).toThrow(expect.objectContaining({ code: 'config-invalid' }));
    });
  }

  test('the acknowledgeable names are exactly the lockfile names the loader inventories', () => {
    expect([...ACKNOWLEDGEABLE_LOCKFILE_NAMES].sort()).toEqual([...LOCKFILE_FILE_NAMES].sort());
  });
});

describe('loadConfig deny', () => {
  function denyConfig(deny: unknown, extra: Record<string, unknown> = {}): string {
    return makeRepo({ '.dep-guard.json': JSON.stringify({ deny, ...extra }) });
  }

  function refusal(deny: unknown): string {
    try {
      loadConfig(denyConfig(deny));
    } catch (error) {
      expect(error).toEqual(expect.objectContaining({ code: 'config-invalid' }));
      return (error as Error).message;
    }
    throw new Error('expected config-invalid');
  }

  test('deny entries load with name, reason, optional versions and reviewBy', () => {
    const entries = [
      { name: 'event-stream', reason: 'compromised in 2018 (flatmap-stream)' },
      { name: 'ua-parser-js', versions: ['0.7.29', '0.8.0', '1.0.0'], reason: 'hijacked releases', reviewBy: '2027-06-30' },
      { name: '@abandoned-scope/*', reason: 'unmaintained' },
      { name: 'pypi:ctx', reason: 'account takeover, May 2022' },
    ];
    expect(loadConfig(denyConfig(entries)).deny).toEqual(entries);
  });

  test('a missing, empty or over-length reason is refused', () => {
    expect(refusal([{ name: 'event-stream' }])).toMatch(/reason/);
    expect(refusal([{ name: 'event-stream', reason: '   ' }])).toMatch(/reason/);
    expect(refusal([{ name: 'event-stream', reason: 'x'.repeat(301) }])).toMatch(/reason/);
    expect(refusal([{ name: 'event-stream', reason: 7 }])).toMatch(/reason/);
    expect(loadConfig(denyConfig([{ name: 'event-stream', reason: 'x'.repeat(300) }])).deny).toHaveLength(1);
  });

  test('a reason with a control, bidi or zero-width character is refused', () => {
    for (const bad of ['line\nbreak', 'esc\u001b[31m', 'c1\u0085', 'rtl‮', 'iso⁦', 'zw​']) {
      expect(refusal([{ name: 'event-stream', reason: bad }])).toMatch(/reason/);
    }
  });

  // The text report removes these four when it prints a reason; a config that
  // carries one stays valid, and the reason is kept as written.
  test('a reason with U+2028, U+2029, U+061C or an inner U+FEFF is accepted as written', () => {
    for (const reason of ['a\u2028b', 'a\u2029b', 'a\u061cb', 'a\ufeffb']) {
      expect(loadConfig(denyConfig([{ name: 'event-stream', reason }])).deny?.[0].reason).toBe(reason);
    }
  });

  test('an unknown entry field is refused, including expires', () => {
    expect(refusal([{ name: 'event-stream', reason: 'r', expires: '2027-01-01' }])).toMatch(/"expires"/);
    expect(refusal([{ name: 'event-stream', reason: 'r', version: '1.0.0' }])).toMatch(/"version"/);
  });

  test('star, prefix glob, empty scope or invalid name refused', () => {
    for (const name of ['*', 'foo*', '@*/x', '@/x', '@scope/', '', 'a/b', '@a/b/c', 'with space', 'x'.repeat(215), 'pypi:', 'pypi:-bad-']) {
      expect(refusal([{ name, reason: 'r' }])).toMatch(/name/);
    }
    expect(refusal([{ reason: 'r' }])).toMatch(/name/);
  });

  test('a range or empty versions list refused', () => {
    for (const versions of [[], ['^1.0.0'], ['1.x'], ['>=1.0.0'], ['1.0.0 - 2.0.0'], ['1.0'], 'v1', [7]]) {
      expect(refusal([{ name: 'ua-parser-js', versions, reason: 'r' }])).toMatch(/versions/);
    }
  });

  test('pypi with versions refused', () => {
    expect(refusal([{ name: 'pypi:ctx', versions: ['0.1.2'], reason: 'r' }])).toMatch(/versions/);
  });

  test('reviewBy that is not a real calendar date refused', () => {
    for (const reviewBy of ['2027-02-30', '2027-13-01', '2027-1-1', '27-01-01', 'tomorrow', 20270101, '2027-02-29']) {
      expect(refusal([{ name: 'event-stream', reason: 'r', reviewBy }])).toMatch(/reviewBy/);
    }
    expect(loadConfig(denyConfig([{ name: 'event-stream', reason: 'r', reviewBy: '2028-02-29' }])).deny).toHaveLength(1);
  });

  test('plain string entry refused with the shape in the message', () => {
    expect(refusal(['event-stream'])).toMatch(/\{ "name": .*"reason": .*\}/);
    expect(refusal({ name: 'event-stream', reason: 'r' })).toMatch(/must be an array/);
    expect(refusal([null])).toMatch(/object/);
  });

  test('exact duplicate entries refused, case-insensitively for npm', () => {
    expect(refusal([
      { name: 'event-stream', reason: 'one' },
      { name: 'Event-Stream', reason: 'two' },
    ])).toMatch(/duplicate/);
    expect(refusal([
      { name: 'ua-parser-js', versions: ['1.0.0', '0.7.29'], reason: 'one' },
      { name: 'ua-parser-js', versions: ['0.7.29', '1.0.0'], reason: 'two' },
    ])).toMatch(/duplicate/);
    expect(refusal([
      { name: 'pypi:Python_Dateutil', reason: 'one' },
      { name: 'pypi:python-dateutil', reason: 'two' },
    ])).toMatch(/duplicate/);
    expect(loadConfig(denyConfig([
      { name: 'ua-parser-js', versions: ['0.7.29'], reason: 'one' },
      { name: 'ua-parser-js', versions: ['1.0.0'], reason: 'two' },
      { name: 'ua-parser-js', reason: 'three' },
    ])).deny).toHaveLength(3);
  });

  test('missing or empty deny list raises nothing', () => {
    expect(loadConfig(makeRepo()).deny).toEqual([]);
    expect(loadConfig(denyConfig([])).deny).toEqual([]);
  });

  test('denyUnreadLockfiles accepts fail and note only', () => {
    expect(loadConfig(denyConfig([], { denyUnreadLockfiles: 'note' })).denyUnreadLockfiles).toBe('note');
    expect(loadConfig(denyConfig([], { denyUnreadLockfiles: 'fail' })).denyUnreadLockfiles).toBe('fail');
    expect(loadConfig(makeRepo()).denyUnreadLockfiles).toBeUndefined();
    for (const value of ['warn', true, 1]) {
      expect(() => loadConfig(denyConfig([], { denyUnreadLockfiles: value }))).toThrow(
        expect.objectContaining({ code: 'config-invalid', message: expect.stringMatching(/denyUnreadLockfiles/) })
      );
    }
  });

  test('denyUnreadAcknowledged takes PATH:BLOBID entries on an npm-family lockfile path only', () => {
    const blob = 'a'.repeat(40);
    const good = [`test/fixtures/bun/bun.lock:${blob}`, `yarn.lock:${'b'.repeat(64)}`, `apps/web/package-lock.json:${blob}`];
    expect(loadConfig(denyConfig([], { denyUnreadAcknowledged: good })).denyUnreadAcknowledged).toEqual(good);
    expect(loadConfig(makeRepo()).denyUnreadAcknowledged).toEqual([]);
    for (const value of [
      'yarn.lock',
      [`yarn.lock`],
      [`apps/web/package.json:${blob}`],
      [`../other/yarn.lock:${blob}`],
      [`/abs/yarn.lock:${blob}`],
      [`apps\\web\\yarn.lock:${blob}`],
      [`apps/./web/yarn.lock:${blob}`],
      [`yarn.lock:${'A'.repeat(40)}`],
      [`yarn.lock:abc`],
    ]) {
      expect(() => loadConfig(denyConfig([], { denyUnreadAcknowledged: value }))).toThrow(
        expect.objectContaining({ code: 'config-invalid', message: expect.stringMatching(/denyUnreadAcknowledged/) })
      );
    }
  });

  test('a local file deny list replaces the committed one, shallow like every key', () => {
    const repoRoot = makeRepo({
      '.dep-guard.json': JSON.stringify({ deny: [{ name: 'event-stream', reason: 'r' }] }),
      '.dep-guard.local.json': JSON.stringify({ deny: [] }),
    });
    expect(loadConfig(repoRoot).deny).toEqual([]);
  });
});
