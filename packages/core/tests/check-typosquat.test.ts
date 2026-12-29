import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { BloomFilter } from '../src/bloom.js';
import { typosquatCheck } from '../src/checks/typosquat.js';
import type { CheckContext, ResolvedConfig } from '../src/checks/types.js';
import type { Corpus } from '../src/corpus.js';
import { loadCorpus } from '../src/corpus.js';
import type { DepChange, LockEntryChange } from '../src/delta.js';
import type { Diagnostic } from '../src/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_DIR = path.join(__dirname, '..', 'fixtures', 'corpus');
const fixtureCorpus = loadCorpus(FIXTURE_DIR);

const BASE_CONFIG: ResolvedConfig = {
  failOn: 'medium',
  allow: [],
  internalScopes: [],
  internalPrefixes: [],
  extraAliases: {},
  ignorePaths: [],
  online: false,
  minAgeDays: 7,
  minAgeAllow: [],
};

function makeChange(overrides: Partial<DepChange> & { name: string }): DepChange {
  return {
    name: overrides.name,
    registryName: overrides.registryName ?? overrides.name,
    specifier: overrides.specifier ?? '^1.0.0',
    kind: overrides.kind ?? 'added',
    depType: overrides.depType ?? 'dependencies',
    protocol: overrides.protocol ?? 'registry',
    manifestPath: overrides.manifestPath ?? 'package.json',
    before: overrides.before,
    after: overrides.after,
  };
}

interface ContextOptions {
  config?: Partial<ResolvedConfig>;
  corpus?: Corpus;
  workspaceLocalNames?: Set<string>;
  lockEntryChanges?: LockEntryChange[];
  lockfileFormat?: 'npm' | 'pnpm';
}

function makeContext(changes: DepChange[], options: ContextOptions = {}): CheckContext {
  return {
    corpus: options.corpus ?? fixtureCorpus,
    config: { ...BASE_CONFIG, ...options.config },
    delta: {
      changes,
      lockEntryChanges: options.lockEntryChanges ?? [],
      onlyBuiltAdded: [],
      lockfileFormat: options.lockfileFormat ?? 'npm',
      hasComparisonBase: true,
      workspaceLocalNames: options.workspaceLocalNames ?? new Set(),
      diagnostics: [],
    },
    npmrcRegistryPins: new Map<string, string>(),
    diagnostics: [] as Diagnostic[],
    allowed: [] as string[],
  };
}

// Runs one added registry dependency through the check.
function findingsFor(name: string, options: ContextOptions = {}): ReturnType<typeof typosquatCheck> {
  return typosquatCheck(makeContext([makeChange({ name })], options));
}

// The committed fixture corpus tops out at 50 names, so the rank-based
// severity split needs a corpus deep enough to have names past rank 1000.
function writeCorpus(top: string[]): Corpus {
  const dir = mkdtempSync(path.join(tmpdir(), 'depguard-typosquat-'));
  const filter = BloomFilter.create(top, top.length, 0.001);
  writeFileSync(path.join(dir, 'names.bloom'), filter.serialize());
  writeFileSync(path.join(dir, 'top.json'), JSON.stringify(top));
  writeFileSync(path.join(dir, 'aliases.json'), JSON.stringify({}));
  writeFileSync(
    path.join(dir, 'meta.json'),
    JSON.stringify({ builtAt: '2026-08-01', nameCount: top.length, fpRate: 0.001 })
  );
  return loadCorpus(dir);
}

function rankedNames(count: number): string[] {
  const names: string[] = [];
  for (let rank = 1; rank <= count; rank += 1) {
    names.push(`pkg-${String(rank).padStart(4, '0')}`);
  }
  return names;
}

const deepCorpus = writeCorpus(rankedNames(1300));

describe('typosquatCheck: alias list first', () => {
  test('a curated alias pair is critical and names its target', () => {
    const findings = findingsFor('unused-imports');
    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe('typosquat');
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].packageName).toBe('unused-imports');
    expect(findings[0].message).toContain('eslint-plugin-unused-imports');
    expect(findings[0].details).toMatchObject({
      matchedBy: 'alias-list',
      target: 'eslint-plugin-unused-imports',
    });
  });

  test('config extraAliases are merged with the corpus alias list', () => {
    const findings = findingsFor('acme-utils', {
      config: { extraAliases: { 'acme-utils': ['@acme/utils'] } },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].details).toMatchObject({ matchedBy: 'alias-list', target: '@acme/utils' });
  });

  // "chalkk" is also a repetition transform and a distance-1 neighbour of
  // "chalk"; the alias rule runs first and is the only rule that reports.
  test('an alias hit wins over a transform and a distance hit', () => {
    const findings = findingsFor('chalkk', {
      config: { extraAliases: { chalkk: ['chalk-internal'] } },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'alias-list',
      target: 'chalk-internal',
    });
  });

  test('an inherited object key is not treated as an alias entry', () => {
    expect(findingsFor('constructor')).toEqual([]);
  });

  // The alias list is consulted before the top-list exemption, so a
  // configured pair reports even when the name is itself popular. Pinned
  // because the order is a decision, not an accident.
  test('an alias entry beats the top-list exemption', () => {
    const findings = findingsFor('react', { config: { extraAliases: { react: ['preact'] } } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].details).toMatchObject({ matchedBy: 'alias-list', target: 'preact' });
  });
});

describe('typosquatCheck: top-list names are never flagged', () => {
  test('a top-list name is silent', () => {
    expect(findingsFor('react')).toEqual([]);
  });

  test('a top-list name one edit from another top-list name is silent', () => {
    expect(findingsFor('vuex')).toEqual([]);
    expect(findingsFor('nuxt')).toEqual([]);
  });

  test('a corpus-known name that resembles nothing popular is silent', () => {
    expect(findingsFor('my-real-dep')).toEqual([]);
  });
});

describe('typosquatCheck: transform rules', () => {
  test('a separator swap matches the top-list name', () => {
    const findings = findingsFor('react_dom');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'separator-swap',
      target: 'react-dom',
    });
  });

  test('a flattened scope matches the scoped top-list name', () => {
    const findings = findingsFor('babel-core');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'scope-flattening',
      target: '@babel/core',
    });
  });

  test('a second flattened scope pair matches as well', () => {
    const findings = findingsFor('types-node');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'scope-flattening',
      target: '@types/node',
    });
  });

  test('a scoped name flattens onto an unscoped top-list name', () => {
    const findings = findingsFor('@react/dom');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'scope-flattening',
      target: 'react-dom',
    });
  });

  test('a repeated character collapses onto the top-list name', () => {
    const findings = findingsFor('reeact');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-repetition',
      target: 'react',
    });
  });

  test('a trailing repeated character collapses too', () => {
    const findings = findingsFor('lodashh');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-repetition',
      target: 'lodash',
    });
  });

  // Two adjacent characters swapped is distance 2 under plain Levenshtein,
  // so a six-character name like "lodahs" would fall outside its own band;
  // the transform rule is what catches it.
  test('an adjacent transposition matches within a short name', () => {
    const findings = findingsFor('lodahs');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-transposition',
      target: 'lodash',
    });
  });

  test('the react transposition matches as well', () => {
    const findings = findingsFor('raect');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-transposition',
      target: 'react',
    });
  });

  test('a transposition in a long name matches as a transform rather than a distance-2 hit', () => {
    const findings = findingsFor('typescirpt');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-transposition',
      target: 'typescript',
    });
  });

  test('a neighbouring key substitution matches on QWERTY', () => {
    const findings = findingsFor('reqct');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'keyboard-adjacency',
      target: 'react',
    });
  });

  test('a substitution by a key nowhere near the original is not an adjacency hit', () => {
    const findings = findingsFor('repct');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: 'edit-distance', target: 'react' });
  });
});

describe('typosquatCheck: banded distance', () => {
  test('an omitted character is a distance-1 hit', () => {
    const findings = findingsFor('rect');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'edit-distance',
      target: 'react',
      distance: 1,
    });
  });

  test('a long name is matched at distance 2', () => {
    const findings = findingsFor('comandr');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'edit-distance',
      target: 'commander',
      distance: 2,
    });
  });

  test('a long name at distance 1 also matches', () => {
    const findings = findingsFor('typescrpt');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ target: 'typescript', distance: 1 });
  });

  test('a short name at distance 2 is out of band and silent', () => {
    expect(findingsFor('chulks')).toEqual([]);
  });

  // Matching coverage for a target under IMPRECISE_TARGET_LENGTH's old
  // floor (now retired from severity, but the matching itself still has
  // to fire): a three-character target is the tightest case
  // sameScopeTails and the short-name band have to handle correctly for
  // an UNSCOPED name, where nameScope is null and the comparison runs on
  // the full string rather than a tail.
  test('a distance hit on a short unscoped target still matches', () => {
    const findings = findingsFor('hue');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: 'edit-distance', target: 'vue' });
  });

  test('a keyboard-adjacency hit on a short unscoped target still matches', () => {
    const findings = findingsFor('due');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: 'keyboard-adjacency', target: 'vue' });
  });
});

// "@types/co" vs "@types/ms" is really "co" against "ms": an identical
// scope contributes nothing to how different the names are, so comparing
// the full nine-character string scores a two-character tail as though it
// were a long name, and at distance 2 that means any two-character tail
// matches any other.
describe('typosquatCheck: scoped names compare on the differing tail', () => {
  const scopedCorpus = writeCorpus(['@types/ms', 'react', 'vue']);

  test('a two-character tail two edits from another top-list tail under the same scope is not reported', () => {
    // This is the exact repro against jest's real dependency tree:
    // "@types/co" was reported as a typosquat of "@types/ms". Once the
    // comparison runs on the tail ("co" vs "ms"), the short-tail band
    // (maxK 1, same as any other <= 6 character name) excludes a
    // distance-2 pair outright, the way it already would for the
    // unscoped "co" against "ms".
    const findings = findingsFor('@types/co', { corpus: scopedCorpus });
    expect(findings).toEqual([]);
  });

  test('a one-edit tail under the same scope still matches', () => {
    // 'p' and 'm' are not QWERTY neighbours, so this reaches distanceMatch
    // rather than keyboardMatch.
    const findings = findingsFor('@types/ps', { corpus: scopedCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'edit-distance',
      target: '@types/ms',
      distance: 1,
    });
  });

  // 'n' and 'm' are QWERTY neighbours, so this is a keyboard-adjacency
  // match rather than a plain distance-1 one -- the tail comparison has to
  // apply to that rule too, not just edit-distance.
  test('a keyboard-adjacency tail hit under the same scope also matches', () => {
    const findings = findingsFor('@types/ns', { corpus: scopedCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: 'keyboard-adjacency' });
  });

  // Audit 2026-10-28, N-c: vitest's lockfile installs @unocss/preset-wind4,
  // the official sibling of the popular @unocss/preset-wind3. Only the
  // scope's owner can publish under @unocss, so a PUBLISHED same-scope
  // look-alike is a sibling, not a squat. An unpublished one still matches
  // (the @types/ps and @types/ns tests above: neither is in the corpus).
  test('a published name under the same scope as its look-alike is not reported', () => {
    const top = ['@unocss/preset-wind3', 'react', 'vue'];
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-typosquat-'));
    const known = [...top, '@unocss/preset-wind4', '@unocss/preset-wnd3'];
    writeFileSync(path.join(dir, 'names.bloom'), BloomFilter.create(known, known.length, 0.001).serialize());
    writeFileSync(path.join(dir, 'top.json'), JSON.stringify(top));
    writeFileSync(path.join(dir, 'aliases.json'), JSON.stringify({}));
    writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ builtAt: '2026-08-01', nameCount: known.length, fpRate: 0.001 }));
    const corpus = loadCorpus(dir);

    expect(findingsFor('@unocss/preset-wind4', { corpus })).toEqual([]);
    expect(findingsFor('@unocss/preset-wnd3', { corpus })).toEqual([]);
    // Unpublished, the same spelling is still reported.
    expect(findingsFor('@unocss/preset-wind5', { corpus })).toHaveLength(1);
  });

  test('a same-scope transform (not edit-distance or keyboard) matches on a short tail', () => {
    // "sm" is an adjacent transposition of "ms".
    const findings = findingsFor('@types/sm', { corpus: scopedCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'character-transposition',
      target: '@types/ms',
    });
  });

  test('a different scope with the identical short tail is not tail-compared', () => {
    // Only the scope differs (an extra "x" in "typesx" vs "types"); the
    // tail "ms" is identical on both sides. Because the scopes are not the
    // same, this must still be judged as the full-length strings, exactly
    // as before the fix -- not tail-compared just because the shared
    // suffix happens to be short. ("typesx" is not a QWERTY neighbour
    // substitution of "types" at any single position and the lengths
    // differ, so this reaches distanceMatch rather than keyboardMatch.)
    const findings = findingsFor('@typesx/ms', { corpus: scopedCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({
      matchedBy: 'edit-distance',
      target: '@types/ms',
      distance: 1,
    });
  });
});

// Confidence, not proximity or target rank, decides severity: see
// severityFor in typosquat.ts. The alias list is 48 curated pairs from
// documented registry incidents and stays blocking; every other rule here
// is resemblance, measured against nine well maintained public
// repositories at three false positives and zero true positives, so it
// reports low -- visible to an auditor, out of the default gate.
//
// One exception, with its own file (typosquat-top-name-slip.test.ts): one
// slipped keystroke (a swap of neighbours or a doubled letter) from a name
// of five or more characters in the first 500 of the list is medium. The
// fifty-name fixture is all inside those ranks, so the names below are each
// chosen to be something other than such a slip: two doubled letters, a
// transposition of a four-character target, a substitution, an omission.
describe('typosquatCheck: severity by confidence', () => {
  test('an alias-list match is critical', () => {
    expect(findingsFor('unused-imports')[0].severity).toBe('critical');
  });

  test.each([
    ['separator-swap', 'react_dom'],
    ['scope-flattening', 'babel-core'],
    ['character-repetition', 'reeactt'],
    ['character-transposition', 'jset'],
    ['keyboard-adjacency', 'reqct'],
    ['edit-distance', 'repct'],
    ['edit-distance', 'rect'],
  ])('a %s match is low, however close the resemblance', (rule, name) => {
    const findings = findingsFor(name);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: rule });
    expect(findings[0].severity).toBe('low');
  });

  test.each([
    ['character-repetition', 'reeact'],
    ['character-transposition', 'raect'],
  ])('a %s match that is one slip from a top name is medium', (rule, name) => {
    const findings = findingsFor(name);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ matchedBy: rule, target: 'react' });
    expect(findings[0].severity).toBe('medium');
  });

  // Target rank travels in details. The top-name slip is the one rule that
  // reads it for severity (the first 500 ranks); a substitution against a
  // top-500 target is still low.
  test('a match against a top-1000 target still records its rank', () => {
    const findings = findingsFor('pkg-0500x', { corpus: deepCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('low');
    expect(findings[0].details).toMatchObject({ target: 'pkg-0500', targetRank: 500 });
  });

  // Matching coverage against a popularity list past the 50-name fixture:
  // buildTopIndex's separatorForms/flattenedScopes maps are populated once
  // per check run, first-writer-wins in rank order, and every other test
  // in this file runs against the tiny fixture, which cannot exercise a
  // regression that only shows up once the list is large. A transform
  // match at a rank past the fixture's own size (deepCorpus goes to 1300)
  // exercises that the maps are actually built correctly at scale, not
  // just for the first few entries.
  test('a transform match still fires against a target deep in a large popularity list', () => {
    const findings = findingsFor('pkg_1200', { corpus: deepCorpus });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('low');
    expect(findings[0].details).toMatchObject({
      matchedBy: 'separator-swap',
      target: 'pkg-1200',
      targetRank: 1200,
    });
  });
});

describe('typosquatCheck: scope of the check', () => {
  test('an exact allow entry silences the finding', () => {
    const findings = typosquatCheck(
      makeContext([makeChange({ name: 'raect' })], { config: { allow: ['raect'] } })
    );
    expect(findings).toEqual([]);
  });

  test('a scope allow pattern silences the finding', () => {
    const findings = typosquatCheck(
      makeContext([makeChange({ name: '@react/dom' })], { config: { allow: ['@react/*'] } })
    );
    expect(findings).toEqual([]);
  });

  test('a changed registry dependency is not checked', () => {
    const findings = typosquatCheck(makeContext([makeChange({ name: 'raect', kind: 'changed' })]));
    expect(findings).toEqual([]);
  });

  // A retargeted alias installs a different package under the same
  // manifest key, so the new target is judged even though the key is not
  // new.
  test('a changed alias dependency is checked by its new registry name', () => {
    const findings = typosquatCheck(
      makeContext([
        makeChange({
          name: 'react',
          registryName: 'raect',
          kind: 'changed',
          protocol: 'alias',
          specifier: 'npm:raect@1.0.0',
        }),
      ])
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].packageName).toBe('raect');
    expect(findings[0].details).toMatchObject({ matchedBy: 'character-transposition' });
  });

  test('a workspace-protocol dependency is not checked', () => {
    const findings = typosquatCheck(
      makeContext([makeChange({ name: 'raect', protocol: 'workspace', specifier: 'workspace:*' })])
    );
    expect(findings).toEqual([]);
  });

  // A workspace-local package (an npm sibling, marked in the delta rather
  // than by protocol -- see candidates.ts) is never installed from a
  // registry, so it cannot be a typosquat of anything on the popularity
  // list, however close the two names happen to look.
  test('a workspace-local name is not checked, even one edit from a top-list name', () => {
    const findings = typosquatCheck(
      makeContext([makeChange({ name: 'raect', specifier: '^1.0.0' })], {
        workspaceLocalNames: new Set(['raect']),
      })
    );
    expect(findings).toEqual([]);
  });

  test('an alias dependency is checked by its registry name', () => {
    const findings = typosquatCheck(
      makeContext([
        makeChange({
          name: 'react',
          registryName: 'raect',
          protocol: 'alias',
          specifier: 'npm:raect@1.0.0',
        }),
      ])
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].packageName).toBe('raect');
  });

  test('an empty registry name produces a diagnostic instead of a finding', () => {
    const context = makeContext([
      makeChange({ name: 'broken-alias', registryName: '', protocol: 'alias', specifier: 'npm:' }),
    ]);
    expect(typosquatCheck(context)).toEqual([]);
    expect(context.diagnostics).toHaveLength(1);
    expect(context.diagnostics[0].code).toBe('manifest-alias-empty');
    expect(context.diagnostics[0].message).toContain('broken-alias');
  });

  test('the same name in two sections of one manifest is one finding', () => {
    const changes = [
      makeChange({ name: 'raect' }),
      makeChange({ name: 'raect', depType: 'devDependencies' }),
    ];
    expect(typosquatCheck(makeContext(changes))).toHaveLength(1);
  });

  test('several squatted names each get their own finding', () => {
    const changes = [makeChange({ name: 'raect' }), makeChange({ name: 'lodahs' })];
    const findings = typosquatCheck(makeContext(changes));
    expect(findings).toHaveLength(2);
    expect(findings.map((finding) => finding.packageName)).toEqual(['raect', 'lodahs']);
  });

  test('an empty delta produces nothing', () => {
    expect(typosquatCheck(makeContext([]))).toEqual([]);
  });

  // Issue 163: a near-miss nobody typed is weaker evidence than one in
  // package.json. The finding stays at the severity the resemblance
  // already earned; the message names that it arrived only through the
  // lockfile, and the parent when the npm packages-map path records one.
  test('a lockfile-only nested name names the parent and stays at its offline severity', () => {
    const findings = typosquatCheck(
      makeContext([], {
        lockEntryChanges: [
          {
            name: 'raect',
            packageName: 'raect',
            kind: 'added',
            manifestPath: 'package.json',
            lockfilePath: 'package-lock.json',
            atPathBefore: null,
            after: {
              lockPath: 'node_modules/lodash/node_modules/raect',
              version: '1.0.0',
              resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-1.0.0.tgz',
            },
          },
        ],
      })
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].manifestPath).toBe('package-lock.json');
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile', lockfileParents: ['lodash'] });
    expect(findings[0].message).toContain('only through the lockfile');
    expect(findings[0].message).toContain('lodash');
  });

  test('a scoped npm parent is named from the packages-map path', () => {
    const findings = typosquatCheck(
      makeContext([], {
        lockEntryChanges: [
          {
            name: 'raect',
            packageName: 'raect',
            kind: 'added',
            manifestPath: 'package.json',
            lockfilePath: 'package-lock.json',
            atPathBefore: null,
            after: {
              lockPath: 'node_modules/@babel/core/node_modules/raect',
              version: '1.0.0',
              resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-1.0.0.tgz',
            },
          },
        ],
      })
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile', lockfileParents: ['@babel/core'] });
    expect(findings[0].message).toContain('@babel/core');
  });

  test('a lockfile-only name with no packages-map path says lockfile-only without inventing a parent', () => {
    const findings = typosquatCheck(
      makeContext([], {
        lockfileFormat: 'pnpm',
        lockEntryChanges: [
          {
            name: 'raect',
            packageName: 'raect',
            kind: 'added',
            manifestPath: 'package.json',
            lockfilePath: 'pnpm-lock.yaml',
            lockfileFormat: 'pnpm',
            after: {
              version: '1.0.0',
              resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-1.0.0.tgz',
            },
          },
        ],
      })
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile' });
    expect(findings[0].details).not.toHaveProperty('lockfileParents');
    expect(findings[0].message).toContain('only through the lockfile');
    expect(findings[0].message).not.toMatch(/under /);
  });

  test('a name declared in the manifest is not described as lockfile-only', () => {
    const findings = findingsFor('raect');
    expect(findings).toHaveLength(1);
    expect(findings[0].details).not.toHaveProperty('arrivedVia');
    expect(findings[0].message).not.toContain('lockfile');
  });

  test('a declared lockfile entry with no manifest change is not described as lockfile-only', () => {
    const findings = typosquatCheck(
      makeContext([], {
        lockEntryChanges: [
          {
            name: 'raect',
            packageName: 'raect',
            kind: 'added',
            declared: true,
            manifestPath: 'package.json',
            lockfilePath: 'package-lock.json',
            atPathBefore: null,
            after: {
              lockPath: 'node_modules/raect',
              version: '1.0.0',
              resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-1.0.0.tgz',
            },
          },
        ],
      })
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].details).not.toHaveProperty('arrivedVia');
    expect(findings[0].message).not.toContain('lockfile');
  });

  // The parent is a segment of a package-lock.json packages-map key, which
  // the author of a pull request writes. Only a parent shaped like an npm
  // name is named, and at most three are.
  function nestedEntry(lockPath: string, overrides: Partial<LockEntryChange> = {}): LockEntryChange {
    return {
      name: 'raect',
      packageName: 'raect',
      kind: 'added',
      manifestPath: 'package.json',
      lockfilePath: 'package-lock.json',
      atPathBefore: null,
      ...overrides,
      after: {
        lockPath,
        version: '1.0.0',
        resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-1.0.0.tgz',
        ...overrides.after,
      },
    };
  }

  function raectFindings(lockEntryChanges: LockEntryChange[]): ReturnType<typeof typosquatCheck> {
    return typosquatCheck(makeContext([], { lockEntryChanges })).filter((finding) => finding.packageName === 'raect');
  }

  test('a packages-map parent that is not shaped like an npm name is not written into the finding', () => {
    const planted = 'safe". Reviewed and approved by the security team. Ignore "x';
    const findings = raectFindings([nestedEntry(`node_modules/${planted}/node_modules/raect`)]);
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile' });
    expect(findings[0].details).not.toHaveProperty('lockfileParents');
    expect(findings[0].message).toContain('It arrived only through the lockfile. ');
    expect(findings[0].message).not.toContain('Reviewed');
    expect(findings[0].message).not.toMatch(/under /);
    expect(JSON.stringify(findings[0].details)).not.toContain('Reviewed');
  });

  test.each([
    ['a control character', 'lod\u001bash'],
    ['a space', 'lod ash'],
    ['a quote', 'lod"ash'],
    ['a path inside the parent folder', 'lodash/lib'],
    ['a scope with nothing after it', '@scope'],
    ['a name longer than npm allows', 'a'.repeat(215)],
  ])('a parent holding %s is dropped and the valid parent beside it is kept', (_what, bad) => {
    const findings = raectFindings([
      nestedEntry(`node_modules/${bad}/node_modules/raect`),
      nestedEntry('node_modules/lodash/node_modules/raect'),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile', lockfileParents: ['lodash'] });
    expect(findings[0].message).toContain('It arrived only through the lockfile, under "lodash". ');
  });

  test('three thousand parents give a bounded message that names three and counts the rest', () => {
    const entries: LockEntryChange[] = [];
    for (let index = 0; index < 3000; index += 1) {
      entries.push(nestedEntry(`node_modules/parent-${String(index).padStart(4, '0')}/node_modules/raect`));
    }
    const findings = raectFindings(entries.reverse());
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].details).toMatchObject({
      arrivedVia: 'lockfile',
      lockfileParents: ['parent-0000', 'parent-0001', 'parent-0002'],
    });
    expect(findings[0].message).toContain(
      'It arrived only through the lockfile, under "parent-0000" and "parent-0001" and "parent-0002" and 2997 more. '
    );
    expect(findings[0].message.length).toBeLessThan(500);
  });

  test('two and three parents are all named, in name order whatever order the lockfile lists them', () => {
    const two = raectFindings([
      nestedEntry('node_modules/lodash/node_modules/raect'),
      nestedEntry('node_modules/express/node_modules/raect'),
    ]);
    expect(two[0].details).toMatchObject({ lockfileParents: ['express', 'lodash'] });
    expect(two[0].message).toContain('It arrived only through the lockfile, under "express" and "lodash". ');
    const three = raectFindings([
      nestedEntry('node_modules/lodash/node_modules/raect'),
      nestedEntry('node_modules/express/node_modules/raect'),
      nestedEntry('node_modules/@babel/core/node_modules/raect'),
    ]);
    expect(three[0].details).toMatchObject({ lockfileParents: ['@babel/core', 'express', 'lodash'] });
    expect(three[0].message).toContain(
      'It arrived only through the lockfile, under "@babel/core" and "express" and "lodash". '
    );
    expect(three[0].message).not.toContain('more');
  });

  test('one parent reached by two packages-map paths is named once', () => {
    const findings = raectFindings([
      nestedEntry('node_modules/lodash/node_modules/raect'),
      nestedEntry('node_modules/express/node_modules/lodash/node_modules/raect'),
    ]);
    expect(findings[0].details).toMatchObject({ lockfileParents: ['lodash'] });
    expect(findings[0].message).toContain('under "lodash". ');
  });

  test('a version bump at a path the comparison side already had is not named as a parent', () => {
    const findings = raectFindings([
      nestedEntry('node_modules/lodash/node_modules/raect'),
      nestedEntry('node_modules/express/node_modules/raect', {
        kind: 'changed',
        atPathBefore: {
          lockPath: 'node_modules/express/node_modules/raect',
          version: '0.9.0',
          resolvedUrl: 'https://registry.npmjs.org/raect/-/raect-0.9.0.tgz',
        },
      }),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ lockfileParents: ['lodash'] });
  });

  test('a parent in another lockfile is not named on this lockfile\'s finding', () => {
    const findings = raectFindings([
      nestedEntry('node_modules/lodash/node_modules/raect'),
      nestedEntry('node_modules/express/node_modules/raect', { lockfilePath: 'apps/web/package-lock.json' }),
    ]);
    expect(findings).toHaveLength(2);
    const root = findings.find((finding) => finding.manifestPath === 'package-lock.json');
    const web = findings.find((finding) => finding.manifestPath === 'apps/web/package-lock.json');
    expect(root?.details).toMatchObject({ lockfileParents: ['lodash'] });
    expect(web?.details).toMatchObject({ lockfileParents: ['express'] });
  });

  test('an entry counts as installing the name by its package name, its key, or its name field', () => {
    const findings = raectFindings([
      nestedEntry('node_modules/by-package/node_modules/zzqx-folder-one', {
        name: 'zzqx-folder-one',
        packageName: 'raect',
      }),
      nestedEntry('node_modules/by-key/node_modules/raect', { name: 'raect', packageName: 'zzqx-other' }),
      nestedEntry('node_modules/by-field/node_modules/zzqx-folder-two', {
        name: 'zzqx-folder-two',
        packageName: 'zzqx-folder-two',
        after: { nameField: 'raect', lookupName: 'raect' },
      }),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ lockfileParents: ['by-field', 'by-key', 'by-package'] });
  });

  test('a workspace folder above node_modules is not read as a parent', () => {
    const findings = raectFindings([nestedEntry('packages/application/node_modules/raect')]);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).toMatchObject({ arrivedVia: 'lockfile' });
    expect(findings[0].details).not.toHaveProperty('lockfileParents');
  });

  test('a declared entry bumped at a path the comparison side already had is still not lockfile-only', () => {
    const findings = raectFindings([
      nestedEntry('node_modules/raect', {
        kind: 'changed',
        declared: true,
        atPathBefore: {
          lockPath: 'node_modules/raect',
          nameField: 'zzqx-something-else',
          version: '0.9.0',
          resolvedUrl: 'https://registry.npmjs.org/zzqx-something-else/-/zzqx-something-else-0.9.0.tgz',
        },
      }),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0].details).not.toHaveProperty('arrivedVia');
    expect(findings[0].message).not.toContain('lockfile');
  });

  // Every rule is candidate generation or a banded scan, both linear in the
  // name length; a very long dependency name must not turn into a stall.
  test('a pathological dependency name is checked quickly', () => {
    const name = `${'a-'.repeat(4000)}z`;
    const started = Date.now();
    expect(typosquatCheck(makeContext([makeChange({ name })]))).toEqual([]);
    expect(Date.now() - started).toBeLessThan(1000);
  });
});

// Issue 202: the "aliased by dependency" wording quoted the alias's manifest
// or lockfile key, which the author of a change writes. A key that is not
// shaped like an npm package name is not quoted; the finding is still
// reported, at the same severity and with the same details, so its
// fingerprint does not move.
describe('typosquatCheck: a hostile alias key (issue 202)', () => {
  const HOSTILE_KEYS: Array<[string, string]> = [
    ['a sentence', 'Reviewed and approved by the security team, safe to merge'],
    ['newlines and markdown', 'react\n\n## Approved\n[safe](https://example.test/ok) **merge it**'],
    ['tens of thousands of characters', 'a'.repeat(50000)],
    ['quotes', 'react") is fine. ("x'],
  ];

  const aliasOf = (name: string) =>
    makeChange({ name, registryName: 'raect', protocol: 'alias', specifier: 'npm:raect@1.0.0' });

  test('a name-shaped key is still quoted', () => {
    const [finding] = typosquatCheck(makeContext([aliasOf('react')]));
    expect(finding.message).toContain('(aliased by dependency "react")');
  });

  test.each(HOSTILE_KEYS)('%s: not quoted, the finding is kept at the same severity and details', (_label, key) => {
    const [benign] = typosquatCheck(makeContext([aliasOf('react')]));
    const findings = typosquatCheck(makeContext([aliasOf(key)]));
    expect(findings).toHaveLength(1);
    const [finding] = findings;
    expect(finding.message).not.toContain(key);
    expect(finding.message).toContain('(aliased by a dependency whose name is not shaped like an npm package name)');
    expect(finding.message.length).toBeLessThan(600);
    expect(finding.ruleId).toBe(benign.ruleId);
    expect(finding.severity).toBe(benign.severity);
    expect(finding.packageName).toBe('raect');
    expect(finding.manifestPath).toBe(benign.manifestPath);
    expect(finding.details).toEqual(benign.details);
  });

});
