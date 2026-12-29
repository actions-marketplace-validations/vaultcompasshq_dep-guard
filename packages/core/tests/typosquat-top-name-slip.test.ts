import { evaluateGate } from '../src/gate.js';
import {
  MIN_TOP_NAME_SLIP_TARGET_LENGTH,
  TOP_NAME_SLIP_MAX_RANK,
  typosquatCheck,
} from '../src/checks/typosquat.js';
import type { CheckContext, ResolvedConfig } from '../src/checks/types.js';
import type { Corpus } from '../src/corpus.js';
import type { Diagnostic, Finding } from '../src/types.js';

// Issue 176: the textbook typosquat has to block. A new name that is one
// slipped keystroke -- two adjacent characters swapped, or one letter typed
// twice -- from a name near the top of the popularity list is raised from
// low to medium, which the default failOn blocks. Every other resemblance
// stays low, a letter left out included: a registry sweep found real,
// downloaded packages one omitted letter from a top name ("inherit" beside
// "inherits"), so omission is reported exactly as it was before the rule.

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

// The head of the list, in rank order. Everything named in a test below is
// here, so its rank is readable off this array.
const HEAD = [
  'lodash',
  'react',
  'express',
  'typescript',
  'chalk',
  'vite',
  'uuid',
  'ws',
  'is-stream',
  'json5',
  'callsites',
  'gaxios',
  'colors',
  'color',
  '@babel/core',
  '@types/node',
  'react-dom',
  'es6-promise',
  // Real pairs: each of these has a real package one letter shorter.
  'inherits',
  'scheduler',
  'accepts',
  'bytes',
  'execa',
  'mkdirp',
  'readdirp',
  'mime-types',
  'axios-retry',
  // Two made-up names that share a transposition ("tagno-alpha"); the first
  // is the more popular.
  'tagno-aplha',
  'tango-alpha',
  // A made-up name with an underscore: "snak_ecase" swaps two of its
  // characters and is also a separator swap of "snak-ecase", listed last.
  'snake_case',
];

function filler(from: number, to: number): string[] {
  const names: string[] = [];
  for (let rank = from; rank <= to; rank += 1) {
    names.push(`filler-pkg-${String(rank).padStart(5, '0')}`);
  }
  return names;
}

// "mongoose" sits exactly on the last raised rank and "webpack" on the first
// rank past it. "callsite" and "axios" are popular names further down that
// are each one omission from a name in the head.
const TOP: string[] = [
  ...HEAD,
  ...filler(HEAD.length + 1, TOP_NAME_SLIP_MAX_RANK - 1),
  'mongoose',
  'webpack',
  'callsite',
  'axios',
  'snak-ecase',
];

function makeCorpus(known: string[] = []): Corpus {
  const rankByName = new Map<string, number>();
  TOP.forEach((name, index) => rankByName.set(name, index + 1));
  const knownNames = new Set<string>([...TOP, ...known]);
  return {
    hasName: (name) => knownNames.has(name),
    topRank: (name) => rankByName.get(name) ?? null,
    aliasTargets: () => [],
    topNames: Object.freeze(TOP.slice()),
    builtAt: 'test',
  };
}

interface Options {
  config?: Partial<ResolvedConfig>;
  known?: string[];
}

function contextFor(name: string, options: Options = {}): CheckContext {
  return {
    corpus: makeCorpus(options.known),
    config: { ...BASE_CONFIG, ...options.config },
    delta: {
      changes: [
        {
          name,
          registryName: name,
          specifier: '^1.0.0',
          kind: 'added',
          depType: 'dependencies',
          protocol: 'registry',
          manifestPath: 'package.json',
        },
      ],
      lockEntryChanges: [],
      onlyBuiltAdded: [],
      lockfileFormat: 'npm',
      hasComparisonBase: true,
      workspaceLocalNames: new Set(),
      diagnostics: [],
    },
    npmrcRegistryPins: new Map<string, string>(),
    diagnostics: [] as Diagnostic[],
    allowed: [] as string[],
  };
}

function findingsFor(name: string, options: Options = {}) {
  return typosquatCheck(contextFor(name, options));
}

function only(name: string, options: Options = {}) {
  const findings = findingsFor(name, options);
  expect(findings).toHaveLength(1);
  return findings[0];
}

describe('typosquat top-name slip: the list positions', () => {
  test('the constants are what the documentation says', () => {
    expect(TOP_NAME_SLIP_MAX_RANK).toBe(500);
    expect(MIN_TOP_NAME_SLIP_TARGET_LENGTH).toBe(5);
  });

  test('the test list puts the boundary names where the tests assume', () => {
    const corpus = makeCorpus();
    expect(corpus.topRank('mongoose')).toBe(TOP_NAME_SLIP_MAX_RANK);
    expect(corpus.topRank('webpack')).toBe(TOP_NAME_SLIP_MAX_RANK + 1);
  });
});

describe('typosquat top-name slip: the three slips are medium', () => {
  test('loadsh, an adjacent transposition of lodash, is medium and names it', () => {
    const finding = only('loadsh');
    expect(finding.ruleId).toBe('typosquat');
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({
      matchedBy: 'character-transposition',
      target: 'lodash',
      targetRank: 1,
      slip: 'transposition',
    });
    expect(finding.message).toContain('"loadsh" transposes two characters of "lodash" (rank 1)');
    expect(finding.message).toContain('one slipped keystroke');
  });

  test.each([
    ['lodahs', 'lodash'],
    ['raect', 'react'],
    ['exrpess', 'express'],
    ['react-dmo', 'react-dom'],
    // A swap is a swap whatever the two characters are: a letter traded
    // with the hyphen, the digit or the scope slash beside it is the same
    // slipped keystroke, and is raised. Pinned so nobody assumes otherwise.
    ['reac-tdom', 'react-dom'],
    ['es-6promise', 'es6-promise'],
    ['e6s-promise', 'es6-promise'],
    ['@babelc/ore', '@babel/core'],
  ])('the transposition %s of %s is medium', (name, target) => {
    const finding = only(name);
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({ target, slip: 'transposition' });
  });

  test.each([
    ['lodassh', 'lodash'],
    ['llodash', 'lodash'],
    ['reactt', 'react'],
    ['expresss', 'express'],
  ])('the duplication %s of %s is medium', (name, target) => {
    const finding = only(name);
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({
      matchedBy: 'character-repetition',
      target,
      slip: 'duplication',
    });
  });

  test('a raised finding blocks at the default failOn and a low one does not', () => {
    const raised = findingsFor('loadsh').map((f) => ({ ...f, fingerprint: 'x' }) as Finding);
    expect(evaluateGate(raised, BASE_CONFIG.failOn)).toEqual({ blockingMatches: 1, exitCode: 1 });
    const low = findingsFor('lodarh').map((f) => ({ ...f, fingerprint: 'x' }) as Finding);
    expect(low).toHaveLength(1);
    expect(evaluateGate(low, BASE_CONFIG.failOn)).toEqual({ blockingMatches: 0, exitCode: 0 });
  });

  test('a name the corpus has never seen is raised the same way', () => {
    expect(only('loadsh', { known: [] }).severity).toBe('medium');
    expect(only('loadsh', { known: ['loadsh'] }).severity).toBe('medium');
  });
});

// Omission is not a slip (0.22.0). Each name here is reported by the older
// rules exactly as it was before the slip rule existed: low, under the rule
// name and target it always had, with no details.slip and no word of a slip.
describe('typosquat top-name slip: a letter left out is not raised', () => {
  test.each([
    ['lodas', 'lodash'],
    ['lodsh', 'lodash'],
    ['odash', 'lodash'],
    ['expres', 'express'],
    ['typscript', 'typescript'],
    ['mongoos', 'mongoose'],
    // Real packages, each one letter short of a real top name.
    ['inherit', 'inherits'],
    ['schedule', 'scheduler'],
    ['accept', 'accepts'],
    ['byte', 'bytes'],
    ['exec', 'execa'],
    ['mkdir', 'mkdirp'],
    ['readdir', 'readdirp'],
    ['mime-type', 'mime-types'],
  ])('the omission %s of %s is low', (name, target) => {
    const finding = only(name, { known: [name] });
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', distance: 1, target });
    expect(finding.details).not.toHaveProperty('slip');
    expect(finding.message).toBe(
      `"${name}" is a near-miss of "${target}" (rank ${makeCorpus().topRank(target)}). ` +
        'This is a resemblance only. dep-guard has no usage data for this name offline. ' +
        'Confirm the name is the package you meant to install.'
    );
  });

  // Issue 217: the sentence belongs to the low message alone.
  test('a medium slip does not call itself a resemblance only', () => {
    expect(only('loadsh').message).toBe(
      '"loadsh" transposes two characters of "lodash" (rank 1). That is one slipped keystroke from one of the ' +
        '500 most downloaded names, so it is reported at medium. ' +
        'Confirm the name is the package you meant to install.'
    );
  });

  test('a low omission does not block at the default failOn', () => {
    const findings = findingsFor('lodas').map((f) => ({ ...f, fingerprint: 'x' }) as Finding);
    expect(findings).toHaveLength(1);
    expect(evaluateGate(findings, BASE_CONFIG.failOn)).toEqual({ blockingMatches: 0, exitCode: 0 });
  });
});

describe('typosquat top-name slip: every other edit stays low', () => {
  // The whole of the rest of the name has to line up behind the slip.
  test('a transposition followed by a different tail is not a slip', () => {
    // "loadxh": the swap of "loadsh", then x for s. Two edits on a short
    // name, so no rule reports it at all.
    expect(findingsFor('loadxh')).toEqual([]);
  });

  test('a duplication followed by a different tail is not a slip', () => {
    const finding = only('loddaxh');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', distance: 2, target: 'lodash' });
    expect(finding.details).not.toHaveProperty('slip');
  });

  test('a substituted letter is low', () => {
    const finding = only('lodarh');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', target: 'lodash' });
    expect(finding.details).not.toHaveProperty('slip');
    expect(finding.message).not.toContain('slipped keystroke');
  });

  test('a neighbouring-key substitution is low', () => {
    const finding = only('lodazh');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'keyboard-adjacency', target: 'lodash' });
  });

  test('an inserted different letter is low', () => {
    const finding = only('lodaqsh');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', target: 'lodash' });
  });

  test('preact beside react, a letter added in front, is low', () => {
    const finding = only('preact', { known: ['preact'] });
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ target: 'react' });
  });

  test('two doubled letters are low', () => {
    const finding = only('reeactt');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'character-repetition', target: 'react' });
  });

  test('two edits on a long name are low', () => {
    const finding = only('typoscrypt');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', distance: 2 });
  });

  test('a separator swap is low', () => {
    const finding = only('react_dom');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'separator-swap' });
  });

  test('chai is not reported against chalk', () => {
    expect(findingsFor('chai', { known: ['chai'] })).toEqual([]);
  });
});

describe('typosquat top-name slip: what is left out', () => {
  test('a popular name is never raised, nor reported, whatever it is one slip from', () => {
    // color/colors are both in the head; callsite and axios are listed
    // further down and are one omission from callsites and gaxios.
    for (const name of ['color', 'colors', 'callsite', 'axios', 'lodash']) {
      expect(findingsFor(name)).toEqual([]);
    }
  });

  test.each([
    ['viet', 'character-transposition', 'vite'],
    ['vitee', 'character-repetition', 'vite'],
    ['uiud', 'character-transposition', 'uuid'],
    ['uuidd', 'character-repetition', 'uuid'],
  ])('%s, a slip of a four-character target, is reported low', (name, rule, target) => {
    const finding = only(name);
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: rule, target });
    expect(finding.details).not.toHaveProperty('slip');
  });

  test('the same edits one character up the scale are raised', () => {
    expect(only('raect').severity).toBe('medium');
    expect(only('chlak').severity).toBe('medium');
  });

  test('a short target still reports low, as it did', () => {
    const finding = only('viet');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'character-transposition', target: 'vite' });
  });

  test('a target on the last raised rank is raised and the next rank is not', () => {
    const raised = only('mongosoe');
    expect(raised.severity).toBe('medium');
    expect(raised.details).toMatchObject({ target: 'mongoose', targetRank: TOP_NAME_SLIP_MAX_RANK });

    const past = only('wepback');
    expect(past.severity).toBe('low');
    expect(past.details).toMatchObject({ target: 'webpack', targetRank: TOP_NAME_SLIP_MAX_RANK + 1 });
    expect(past.details).not.toHaveProperty('slip');
    expect(only('webpackk').severity).toBe('low');
  });

  test('a missing separator is low', () => {
    const finding = only('isstream', { known: ['isstream'] });
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', target: 'is-stream' });
    expect(finding.details).not.toHaveProperty('slip');
  });

  test('a missing digit is low', () => {
    const finding = only('json', { known: ['json'] });
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'edit-distance', target: 'json5' });
    expect(finding.details).not.toHaveProperty('slip');
  });

  // Only a doubled letter is a slip.
  test('a doubled separator is low', () => {
    const finding = only('is--stream');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'character-repetition', target: 'is-stream' });
    expect(finding.details).not.toHaveProperty('slip');
  });

  test('a doubled digit is low', () => {
    const finding = only('json55');
    expect(finding.severity).toBe('low');
    expect(finding.details).toMatchObject({ matchedBy: 'character-repetition', target: 'json5' });
    expect(finding.details).not.toHaveProperty('slip');
    const longer = only('es66-promise');
    expect(longer.severity).toBe('low');
    expect(longer.details).not.toHaveProperty('slip');
  });

  test('a slip inside the same scope is not raised', () => {
    // Only the owner of @types can publish there. An unpublished name is
    // still reported (and is unknown-package besides); a published one is a
    // sibling and is not reported at all.
    const unpublished = only('@types/noed');
    expect(unpublished.severity).toBe('low');
    expect(unpublished.details).toMatchObject({ target: '@types/node' });
    expect(unpublished.details).not.toHaveProperty('slip');
    expect(findingsFor('@types/noed', { known: ['@types/noed'] })).toEqual([]);
  });

  test('a slip in the scope itself is raised: anybody can register a scope', () => {
    const finding = only('@bable/core', { known: ['@bable/core'] });
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({ target: '@babel/core', slip: 'transposition' });
  });
});

describe('typosquat top-name slip: it sits beside the existing mechanisms', () => {
  test('an alias entry still wins and stays critical', () => {
    const finding = only('loadsh', { config: { extraAliases: { loadsh: ['lodash'] } } });
    expect(finding.severity).toBe('critical');
    expect(finding.details).toMatchObject({ matchedBy: 'alias-list', target: 'lodash' });
    expect(finding.details).not.toHaveProperty('slip');
  });

  test('an allow entry silences a raised finding and is recorded as used', () => {
    const ctx = contextFor('loadsh', { config: { allow: ['loadsh'] } });
    expect(typosquatCheck(ctx)).toEqual([]);
    expect(ctx.allowed).toEqual(['loadsh']);
  });

  test('a scope allow pattern silences a raised scoped finding', () => {
    const ctx = contextFor('@bable/core', { config: { allow: ['@bable/*'] } });
    expect(typosquatCheck(ctx)).toEqual([]);
  });

  test('a workspace-local name is not checked', () => {
    const ctx = contextFor('loadsh');
    ctx.delta.workspaceLocalNames = new Set(['loadsh']);
    expect(typosquatCheck(ctx)).toEqual([]);
  });

  test('the slip is reported even where an earlier rule would have named another target', () => {
    // "snak_ecase" differs only in its separator from the listed
    // "snak-ecase", which the separator rule would report, low. It is also
    // one swap from "snake_case" in the head; the slip is tried first, so
    // that is the target and the finding is medium.
    const finding = only('snak_ecase');
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({
      matchedBy: 'character-transposition',
      target: 'snake_case',
      slip: 'transposition',
    });
  });

  test('a name that is a slip of two head names is reported against the more popular', () => {
    const corpus = makeCorpus();
    const first = corpus.topRank('tagno-aplha');
    expect(first).toBeLessThan(corpus.topRank('tango-alpha') as number);
    const finding = only('tagno-alpha');
    expect(finding.severity).toBe('medium');
    expect(finding.details).toMatchObject({ target: 'tagno-aplha', targetRank: first });
  });

  test('a long pathological name is still checked quickly', () => {
    const started = Date.now();
    findingsFor('a'.repeat(5000));
    findingsFor(`${'ab'.repeat(2500)}`);
    expect(Date.now() - started).toBeLessThan(2000);
  });
});
