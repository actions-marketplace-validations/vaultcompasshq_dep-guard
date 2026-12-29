import {
  applyTyposquatAsymmetry,
  asymmetryCandidateNames,
  asymmetryLocalNames,
  ASYMMETRY_DOWNLOAD_FLOOR,
} from '../src/online/asymmetry.js';
import type { CheckContext, ResolvedConfig } from '../src/checks/types.js';
import type { Corpus } from '../src/corpus.js';
import type { Diagnostic, Finding } from '../src/types.js';

const STUB_CORPUS: Corpus = {
  hasName: () => false,
  topRank: () => null,
  aliasTargets: () => [],
  topNames: [],
  builtAt: 'test',
};

const BASE_CONFIG: ResolvedConfig = {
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

// A fresh config object every call, never the shared BASE_CONFIG reference
// itself -- a test that wrote onto it in place would leak into every test
// that runs after it in this file.
function makeContext(configOverrides: Partial<ResolvedConfig> = {}): CheckContext {
  return {
    corpus: STUB_CORPUS,
    config: { ...BASE_CONFIG, ...configOverrides },
    delta: {
      changes: [],
      lockEntryChanges: [],
      onlyBuiltAdded: [],
      lockfileFormat: 'npm',
      hasComparisonBase: true,
      workspaceLocalNames: new Set(),
      diagnostics: [],
    },
    npmrcRegistryPins: new Map(),
    diagnostics: [] as Diagnostic[],
    allowed: [] as string[],
  };
}

function typosquatFinding(overrides: Partial<Finding> = {}): Omit<Finding, 'fingerprint'> {
  return {
    ruleId: 'typosquat',
    severity: 'low',
    packageName: overrides.packageName ?? 'http-proxy-3',
    message: 'resemblance',
    manifestPath: 'package.json',
    details: { matchedBy: 'edit-distance', target: 'http-proxy' },
    ...overrides,
  };
}

// `noRecordNames` models a confirmed "npm answered, no download history"
// name (registry-client.ts's DownloadCountsResult.noRecord) -- distinct
// from a name that is simply absent from `counts` and not listed here,
// which models an unresolved absence: present in neither counts nor
// noRecord. This check does not know or care what upstream cause
// produces that absence (registry-client.ts resolves an ordinary
// single-name 404 into noRecord or throws before it ever reaches here --
// see its own DownloadCountsResult doc comment -- so in production this
// state means a defensive, malformed-response-shaped gap); the check's
// contract is simply that an unresolved name is left alone, regardless of
// why it is unresolved.
function fakeDeps(counts: Record<string, number>, noRecordNames: string[] = []) {
  const asked: string[][] = [];
  return {
    asked,
    fetchWeeklyDownloads: async (names: string[]) => {
      asked.push(names);
      const countsMap = new Map<string, number>();
      const noRecord = new Set<string>();
      for (const name of names) {
        if (name in counts) {
          countsMap.set(name, counts[name]);
        } else if (noRecordNames.includes(name)) {
          noRecord.add(name);
        }
      }
      return { counts: countsMap, noRecord };
    },
  };
}

describe('applyTyposquatAsymmetry', () => {
  test('escalates a low finding below the floor to high', async () => {
    const findings = [typosquatFinding({ packageName: 'react-codeshift' })];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({ 'react-codeshift': 4 }),
      diagnostics
    );
    expect(findings[0].severity).toBe('high');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: 4 });
    expect(findings[0].message).toContain('4');
    expect(findings[0].message).toContain('below the');
  });

  // The top-name slip (checks/typosquat.ts) reports medium offline. It is
  // still a resemblance the network can price, so it escalates like a low.
  test('escalates a medium top-name slip below the floor to high', async () => {
    const findings = [
      typosquatFinding({
        packageName: 'loadsh',
        severity: 'medium',
        details: { matchedBy: 'character-transposition', target: 'lodash', slip: 'transposition' },
      }),
    ];
    const deps = fakeDeps({ loadsh: 12 });
    await applyTyposquatAsymmetry(findings, makeContext(), deps, []);
    expect(deps.asked).toEqual([['loadsh']]);
    expect(findings[0].severity).toBe('high');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: 12, slip: 'transposition' });
  });

  test('leaves a medium top-name slip at or above the floor as medium, never lower', async () => {
    const findings = [typosquatFinding({ packageName: 'loadsh', severity: 'medium' })];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({ loadsh: ASYMMETRY_DOWNLOAD_FLOOR }),
      []
    );
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: ASYMMETRY_DOWNLOAD_FLOOR });
    expect(findings[0].message).toContain(String(ASYMMETRY_DOWNLOAD_FLOOR));
    expect(findings[0].message).toContain('was not escalated');
  });

  test('a medium top-name slip keeps its severity when the downloads API is unreachable', async () => {
    const findings = [typosquatFinding({ packageName: 'loadsh', severity: 'medium' })];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      {
        fetchWeeklyDownloads: async () => {
          throw new Error('offline');
        },
      },
      diagnostics
    );
    expect(findings[0].severity).toBe('medium');
    expect(diagnostics.map((d) => d.code)).toEqual(['online-check-unreachable']);
  });

  test('never touches a finding already high', async () => {
    const findings = [typosquatFinding({ packageName: 'loadsh', severity: 'high' })];
    const deps = fakeDeps({ loadsh: 0 });
    await applyTyposquatAsymmetry(findings, makeContext(), deps, []);
    expect(deps.asked).toEqual([]);
    expect(findings[0].details).not.toHaveProperty('onlineWeeklyDownloads');
  });

  test('leaves a finding at or above the floor as low', async () => {
    const findings = [typosquatFinding({ packageName: 'http-proxy-3' })];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({ 'http-proxy-3': ASYMMETRY_DOWNLOAD_FLOOR }),
      diagnostics
    );
    expect(findings[0].severity).toBe('low');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: ASYMMETRY_DOWNLOAD_FLOOR });
    expect(findings[0].message).toContain(String(ASYMMETRY_DOWNLOAD_FLOOR));
  });

  // Issue 163: an established near-miss stays at the severity the offline
  // pass gave it. The weekly count is written onto the finding so a reader
  // can see why it was not escalated. Severity is never lowered.
  test('annotates an established near-miss with its weekly downloads and never lowers severity', async () => {
    const findings = [
      typosquatFinding({
        packageName: 'ip-bigint',
        severity: 'low',
        message: '"ip-bigint" is a near-miss of "is-bigint" (rank 503). Confirm the name is the package you meant to install.',
      }),
    ];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({ 'ip-bigint': 228_000 }),
      []
    );
    expect(findings[0].severity).toBe('low');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: 228_000 });
    expect(findings[0].message).toContain('228000');
  });

  // Issue 217: the low message's two sentences. "This is a resemblance only"
  // stays true of a finding left at low, and is no longer true of one raised
  // to high. "No usage data offline" is not said beside a download count.
  const low = (packageName: string) =>
    typosquatFinding({
      packageName,
      message:
        `"${packageName}" is a near-miss of "is-bigint" (rank 503). ` +
        'This is a resemblance only. dep-guard has no usage data for this name offline. ' +
        'Confirm the name is the package you meant to install.',
    });

  test('a finding left at low keeps "a resemblance only" and drops "no usage data"; one raised to high drops both', async () => {
    const findings = [low('ip-bigint'), low('iz-bigint')];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ 'ip-bigint': 228_000, 'iz-bigint': 3 }), []);
    expect(findings.map((finding) => [finding.severity, finding.message])).toEqual([
      [
        'low',
        '"ip-bigint" is a near-miss of "is-bigint" (rank 503). ' +
          'This is a resemblance only. ' +
          'Confirm the name is the package you meant to install. The registry reports 228000 weekly downloads ' +
          'for this name, at or above the 2000/week floor, so it was not escalated.',
      ],
      [
        'high',
        '"iz-bigint" is a near-miss of "is-bigint" (rank 503). ' +
          'Confirm the name is the package you meant to install. The registry reports 3 weekly downloads ' +
          'for this name, below the 2000/week floor, so it is reported at high.',
      ],
    ]);
  });

  // The message's own sentences are the ones that change, never the same
  // words standing in a name it quotes (issue 222 follow-up).
  const SENTENCES = 'This is a resemblance only. dep-guard has no usage data for this name offline. ';
  test.each([
    ['the name', `x ${SENTENCES}y`, 'is-bigint'],
    ['the name it resembles', 'ip-bigint', `x ${SENTENCES}y`],
  ])('%s holding the two sentences prints whole, raised or left at low', async (_what, name, target) => {
    const head = `"${name}" is a near-miss of "${target}" (rank 503). `;
    const closing = 'Confirm the name is the package you meant to install.';
    const priced = async (downloads: number): Promise<string> => {
      const findings = [typosquatFinding({ packageName: name, message: `${head}${SENTENCES}${closing}` })];
      await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ [name]: downloads }), []);
      return `${findings[0].severity}: ${findings[0].message}`;
    };
    expect(await priced(3)).toBe(
      `high: ${head}${closing} The registry reports 3 weekly downloads for this name, below the 2000/week floor, ` +
        'so it is reported at high.'
    );
    expect(await priced(228_000)).toBe(
      `low: ${head}This is a resemblance only. ${closing} The registry reports 228000 weekly downloads for this name, ` +
        'at or above the 2000/week floor, so it was not escalated.'
    );
  });

  test('a medium finding, which has neither sentence, keeps them where a name holds them', async () => {
    const message = `"x ${SENTENCES}y" is a near-miss of "is-bigint". Confirm the name is the package you meant to install.`;
    const findings = [typosquatFinding({ packageName: 'x', severity: 'medium', message })];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ x: 3 }), []);
    expect(findings[0].message.startsWith(`${message} The registry reports 3 `)).toBe(true);
  });

  test('a finding the registry gave no answer for keeps both sentences: no count was written', async () => {
    const findings = [low('ip-bigint')];
    const before = findings[0].message;
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({}), []);
    expect(findings[0].message).toBe(before);
  });

  test('a finding with no download record is raised and drops both sentences', async () => {
    const findings = [low('ip-bigint')];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({}, ['ip-bigint']), []);
    expect(findings[0].severity).toBe('high');
    expect(findings[0].message).toBe(
      '"ip-bigint" is a near-miss of "is-bigint" (rank 503). Confirm the name is the package you meant to install. ' +
        'The registry has no download record for this name.'
    );
  });

  test('a second pass over the same finding does not write the download note twice', async () => {
    const findings = [
      typosquatFinding({
        packageName: 'ip-bigint',
        severity: 'low',
        message: '"ip-bigint" is a near-miss of "is-bigint" (rank 503). Confirm the name is the package you meant to install.',
      }),
    ];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ 'ip-bigint': 228_000 }), []);
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ 'ip-bigint': 228_000 }), []);
    expect(findings[0].severity).toBe('low');
    expect(findings[0].message.split('228000 weekly downloads')).toHaveLength(2);
  });

  test('escalates a finding when the API confirms it has no download record for it at all', async () => {
    // A name in noRecord means the API answered successfully and
    // explicitly confirmed it has no download record for this exact name
    // -- the archetypal case for a freshly-registered squat, and a
    // stronger signal than a low count, not a reason to skip it. This
    // replaces a prior version of this test that asserted the opposite
    // (leaving the finding alone on a name simply missing from the
    // response), which encoded the zero-download-blindness bug: a name
    // with no record at all was the one case the check could never fire
    // on.
    const findings = [typosquatFinding({ packageName: 'no-data-pkg' })];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({}, ['no-data-pkg']),
      diagnostics
    );
    expect(findings[0].severity).toBe('high');
    expect(findings[0].details).toMatchObject({ onlineWeeklyDownloads: 0 });
    expect(findings[0].message).toContain('no download record');
  });

  test('leaves a finding at its offline severity behind an unresolved absence', async () => {
    // Present in neither counts nor noRecord: genuinely unknown, not a
    // confirmed zero, regardless of what upstream cause produced the
    // absence (see the fakeDeps comment above). Must not escalate:
    // trusting an unresolved absence as a signal would let a broken
    // downloads fetch silently escalate every low typosquat match to high
    // instead of surfacing as online-check-unreachable.
    const findings = [typosquatFinding({ packageName: 'ambiguous-pkg' })];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({}), diagnostics);
    expect(findings[0].severity).toBe('low');
  });

  test('never touches a critical alias-list finding', async () => {
    const findings = [
      typosquatFinding({
        packageName: 'unused-imports',
        severity: 'critical',
        details: { matchedBy: 'alias-list', target: 'eslint-plugin-unused-imports' },
      }),
    ];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(
      findings,
      makeContext(),
      fakeDeps({ 'unused-imports': 0 }),
      diagnostics
    );
    expect(findings[0].severity).toBe('critical');
  });

  test('never touches a finding from a different rule', async () => {
    const findings: Omit<Finding, 'fingerprint'>[] = [
      {
        ruleId: 'version-hygiene',
        severity: 'low',
        packageName: 'left-pad',
        message: 'wildcard',
        manifestPath: 'package.json',
        details: {},
      },
    ];
    const diagnostics: Diagnostic[] = [];
    await applyTyposquatAsymmetry(findings, makeContext(), fakeDeps({ 'left-pad': 1 }), diagnostics);
    expect(findings[0].severity).toBe('low');
  });

  test('does nothing, and calls nothing, when there are no low typosquat findings', async () => {
    let called = false;
    const deps = {
      fetchWeeklyDownloads: async () => {
        called = true;
        return { counts: new Map<string, number>(), noRecord: new Set<string>() };
      },
    };
    await applyTyposquatAsymmetry([], makeContext(), deps, []);
    expect(called).toBe(false);
  });

  test('a fetch failure degrades to the offline severities with a diagnostic', async () => {
    const findings = [typosquatFinding({ packageName: 'react-codeshift' })];
    const diagnostics: Diagnostic[] = [];
    const deps = {
      fetchWeeklyDownloads: async () => {
        throw new Error('socket hang up');
      },
    };
    await applyTyposquatAsymmetry(findings, makeContext(), deps, diagnostics);
    expect(findings[0].severity).toBe('low');
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0].code).toBe('online-check-unreachable');
    expect(diagnostics[0].message).toContain('socket hang up');
  });

  // From the independent review after issues 66/67/70: this check predates
  // isNonPublicName (online/registry-scope.ts) and internalScopes/
  // internalPrefixes filtering entirely, and sent every low typosquat
  // finding's packageName to the downloads API regardless of either --
  // the same leak shape unknown-package and registered-squat had before
  // #70, just left standing in the one online check nobody had re-audited
  // once the shared rule existed.
  test('a name whose scope is pinned to a private registry in .npmrc is never sent to the downloads API', async () => {
    const ctx = makeContext();
    ctx.npmrcRegistryPins.set('@acme', 'https://npm.acme.example/');
    const findings = [typosquatFinding({ packageName: '@acme/pinned-thing' })];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ '@acme/pinned-thing': 4 });

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics);

    expect(deps.asked).toEqual([]);
    expect(findings[0].severity).toBe('low');
    expect(diagnostics.some((d) => d.code === 'typosquat-asymmetry-private-origin-skipped')).toBe(
      true
    );
    expect(
      diagnostics.find((d) => d.code === 'typosquat-asymmetry-private-origin-skipped')?.message
    ).toContain('@acme/pinned-thing');
  });

  test('a name in a configured internal prefix is never sent to the downloads API', async () => {
    const ctx = makeContext({ internalPrefixes: ['acme-'] });
    const findings = [typosquatFinding({ packageName: 'acme-internal-thing' })];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ 'acme-internal-thing': 4 });

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics);

    expect(deps.asked).toEqual([]);
    expect(findings[0].severity).toBe('low');
    // Silent by design, like every other check's internalScopes/
    // internalPrefixes filter: an adopter's own declared list needs no
    // diagnostic reminding them of it.
    expect(
      diagnostics.some((d) => d.code === 'typosquat-asymmetry-private-origin-skipped')
    ).toBe(false);
  });

  // The same three withholdings for a medium top-name slip: being raised
  // offline must not be what gets a private or local name sent.
  test('a medium finding under a privately pinned scope is not sent and stays medium', async () => {
    const ctx = makeContext();
    ctx.npmrcRegistryPins.set('@acme', 'https://npm.acme.example/');
    const findings = [typosquatFinding({ packageName: '@acme/loadsh', severity: 'medium' })];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ '@acme/loadsh': 0 });

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics);

    expect(deps.asked).toEqual([]);
    expect(findings[0].severity).toBe('medium');
    expect(diagnostics.map((d) => d.code)).toEqual(['typosquat-asymmetry-private-origin-skipped']);
    expect(asymmetryCandidateNames(findings, ctx)).toEqual([]);
  });

  test('a medium finding under a configured internal prefix is not sent and stays medium', async () => {
    const ctx = makeContext({ internalPrefixes: ['acme-'] });
    const findings = [typosquatFinding({ packageName: 'acme-loadsh', severity: 'medium' })];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ 'acme-loadsh': 0 });

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics);

    expect(deps.asked).toEqual([]);
    expect(findings[0].severity).toBe('medium');
    expect(diagnostics).toEqual([]);
    expect(asymmetryCandidateNames(findings, ctx)).toEqual([]);
  });

  test('a medium finding whose name the repository defines is not sent, stays medium, and is reported unchecked', async () => {
    const ctx = makeContext();
    ctx.localListing = [{ path: 'fixtures/package.json', name: 'loadsh' }] as unknown as CheckContext['localListing'];
    const findings = [typosquatFinding({ packageName: 'loadsh', severity: 'medium' })];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ loadsh: 0 });
    const unchecked: Array<{ name: string; step: string; reason: string }> = [];

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics, (entry) => unchecked.push(entry));

    expect(deps.asked).toEqual([]);
    expect(findings[0].severity).toBe('medium');
    expect(unchecked.map((entry) => [entry.name, entry.step])).toEqual([['loadsh', 'asymmetry']]);
    expect(asymmetryCandidateNames(findings, ctx)).toEqual([]);
    expect(asymmetryLocalNames(findings, ctx).map((entry) => entry.name)).toEqual(['loadsh']);
  });

  test('the names the budget gate would list include a medium finding beside a low one', () => {
    const findings = [
      typosquatFinding({ packageName: 'loadsh', severity: 'medium' }),
      typosquatFinding({ packageName: 'lodas', severity: 'low' }),
      typosquatFinding({ packageName: 'already-high', severity: 'high' }),
    ];
    expect(asymmetryCandidateNames(findings, makeContext())).toEqual(['loadsh', 'lodas']);
  });

  test('a public name with no npmrc pin still reaches the downloads API, alongside a pinned sibling that does not', async () => {
    const ctx = makeContext();
    ctx.npmrcRegistryPins.set('@acme', 'https://npm.acme.example/');
    const findings = [
      typosquatFinding({ packageName: '@acme/pinned-thing' }),
      typosquatFinding({ packageName: 'public-fresh-thing' }),
    ];
    const diagnostics: Diagnostic[] = [];
    const deps = fakeDeps({ 'public-fresh-thing': 4 });

    await applyTyposquatAsymmetry(findings, ctx, deps, diagnostics);

    expect(deps.asked).toEqual([['public-fresh-thing']]);
    expect(findings.find((f) => f.packageName === 'public-fresh-thing')?.severity).toBe('high');
    expect(findings.find((f) => f.packageName === '@acme/pinned-thing')?.severity).toBe('low');
  });
});
