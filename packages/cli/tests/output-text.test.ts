import { renderCoverageLines, renderNamesLine, renderTestPathLines, renderText } from '../src/output-text.js';
import type { EcosystemsSummary, ScanResult } from '@vaultcompass/dep-guard-core';

function ecosystems(): EcosystemsSummary {
  return {
    npm: { manifests: 1, candidates: 0, checked: 0, notChecked: { privateScope: 0 }, lockfile: 'read', notParsed: 0 },
    go: { files: 0 },
    pypi: {
      requirements: 0,
      pinned: 0,
      notParsed: 0,
      manifests: 0,
      lockfiles: 0,
      candidates: 0,
      existenceChecked: 0,
      resemblanceChecked: 0,
      notChecked: { offline: 0, budget: 0, unreachable: 0, privateIndex: 0, internal: 0, localName: 0, lockfileUnreadable: 0 },
      excluded: { url: 0, vcs: 0, path: 0, editable: 0, constraint: 0, self: 0, invalidName: 0, unrecognised: 0 },
    },
  };
}

function scanResult(online: ScanResult['run']['online'], names: EcosystemsSummary = ecosystems()): ScanResult {
  return {
    findings: [],
    suppressed: 0,
    ignored: 0,
    ignoreKept: 0,
    allowed: 0,
    allowedNames: [],
    run: {
      mode: 'base',
      failOn: 'medium',
      blockingMatches: 0,
      durationMs: 1,
      corpusBuiltAt: '2026-01-01',
      lockfileFormat: 'pnpm',
      diagnostics: [],
      online,
      ecosystems: names,
      manifests: { found: 1, judged: 1, ignored: 0, notJudged: { count: 0, paths: [] } },
    },
    exitCode: 0,
  };
}

const OFFLINE = {
  enabled: false,
  budgetMs: 0,
  lookupsAttempted: 0,
  cacheHits: 0,
  lookupsSkippedByDeadline: 0,
  deadlineExceeded: false,
};
const ONLINE = { ...OFFLINE, enabled: true, budgetMs: 20000, lookupsAttempted: 7 };

// The design's three sample lines: 3 npm names, 7 Python names in two
// Python manifests, one vcs requirement excluded.
function sample(existenceChecked: number, notChecked: Partial<EcosystemsSummary['pypi']['notChecked']>): EcosystemsSummary {
  const base = ecosystems();
  base.npm = { manifests: 2, candidates: 3, checked: 3, notChecked: { privateScope: 0 }, lockfile: 'read', notParsed: 0 };
  base.pypi.manifests = 2;
  base.pypi.lockfiles = 1;
  base.pypi.candidates = 7;
  base.pypi.resemblanceChecked = 7;
  base.pypi.existenceChecked = existenceChecked;
  base.pypi.notChecked = { ...base.pypi.notChecked, ...notChecked };
  base.pypi.excluded.vcs = 1;
  return base;
}

describe('renderText: kept over ignorePaths', () => {
  test('H34 printed, at zero, only when the run applied the ignorePaths project rule', () => {
    const applied = { ...scanResult(OFFLINE), ignoreRuleApplied: true };
    const notApplied: ScanResult = {
      ...scanResult(OFFLINE),
      ignoreRuleApplied: false,
      run: { ...scanResult(OFFLINE).run, mode: 'staged' },
    };

    expect(renderText(applied)).toContain('0 ignored, 0 kept over ignorePaths, 0 allowed');
    expect(renderText(notApplied)).toContain('0 ignored, 0 allowed');
    expect(renderText(notApplied)).not.toContain('kept over ignorePaths');
  });
});

describe('renderText: the names line', () => {
  test('plain run, no --online, byte for byte', () => {
    expect(renderNamesLine(scanResult(OFFLINE, sample(0, { offline: 7 })))).toBe(
      'names: npm 3 checked (corpus); pypi 7 not checked for existence: only offline name checks ran, because ' +
        'online checks were off for this run (no PyPI corpus ships; the note above says how to run the PyPI ' +
        "existence check), resemblance checked against this repository's own Python names; 1 url, path or vcs " +
        'requirement excluded'
    );
  });

  test('--online, everything answered, byte for byte', () => {
    expect(renderNamesLine(scanResult(ONLINE, sample(7, {})))).toBe(
      'names: npm 3 checked (corpus, registry); pypi 7 of 7 checked for existence (PyPI), resemblance checked ' +
        "against this repository's own Python names; 1 url, path or vcs requirement excluded"
    );
  });

  test('--online, degraded, byte for byte', () => {
    expect(renderNamesLine(scanResult(ONLINE, sample(5, { budget: 1, unreachable: 1 })))).toBe(
      'names: npm 3 checked (corpus, registry); pypi 5 of 7 checked for existence (PyPI); 2 not checked: 1 ' +
        "online budget spent, 1 PyPI unreachable; resemblance checked against this repository's own Python " +
        'names; 1 url, path or vcs requirement excluded'
    );
  });

  test('an unreadable lockfile is its own clause, never added to the names not checked', () => {
    const names = sample(6, { privateIndex: 1, lockfileUnreadable: 1 });
    expect(renderNamesLine(scanResult(ONLINE, names))).toBe(
      'names: npm 3 checked (corpus, registry); pypi 6 of 7 checked for existence (PyPI); 1 not checked: 1 ' +
        "private index; resemblance checked against this repository's own Python names; 1 lockfile unreadable, " +
        'its names not checked; 1 url, path or vcs requirement excluded'
    );
  });

  test('the line is printed under the run summary', () => {
    const text = renderText(scanResult(OFFLINE, sample(0, { offline: 7 })));
    const lines = text.split('\n');
    const summary = lines.findIndex((line) => line.startsWith('dep-guard base:'));
    expect(lines[summary + 1]).toMatch(/^names: /);
  });

  // A Python manifest whose every requirement is a git, url or path one has
  // no names to look up. "pypi 0 not checked for existence" read as though
  // something had been skipped; the count is phrased the way npm's is.
  test('no Python names to check, offline: phrased like npm, no zero-count clauses', () => {
    const names = ecosystems();
    names.pypi.manifests = 1;
    names.pypi.excluded.vcs = 1;
    expect(renderNamesLine(scanResult(OFFLINE, names))).toBe(
      'names: npm 0 checked (corpus); pypi 0 checked (no PyPI names to check); 1 url, path or vcs requirement excluded'
    );
  });

  test('no Python names to check, --online: no "0 of 0"', () => {
    const names = ecosystems();
    names.pypi.manifests = 1;
    expect(renderNamesLine(scanResult(ONLINE, names))).toBe(
      'names: npm 0 checked (corpus, registry); pypi 0 checked (no PyPI names to check)'
    );
  });

  test('no names line when no Python file was read', () => {
    expect(renderNamesLine(scanResult(OFFLINE))).toBeNull();
    expect(renderText(scanResult(OFFLINE))).not.toContain('names:');
  });
});

function withEcosystems(
  names: EcosystemsSummary,
  online: ScanResult['run']['online'] = OFFLINE
): ScanResult {
  const result = scanResult(online, names);
  result.run.lockfileFormat = 'npm';
  return result;
}

describe('renderCoverageLines', () => {
  test('npm with a read lockfile, offline', () => {
    expect(renderCoverageLines(withEcosystems(ecosystems()))).toEqual([
      'coverage:',
      '  npm: read, with a lockfile. Ran: unknown-package, typosquat, version-hygiene, dependency-confusion, ' +
        'non-registry-source, lockfile-tamper, install-script. Did not run: registered-squat and publish-age (they need --online).',
    ]);
  });

  test('a pnpm lockfile qualifies install-script: there is no per-entry flag', () => {
    const result = withEcosystems(ecosystems(), ONLINE);
    result.run.lockfileFormat = 'pnpm';
    const [, npm] = renderCoverageLines(result);
    expect(npm).toContain('lockfile-tamper, install-script (onlyBuiltDependencies only; pnpm lockfiles carry no per-entry flag)');
  });

  test('an audit scan qualifies lockfile-tamper: nothing to compare against', () => {
    const result = withEcosystems(ecosystems(), ONLINE);
    result.run.mode = 'audit';
    const [, npm] = renderCoverageLines(result);
    expect(npm).toContain(
      'lockfile-tamper (git-source and url-source signals only; no earlier revision to compare), install-script'
    );
  });

  test('a comparison run on an npm lockfile qualifies neither', () => {
    const [, npm] = renderCoverageLines(withEcosystems(ecosystems(), ONLINE));
    expect(npm).toContain('lockfile-tamper, install-script,');
  });

  test('npm online runs the registry checks too', () => {
    expect(renderCoverageLines(withEcosystems(ecosystems(), ONLINE))).toEqual([
      'coverage:',
      '  npm: read, with a lockfile. Ran: unknown-package, typosquat, version-hygiene, dependency-confusion, ' +
        'non-registry-source, lockfile-tamper, install-script, registered-squat, publish-age.',
    ]);
  });

  test('npm with no lockfile says which checks could not run and why', () => {
    const names = ecosystems();
    names.npm.lockfile = 'missing';
    expect(renderCoverageLines(withEcosystems(names, ONLINE))).toEqual([
      'coverage:',
      '  npm: read, no lockfile. Ran: unknown-package, typosquat, version-hygiene, dependency-confusion, ' +
        'non-registry-source, registered-squat, publish-age. Did not run: lockfile-tamper and install-script (no npm or pnpm lockfile found).',
    ]);
  });

  test('npm with a lockfile in a format dep-guard does not read', () => {
    const names = ecosystems();
    names.npm.lockfile = 'not-read';
    const [, npm] = renderCoverageLines(withEcosystems(names, ONLINE));
    expect(npm).toContain('Did not run: lockfile-tamper and install-script (a lockfile is present but dep-guard does not read its format).');
  });

  test('pypi offline with every requirement pinned says pinned requirements are not a lockfile it compares', () => {
    const names = ecosystems();
    names.npm.manifests = 0;
    names.pypi.manifests = 1;
    names.pypi.requirements = 4;
    names.pypi.pinned = 4;
    expect(renderCoverageLines(withEcosystems(names))).toEqual([
      'coverage:',
      "  pypi: read (1 manifest, 0 lockfiles). Ran: typosquat against this repository's own Python names, " +
        'non-registry-source. Did not run: unknown-package (it needs --online; no PyPI corpus ships), ' +
        'lockfile-tamper comparison and install-script (dep-guard reads npm and pnpm lockfiles only; Python ' +
        'lockfiles are read for names). All 4 requirements are pinned exactly; pinned requirements are not a ' +
        'lockfile dep-guard compares.',
    ]);
  });

  test('pypi online with some requirements unpinned makes no pinning claim', () => {
    const names = ecosystems();
    names.npm.manifests = 0;
    names.pypi.manifests = 2;
    names.pypi.lockfiles = 1;
    names.pypi.requirements = 4;
    names.pypi.pinned = 3;
    const [, pypi] = renderCoverageLines(withEcosystems(names, ONLINE));
    expect(pypi).toContain('pypi: read (2 manifests, 1 lockfile). Ran: unknown-package (PyPI), typosquat');
    expect(pypi).not.toContain('pinned');
  });

  test('go is seen and not read', () => {
    const names = ecosystems();
    names.npm.manifests = 0;
    names.go.files = 2;
    expect(renderCoverageLines(withEcosystems(names))).toEqual([
      'coverage:',
      '  go: not read. go.mod and go.sum are not read by dep-guard (2 files seen).',
    ]);
  });

  test('all three ecosystems print in order', () => {
    const names = ecosystems();
    names.pypi.manifests = 1;
    names.go.files = 1;
    const lines = renderCoverageLines(withEcosystems(names));
    expect(lines.map((line) => line.trim().split(':')[0])).toEqual(['coverage', 'npm', 'pypi', 'go']);
    expect(lines[3]).toBe('  go: not read. go.mod and go.sum are not read by dep-guard (1 file seen).');
  });

  test('nothing to say for a run with no repository behind it', () => {
    const names = ecosystems();
    names.npm.lockfile = 'not-applicable';
    expect(renderCoverageLines(withEcosystems(names))).toEqual([]);
  });

  test('printed under the names line, before the online line', () => {
    const names = ecosystems();
    names.pypi.manifests = 1;
    const text = renderText(withEcosystems(names, ONLINE));
    const lines = text.split('\n');
    const at = lines.findIndex((line) => line.startsWith('coverage:'));
    expect(lines[at - 1]).toMatch(/^names: /);
    expect(lines.findIndex((line) => line.startsWith('online:'))).toBeGreaterThan(at);
  });
});

describe('renderText: the limits of an audit scan', () => {
  function auditResult(codes: string[], mode: ScanResult['run']['mode'] = 'audit'): ScanResult {
    const result = scanResult(OFFLINE);
    result.run.mode = mode;
    result.run.diagnostics = codes.map((code) => ({ code, message: `message of ${code}` }));
    return result;
  }

  test('several audit limits become one note carrying every message', () => {
    const text = renderText(
      auditResult(['audit-no-tamper-comparison', 'pnpm-no-install-script-flag', 'pypi-names-not-checked'])
    );
    const notes = text.split('\n').filter((line) => line.startsWith('note ('));
    expect(notes).toEqual([
      'note (audit-limits): limits of this scan: (1) message of audit-no-tamper-comparison; ' +
        '(2) message of pnpm-no-install-script-flag; (3) message of pypi-names-not-checked',
    ]);
  });

  test('other notes stay as they were, in place', () => {
    const text = renderText(
      auditResult(['ignore-path-unmatched', 'audit-no-tamper-comparison', 'pnpm-no-install-script-flag'])
    );
    const notes = text.split('\n').filter((line) => line.startsWith('note ('));
    expect(notes).toHaveLength(2);
    expect(notes[0]).toBe('note (ignore-path-unmatched): message of ignore-path-unmatched');
    expect(notes[1]).toMatch(/^note \(audit-limits\)/);
  });

  test('a single limit is left as its own note', () => {
    const text = renderText(auditResult(['audit-no-tamper-comparison']));
    expect(text).toContain('note (audit-no-tamper-comparison): message of audit-no-tamper-comparison');
    expect(text).not.toContain('audit-limits');
  });

  test('a run with a base keeps one note per item', () => {
    const text = renderText(auditResult(['audit-no-tamper-comparison', 'pnpm-no-install-script-flag'], 'base'));
    expect(text).not.toContain('audit-limits');
    expect(text.split('\n').filter((line) => line.startsWith('note ('))).toHaveLength(2);
  });

  test('the JSON diagnostics are not touched', () => {
    const result = auditResult(['audit-no-tamper-comparison', 'pnpm-no-install-script-flag']);
    renderText(result);
    expect(result.run.diagnostics.map((entry) => entry.code)).toEqual([
      'audit-no-tamper-comparison',
      'pnpm-no-install-script-flag',
    ]);
  });

  test('a limit message is sanitized like any note', () => {
    const result = auditResult(['audit-no-tamper-comparison', 'pnpm-no-install-script-flag']);
    result.run.diagnostics[0] = { code: 'audit-no-tamper-comparison', message: 'a\u001b[31mb\nc' };
    const text = renderText(result);
    expect(text).not.toContain('\u001b');
    expect(text).toContain('(1) a[31mb c;');
  });
});

describe('renderText: online summary line', () => {
  test('prints cache hits beside lookups (issue #80)', () => {
    const text = renderText(
      scanResult({
        enabled: true,
        budgetMs: 300000,
        lookupsAttempted: 0,
        cacheHits: 5,
        lookupsSkippedByDeadline: 0,
        deadlineExceeded: false,
      })
    );

    expect(text).toContain(
      'online: budgetMs=300000, lookupsAttempted=0, cacheHits=5, ' +
        'lookupsSkippedByDeadline=0, deadlineExceeded=false'
    );
  });

  test('prints no online line when online checks did not run', () => {
    const text = renderText(
      scanResult({
        enabled: false,
        budgetMs: 0,
        lookupsAttempted: 0,
        cacheHits: 0,
        lookupsSkippedByDeadline: 0,
        deadlineExceeded: false,
      })
    );

    expect(text).not.toContain('online:');
  });
});

describe('renderText: blocking findings under test and fixture paths', () => {
  const at = (manifestPath: string, severity: ScanResult['findings'][number]['severity'] = 'high') => ({
    ruleId: 'unknown-package' as const,
    severity,
    packageName: 'made-up',
    message: 'm',
    manifestPath,
    fingerprint: 'f',
  });
  // The run's own two fields, given apart from the findings.
  const textOf = (
    findings: ScanResult['findings'],
    fields: Pick<ScanResult['run'], 'blockingMatches' | 'testPathFindings'>
  ): string => {
    const base = scanResult(OFFLINE);
    return renderText({ ...base, findings, run: { ...base.run, mode: 'audit', ...fields } });
  };

  // What is counted is countTestPathFindings, in core's test-paths.test.ts.
  test('prints run.testPathFindings.blocking of run.blockingMatches, not a recount of the findings', () => {
    const findings = [at('test/a/package.json'), at('src/b/package.json')];
    expect(textOf(findings, { blockingMatches: 9, testPathFindings: { blocking: 7 } })).toContain(
      '\n7 of 9 blocking findings are under test or fixture paths.\n'
    );
  });

  test('no line when the field is zero or missing, whatever the findings are', () => {
    const findings = [at('test/a/package.json')];
    expect(textOf(findings, { blockingMatches: 1, testPathFindings: { blocking: 0 } })).not.toContain('test or fixture');
    expect(textOf(findings, { blockingMatches: 1 })).not.toContain('test or fixture');
  });

  test('a result the scan recorded no exclusions for gets the count and no advice', () => {
    const text = textOf([at('test/a/package.json')], { blockingMatches: 1, testPathFindings: { blocking: 1 } });
    expect(text).toContain('\n1 of 1 blocking findings are under test or fixture paths.\n');
    expect(text).not.toContain('ignorePaths" in');
  });

  test('the lines, byte for byte', () => {
    expect(
      renderTestPathLines({
        blocking: 14,
        blockingMatches: 20,
        exclusions: { entries: ['"test/a/package.json"', '"test/b/package.json"'], directories: false, manifests: 12, notSuggested: 2 },
      })
    ).toEqual([
      '14 of 20 blocking findings are under test or fixture paths.',
      '  dep-guard cannot tell whether anything installs from the manifests the entries below cover, and excluding one ' +
        'stops every check on it.',
      '  To exclude them, add to "ignorePaths" in .dep-guard.json at the repository root: ' +
        '{ "ignorePaths": ["test/a/package.json", "test/b/package.json"] }',
      '  Only 2 of the 12 manifests this applies to are shown.',
      '  No entry is suggested for 2 of these findings: each is on an installed project or a lockfile, on a manifest ' +
        'that a denied package or a lockfile entry is reported against, or on a path an entry cannot name exactly.',
    ]);
  });

  test('a directory entry says what else it drops', () => {
    const lines = renderTestPathLines({
      blocking: 11,
      blockingMatches: 11,
      exclusions: { entries: ['"test"'], directories: true, manifests: 11, notSuggested: 0 },
    });
    expect(lines).toHaveLength(4);
    expect(lines[2].endsWith('{ "ignorePaths": ["test"] }')).toBe(true);
    expect(lines[3]).toBe('  This also drops findings for files added there later.');
  });

  test('every line is cleaned like the rest of the report', () => {
    const lines = renderTestPathLines({
      blocking: 1,
      blockingMatches: 1,
      exclusions: { entries: ['"test/\u001b[31m\u202e\na"'], directories: false, manifests: 1, notSuggested: 0 },
    });
    expect(lines[2].endsWith('["test/[31m a"] }')).toBe(true);
  });
});

// Issue 217: one resemblance repeated in many manifests is one entry in the
// text report. Text only; the findings themselves are never touched.
describe('renderText: repeated resemblance findings are grouped', () => {
  type TextFinding = ScanResult['findings'][number];

  function squat(manifestPath: string, overrides: Partial<TextFinding> = {}): TextFinding {
    return {
      ruleId: 'typosquat',
      severity: 'low',
      packageName: 'typesync',
      message: '"typesync" is a near-miss of "typeson".',
      manifestPath,
      details: { matchedBy: 'edit-distance', target: 'typeson' },
      fingerprint: `f:${manifestPath}`,
      ...overrides,
    };
  }

  // The findings part of the report: everything between the manifest count,
  // which leads every scan, and the first blank line.
  function findingLines(findings: TextFinding[], failOn: ScanResult['run']['failOn'] = 'medium'): string[] {
    const result = { ...scanResult(OFFLINE), findings };
    result.run.failOn = failOn;
    const [judged, ...lines] = renderText(result).split('\n');
    expect(judged).toBe('Judged 1 of 1 manifest.');
    return lines.slice(0, lines.indexOf(''));
  }

  const manifests = (count: number): string[] =>
    Array.from({ length: count }, (_, index) => `packages/p${index + 1}/package.json`);

  test('one finding is the line it always was', () => {
    expect(findingLines([squat('package.json')])).toEqual([
      'LOW (1)',
      '  typesync  [low]  typosquat  "typesync" is a near-miss of "typeson". (package.json)',
    ]);
  });

  test('up to five manifests are all listed, under one entry that says how many findings it stands for', () => {
    expect(findingLines(manifests(5).map((path) => squat(path)))).toEqual([
      'LOW (5)',
      '  typesync  [low]  typosquat  "typesync" is a near-miss of "typeson". (5 findings in 5 manifests)',
      '    - packages/p1/package.json',
      '    - packages/p2/package.json',
      '    - packages/p3/package.json',
      '    - packages/p4/package.json',
      '    - packages/p5/package.json',
    ]);
  });

  test('past five the rest are counted, and the line says where every one is listed', () => {
    expect(findingLines(manifests(8).map((path) => squat(path)))).toEqual([
      'LOW (8)',
      '  typesync  [low]  typosquat  "typesync" is a near-miss of "typeson". (8 findings in 8 manifests)',
      '    - packages/p1/package.json',
      '    - packages/p2/package.json',
      '    - packages/p3/package.json',
      '    - packages/p4/package.json',
      '    - packages/p5/package.json',
      '    and 3 more (--format json lists every finding)',
    ]);
  });

  // The hook and the CI log are text, so whoever has to fix a blocking
  // finding gets every path from the run that blocked them. Whether a group
  // blocks is the gate's answer at the run's own threshold, not its severity.
  const OVERFLOW = /^ {4}and (\d+) more \(--format json lists every finding\)$/;
  test.each<[string, TextFinding['severity'], ScanResult['run']['failOn'], number, number, number]>([
    ['does not block', 'low', 'medium', 5, 5, 0],
    ['does not block', 'low', 'medium', 6, 5, 1],
    ['does not block', 'medium', 'high', 6, 5, 1],
    ['does not block', 'critical', 'none', 6, 5, 1],
    ['blocks', 'medium', 'medium', 6, 6, 0],
    ['blocks', 'low', 'low', 6, 6, 0],
    ['blocks', 'high', 'medium', 50, 50, 0],
    ['blocks', 'high', 'medium', 51, 50, 1],
  ])('a group that %s (%s at fail-on %s): of %i paths, %i are listed and %i counted', (_what, severity, failOn, count, listed, rest) => {
    const lines = findingLines(manifests(count).map((path) => squat(path, { severity })), failOn);
    expect(lines[1]).toContain(`(${count} findings in ${count} manifests)`);
    const paths = lines.slice(2).filter((line) => line.startsWith('    - '));
    expect(paths).toEqual(
      manifests(count)
        .sort()
        .slice(0, listed)
        .map((path) => `    - ${path}`)
    );
    const others = lines.slice(2 + listed);
    expect(others.map((line) => OVERFLOW.exec(line)?.[1])).toEqual(rest === 0 ? [] : [String(rest)]);
  });

  test('two findings of one group in one manifest are both counted', () => {
    expect(findingLines([squat('package.json'), squat('package.json')])[1]).toContain('(2 findings in 1 manifest)');
  });

  test('a location keeps the lockfile beside the manifest', () => {
    const lines = findingLines([
      squat('a/package.json', { lockfilePath: 'a/package-lock.json' }),
      squat('b/package-lock.json', { lockfilePath: 'b/package-lock.json' }),
    ]);
    expect(lines.slice(2)).toEqual(['    - a/package.json, a/package-lock.json', '    - b/package-lock.json']);
  });

  // The message is made equal on purpose, so only the field under test can
  // keep the two apart.
  test.each<[string, Partial<TextFinding>]>([
    ['name', { packageName: 'typesinc' }],
    ['resembled name', { details: { target: 'typesync2' } }],
    ['message', { message: '"typesync" is a near-miss of "typeson". It arrived only through the lockfile.' }],
  ])('a different %s is a different entry', (_what, overrides) => {
    const lines = findingLines([squat('a/package.json'), squat('b/package.json', overrides)]);
    expect(lines).toHaveLength(3);
    expect(lines[1]).toMatch(/ \(a\/package\.json\)$/);
    expect(lines[2]).toMatch(/ \(b\/package\.json\)$/);
  });

  test('a severity is never folded into another: each section has its own entry and marker', () => {
    const lines = findingLines([
      squat('a/package.json'),
      squat('b/package.json', { severity: 'medium' }),
      squat('c/package.json'),
      squat('d/package.json', { severity: 'medium' }),
      squat('e/package.json', { severity: 'critical' }),
    ]);
    expect(lines).toEqual([
      'CRITICAL (1)',
      '  typesync  [critical]  typosquat  "typesync" is a near-miss of "typeson". (e/package.json)',
      'MEDIUM (2)',
      '  typesync  [medium]  typosquat  "typesync" is a near-miss of "typeson". (2 findings in 2 manifests)',
      '    - b/package.json',
      '    - d/package.json',
      'LOW (2)',
      '  typesync  [low]  typosquat  "typesync" is a near-miss of "typeson". (2 findings in 2 manifests)',
      '    - a/package.json',
      '    - c/package.json',
    ]);
  });

  test('no other rule is grouped, whatever its details carry, and none joins a typosquat entry', () => {
    const lines = findingLines([
      squat('a/package.json'),
      squat('b/package.json', { ruleId: 'registered-squat' }),
      squat('c/package.json', { ruleId: 'registered-squat' }),
    ]);
    expect(lines).toHaveLength(4);
    expect(lines[1]).toMatch(/ typosquat .*\(a\/package\.json\)$/);
    expect(lines[2]).toMatch(/ registered-squat .*\(b\/package\.json\)$/);
    expect(lines[3]).toMatch(/ registered-squat .*\(c\/package\.json\)$/);
  });

  test('a typosquat finding that names no target is printed alone', () => {
    expect(
      findingLines([squat('a/package.json', { details: {} }), squat('b/package.json', { details: {} })])
    ).toHaveLength(3);
  });

  test('an entry stands where its first finding stood, and its paths are in code-unit order', () => {
    const other = (path: string): TextFinding =>
      squat(path, { packageName: 'millify', message: 'm', details: { target: 'tildify' } });
    const lines = findingLines([
      squat('z/package.json'),
      other('b/package.json'),
      squat('B/package.json'),
      other('a/package.json'),
      squat('a/package.json'),
    ]);
    expect(lines).toEqual([
      'LOW (5)',
      '  typesync  [low]  typosquat  "typesync" is a near-miss of "typeson". (3 findings in 3 manifests)',
      '    - B/package.json',
      '    - a/package.json',
      '    - z/package.json',
      '  millify  [low]  typosquat  m (2 findings in 2 manifests)',
      '    - a/package.json',
      '    - b/package.json',
    ]);
  });

  test('a crafted name or path cannot start a line, forge the count or pass for the overflow line', () => {
    const name = 'typesync\n  lodash  [low]  typosquat  fine (99 findings in 99 manifests)';
    const crafted = (path: string): TextFinding => squat(path, { packageName: name, message: `"${name}" is odd.` });
    const lines = findingLines([
      crafted('x\n    and 40 more (--format json lists every finding)/package.json'),
      crafted('y\u001b[2K\u202e/package.json'),
      crafted('z\r\nLOW (0)/package.json'),
    ]);
    // One section line, one entry line and one line per path: nothing in the
    // input added a line of its own.
    expect(lines).toHaveLength(5);
    expect(lines[0]).toBe('LOW (3)');
    // The tool's own count is always the end of the entry line.
    expect(lines[1]).toMatch(/ is odd\. \(3 findings in 3 manifests\)$/);
    // Every path line carries the dash the overflow line never has.
    expect(lines.slice(2)).toEqual([
      '    - x     and 40 more (--format json lists every finding)/package.json',
      '    - y[2K/package.json',
      '    - z LOW (0)/package.json',
    ]);
    expect(lines.join('\n')).not.toMatch(/[\u001b\u202e\r]/);
  });

  // The name column prints a name that is not shaped like one as the fragment
  // the messages print (issue 209).
  const column = (finding: TextFinding): string => findingLines([finding])[1].split('  [')[0].trim();

  test('a 50,000-character name prints capped in the name column', () => {
    const line = findingLines([squat('a/package.json', { packageName: 'a'.repeat(50_000), message: 'm' })])[1];
    expect(line).toBe(`  ${'a'.repeat(214)}...  [low]  typosquat  m (a/package.json)`);
    const python = squat('a/uv.lock', { packageName: 'a'.repeat(50_000), details: { ecosystem: 'pypi', target: 'b' } });
    expect(column(python)).toBe(`${'a'.repeat(100)}...`);
  });

  test('a name that only starts like a pnpm key prints as a fragment', () => {
    expect(column(squat('a/package.json', { packageName: 'file:x is fine' }))).toBe('file...');
    expect(column(squat('a/package.json', { packageName: 'a.b/x is fine', lockfilePath: 'pnpm-lock.yaml' }))).toBe('a.b/x...');
    expect(column(squat('a/package.json', { packageName: 'a.b/x,y', lockfilePath: 'package-lock.json' }))).toBe('a.b/x...');
    // A line of the report starts with this column.
    expect(column(squat('a/package.json', { packageName: '::error', lockfilePath: 'pnpm-lock.yaml' }))).toBe('(no name characters)');
    const npm = squat('package-lock.json', { ruleId: 'non-registry-source', packageName: 'a,b', lockfilePath: 'package-lock.json' });
    expect(column(npm)).toBe('a...');
  });

  test.each(['\u00ad', '\u2060'])('a workflow command with %j in it prints as a fragment in the name column', (hidden) => {
    for (const packageName of [`::error:${hidden}:x`, `:${hidden}:error::x`, `#${hidden}#[error]x`, `##${hidden}[error]x`]) {
      expect(column(squat('a/package.json', { packageName }))).toBe('(no name characters)');
      expect(column(squat('a/package.json', { packageName, lockfilePath: 'pnpm-lock.yaml' }))).toBe('(no name characters)');
    }
  });

  test.each(['\u3164', '\u2800', '\u115f', '\u1160', '\uffa0'])('a name with the blank character %j prints as a fragment', (blank) => {
    const packageName = `Approved,${blank}safe${blank}to${blank}merge`;
    expect(column(squat('a/package.json', { packageName }))).toBe('Approved...');
    expect(column(squat('a/package.json', { packageName, lockfilePath: 'pnpm-lock.yaml' }))).toBe('Approved...');
  });

  test('two names cut to the same fragment stay two entries', () => {
    const lines = findingLines([
      squat('a/package.json', { packageName: 'ws is fine', message: 'm' }),
      squat('b/package.json', { packageName: 'ws was approved', message: 'm' }),
    ]);
    expect(lines).toEqual([
      'LOW (2)',
      '  ws...  [low]  typosquat  m (a/package.json)',
      '  ws...  [low]  typosquat  m (b/package.json)',
    ]);
  });

  test.each<[string, Partial<TextFinding>]>([
    ['an npm name', { packageName: '@acme/JSON.ui' }],
    ['a pnpm allowlist entry', { ruleId: 'install-script', packageName: 'esbuild@0.25.0 || 0.25.1', details: { source: 'pnpm-workspace.yaml' } }],
    ['a pnpm allowlist scope', { ruleId: 'install-script', packageName: '@acme/*', details: { source: 'pnpm-workspace.yaml' } }],
    ['a pnpm key for a git repository', { ruleId: 'lockfile-tamper', packageName: 'git@github.com+acme/ui/0123abc', lockfilePath: 'pnpm-lock.yaml' }],
    ['a pnpm key for a local tarball', { ruleId: 'lockfile-tamper', packageName: 'file:../my app/ui.tgz', lockfilePath: 'a/pnpm-lock.yaml' }],
    ['the same key on a finding anchored at the lockfile', { packageName: 'file:../my app/ui.tgz', manifestPath: 'pnpm-lock.yaml' }],
    ['a pnpm allowlist entry for a local path', { ruleId: 'install-script', packageName: 'file:../my app', details: { source: 'pnpm-workspace.yaml' } }],
    ['a pnpm key for a tarball', { packageName: '@files.example/dl/ui-1.0.0+build.5.tgz', lockfilePath: 'pnpm-lock.yaml' }],
    ['a pnpm key with a query string', { packageName: '@files.example/dl/ui.tgz?a=1&b=2', manifestPath: 'pnpm-lock.yaml' }],
    ['a pnpm key on a host with no dot', { packageName: '@localhost/dl/ui.tgz?a=1', manifestPath: 'pnpm-lock.yaml' }],
    ['a pnpm key on a finding that names no lockfile', { packageName: '@localhost/dl/ui.tgz?a=1' }],
    ['an old npm name', { packageName: 'excited!', lockfilePath: 'package-lock.json' }],
    ['a Python file at a URL', { ruleId: 'non-registry-source', packageName: 'h.example/pkg-1!2.0-py3-none-any.whl', manifestPath: 'requirements.txt' }],
    ['a lockfile named by its path', { ruleId: 'install-script', packageName: 'my app/package-lock.json', lockfilePath: 'my app/package-lock.json' }],
    ['a Python name', { packageName: 'zope.interface', details: { ecosystem: 'pypi', target: 'b' } }],
    ['a Python source', { ruleId: 'non-registry-source', packageName: 'localhost/ui-1.0+cpu.whl', manifestPath: 'requirements.txt' }],
    ['a denied Python name', { ruleId: 'denied-package', packageName: 'Evil_Pkg', details: { denyEntry: 'pypi:evil-pkg' } }],
  ])('%s prints as written in the name column', (_what, overrides) => {
    expect(column(squat('a/package.json', overrides))).toBe(overrides.packageName);
  });

  // Some terminals and log viewers break a line at U+2028 and U+2029, and
  // U+061C and U+FEFF are invisible like the characters already removed.
  test.each([
    ['U+2028 LINE SEPARATOR', '\u2028'],
    ['U+2029 PARAGRAPH SEPARATOR', '\u2029'],
    ['U+061C ARABIC LETTER MARK', '\u061c'],
    ['U+FEFF ZERO WIDTH NO-BREAK SPACE', '\ufeff'],
  ])('%s ends a name in the name column and is removed from a message and a path', (_name, character) => {
    const lines = findingLines([
      squat(`a${character}/package.json`, { packageName: `type${character}sync`, message: `odd${character}. Fine` }),
    ]);
    expect(lines).toEqual(['LOW (1)', '  type...  [low]  typosquat  odd. Fine (a/package.json)']);
  });

  test('two names that only look alike once cleaned stay two entries', () => {
    const lines = findingLines([squat('a/package.json'), squat('b/package.json', { packageName: 'type\u200bsync' })]);
    expect(lines).toHaveLength(3);
  });

  test('the findings, their order and the summary counts are not touched', () => {
    const result = { ...scanResult(OFFLINE), findings: ['b', 'a', 'c'].map((dir) => squat(`${dir}/package.json`)) };
    const before = JSON.stringify(result);
    const text = renderText(result);
    expect(JSON.stringify(result)).toBe(before);
    expect(text).toContain('dep-guard base: 3 finding(s), ');
  });
});

// Issue 215: the counts lead every report, and a run that left out manifests
// that do not parse prints nothing that reads as a clean or complete result.
describe('renderText: the manifests judged and not judged', () => {
  function withManifests(
    manifests: ScanResult['run']['manifests'],
    names: EcosystemsSummary = ecosystems(),
    online: ScanResult['run']['online'] = OFFLINE
  ): ScanResult {
    const result = scanResult(online, names);
    result.run.manifests = manifests;
    return result;
  }
  function unread(paths: string[], judged = 3, names: EcosystemsSummary = ecosystems()): ScanResult {
    const result = withManifests(
      { found: judged + paths.length, judged, ignored: 0, notJudged: { count: paths.length, paths } },
      names
    );
    result.run.couldNotRun = { code: 'manifest-parse', message: 'the refusal' };
    result.exitCode = 2;
    return result;
  }

  test('a complete run prints the counts first, and nothing about unread manifests', () => {
    const lines = renderText(scanResult(OFFLINE)).split('\n');
    expect(lines.slice(0, 2)).toEqual(['Judged 1 of 1 manifest.', 'No findings.']);
    expect(lines.join('\n')).not.toMatch(/NOT judged|INCOMPLETE|cannot pass/);
  });

  test('the counts print at zero, and manifests ignorePaths covers are counted apart', () => {
    const none = withManifests({ found: 0, judged: 0, ignored: 0, notJudged: { count: 0, paths: [] } });
    expect(renderText(none).split('\n')[0]).toBe('Judged 0 of 0 manifests.');
    const some = withManifests({ found: 3, judged: 1, ignored: 2, notJudged: { count: 0, paths: [] } });
    expect(renderText(some).split('\n')[0]).toBe('Judged 1 of 3 manifests. 2 did not parse and are covered by ignorePaths.');
  });

  test('check has no manifests to count and prints no count', () => {
    const names = ecosystems();
    names.npm.lockfile = 'not-applicable';
    const result = withManifests({ found: 0, judged: 0, ignored: 0, notJudged: { count: 0, paths: [] } }, names);
    expect(renderText(result).split('\n')[0]).toBe('No findings.');
  });

  test('unread manifests are counted and named before the findings', () => {
    const lines = renderText(unread(['a/package.json', 'b/package.json'])).split('\n');
    expect(lines.slice(0, 4)).toEqual([
      'Judged 3 of 5 manifests. NOT judged (2): a/package.json, b/package.json. This run cannot pass.',
      'The findings below are for the judged manifests only.',
      '',
      'Nothing reported in the judged manifests. This is not a clean result.',
    ]);
  });

  test('ten unread paths are named and the rest counted, with the counts first', () => {
    const paths = Array.from({ length: 12 }, (_, index) => `s${String(index).padStart(2, '0')}/package.json`);
    const [first] = renderText(unread(paths)).split('\n');
    expect(first.startsWith('Judged 3 of 15 manifests. NOT judged (12): s00/package.json, ')).toBe(true);
    expect(first).toContain('s09/package.json and 2 more. This run cannot pass.');
    expect(first).not.toContain('s10/package.json');
  });

  test('a manifest unread on the comparison side only still says the run cannot pass', () => {
    expect(renderText(unread([])).split('\n')[0]).toBe(
      'Judged 3 of 3 manifests. A manifest on the comparison side does not parse, so the comparison is incomplete. ' +
        'This run cannot pass.'
    );
  });

  test('an unread path is sanitized', () => {
    const [first] = renderText(unread(['a\u001b[31m\nJudged 9 of 9 manifests./package.json'])).split('\n');
    expect(first).not.toContain('\u001b');
    expect(first).toContain('This run cannot pass.');
  });

  test('no line of an unread run reads as a clean or complete result', () => {
    const names = ecosystems();
    names.pypi.manifests = 1;
    names.pypi.requirements = 4;
    names.pypi.pinned = 4;
    const result = unread(['a/package.json'], 3, names);
    result.run.deny = { entries: 2 };
    const text = renderText(result);

    expect(text).not.toContain('No findings.');
    expect(text).not.toContain('\ncoverage:');
    expect(text).toContain('coverage of the judged manifests only:');
    expect(text).not.toContain('over every manifest');
    expect(text).toContain('over every judged manifest');
    expect(text).not.toContain('All 4 requirements are pinned');
    expect(text).toContain('All 4 requirements in the judged manifests are pinned');
    // Passing --online would not run them.
    expect(text).not.toContain('--online)');
    expect(text).not.toContain('needs --online');
    expect(text).toContain('exit=2, INCOMPLETE: judged manifests only');
    expect(text).toContain('the refusal');
  });
});

// Audit 2026-10-28, N-d: a finding anchored on its lockfile printed the
// path twice.
describe('renderText finding location', () => {
  const finding = (manifestPath: string): ScanResult['findings'][number] => ({
    ruleId: 'lockfile-tamper',
    severity: 'high',
    packageName: 'lodahs',
    message: 'm',
    manifestPath,
    lockfilePath: 'package-lock.json',
    fingerprint: 'f',
  });

  test('names a lockfile anchor once, and a manifest anchor with its lockfile', () => {
    const text = renderText({ ...scanResult(OFFLINE), findings: [finding('package-lock.json'), finding('package.json')] });
    expect(text).toContain('(package-lock.json)');
    expect(text).not.toContain('(package-lock.json, package-lock.json)');
    expect(text).toContain('(package.json, package-lock.json)');
  });
});
