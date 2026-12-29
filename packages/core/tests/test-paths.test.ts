import type { ParsedManifest } from '../src/manifest.js';
import type { ProjectClassification, ProjectReason } from '../src/state.js';
import { countTestPathFindings, testDirectoryOf, testPathExclusions } from '../src/test-paths.js';
import type { Finding, Severity } from '../src/types.js';

type Args = Parameters<typeof testPathExclusions>[0];

function finding(manifestPath: string, over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'unknown-package',
    severity: 'high' as Severity,
    packageName: 'made-up',
    message: 'm',
    manifestPath,
    fingerprint: 'f',
    ...over,
  };
}

function manifest(path: string): ParsedManifest {
  return { path, deps: [] } as unknown as ParsedManifest;
}

function projects(paths: string[] = [], unreadInputs: string[] = []): ProjectClassification {
  const reason: ProjectReason = { rule: 'reference-target', root: '', input: 'package.json' };
  return {
    reasons: new Map(paths.map((path) => [path, [reason]] as const)),
    workspaceFields: new Map(),
    unreadInputs,
  };
}

/** One blocking finding on each path, every path a parsed manifest that is no project. */
function argsFor(paths: string[], over: Partial<Args> = {}): Args {
  return {
    findings: paths.map((path) => finding(path)),
    failOn: 'medium',
    state: { manifests: ['package.json', ...paths].map(manifest), projects: projects(['package.json']) },
    lockEntryManifests: new Set(),
    prefix: '',
    ...over,
  };
}

const manifestsUnder = (directory: string, count: number): string[] =>
  Array.from({ length: count }, (_, at) => `${directory}/f${String(at).padStart(2, '0')}/package.json`);

describe('which paths are test or fixture paths', () => {
  test.each([
    'test',
    'tests',
    '__tests__',
    'fixture',
    'fixtures',
    '__fixtures__',
    'testdata',
    'test-data',
    'test_data',
    'testfixtures',
    '__mocks__',
  ])('a directory named %s counts, at any depth and in any ASCII case', (segment) => {
    expect(testDirectoryOf(`${segment}/package.json`)).toBe(segment);
    expect(testDirectoryOf(`a/${segment}/b/package.json`)).toBe(`a/${segment}`);
    expect(testDirectoryOf(`a/${segment.toUpperCase()}/package.json`)).toBe(`a/${segment.toUpperCase()}`);
  });

  test.each([
    'spec',
    'specs',
    'e2e',
    'example',
    'examples',
    'sample',
    'samples',
    'demo',
    'playground',
    'templates',
    'contest',
    'latest',
    'testing',
    'test ',
    'my-test',
    'test.d',
    'mocks',
    '__moc\u212as__',
  ])('a directory named %j does not', (segment) => {
    expect(testDirectoryOf(`${segment}/package.json`)).toBeNull();
  });

  test('the file name does not count', () => {
    expect(testDirectoryOf('test')).toBeNull();
    expect(testDirectoryOf('src/fixtures')).toBeNull();
    expect(testDirectoryOf('package.json')).toBeNull();
  });

  test('the shortest directory is the one named', () => {
    expect(testDirectoryOf('a/test/b/fixtures/package.json')).toBe('a/test');
  });
});

describe('run.testPathFindings', () => {
  test('one number: blocking findings only, and only under the listed directory names', () => {
    const findings = [
      finding('test/a/package.json'),
      finding('pkg/__fixtures__/b/package.json', { severity: 'critical' }),
      finding('test/c/package.json', { severity: 'low' }),
      finding('playground/d/package.json'),
      finding('src/contest/package.json'),
    ];
    expect(countTestPathFindings(findings, 'medium')).toEqual({ blocking: 2 });
    expect(countTestPathFindings(findings, 'none')).toEqual({ blocking: 0 });
    expect(countTestPathFindings([], 'medium')).toEqual({ blocking: 0 });
  });
});

describe('which manifests an entry is suggested for', () => {
  test('one exact entry each, sorted, and only for blocking findings under the listed paths', () => {
    const args = argsFor(['test/b/package.json', 'test/a/package.json']);
    const findings = [
      ...args.findings,
      finding('test/b/package.json', { packageName: 'second' }),
      finding('test/low/package.json', { severity: 'low' }),
      finding('playground/a/package.json'),
    ];
    const state = {
      ...args.state,
      manifests: [...args.state.manifests, manifest('test/low/package.json'), manifest('playground/a/package.json')],
    };

    expect(testPathExclusions({ ...args, findings, state })).toEqual({
      entries: ['"test/a/package.json"', '"test/b/package.json"'],
      directories: false,
      manifests: 2,
      notSuggested: 0,
    });
  });

  const only = (over: Partial<Args>, paths = ['test/a/package.json', 'test/b/package.json']) =>
    testPathExclusions(argsFor(paths, over));

  test('not a project', () => {
    const state = { ...argsFor(['test/a/package.json', 'test/b/package.json']).state, projects: projects(['test/a/package.json']) };
    expect(only({ state })).toMatchObject({ entries: ['"test/b/package.json"'], notSuggested: 1 });
  });

  test('nothing when the projects are not known, or an input that decides them was not read', () => {
    const { manifests } = argsFor(['test/a/package.json', 'test/b/package.json']).state;
    expect(only({ state: { manifests } })).toMatchObject({ entries: [], notSuggested: 2 });
    expect(only({ state: { manifests, projects: projects([], ['package.json']) } })).toMatchObject({
      entries: [],
      notSuggested: 2,
    });
  });

  test('not a manifest with a deny finding, whatever that finding blocks', () => {
    const findings = [
      finding('test/a/package.json'),
      finding('test/a/package.json', { ruleId: 'denied-package', severity: 'low' }),
      finding('test/b/package.json'),
    ];
    expect(only({ findings })).toMatchObject({ entries: ['"test/b/package.json"'], notSuggested: 1 });
  });

  test('not a manifest a lockfile entry is reported against', () => {
    expect(only({ lockEntryManifests: new Set(['test/a/package.json']) })).toMatchObject({
      entries: ['"test/b/package.json"'],
      notSuggested: 1,
    });
  });

  test('not a manifest whose finding also stands for one on the lockfile', () => {
    const findings = [
      finding('test/a/package.json', { details: { lockfileFingerprint: 'g' } }),
      finding('test/b/package.json'),
    ];
    expect(only({ findings })).toMatchObject({ entries: ['"test/b/package.json"'], notSuggested: 1 });
  });

  test('not a lockfile path', () => {
    expect(only({ findings: [finding('test/a/package-lock.json')] })).toMatchObject({ entries: [], notSuggested: 1 });
  });

  test('not a manifest that was not judged, even if a finding named it', () => {
    const state = { ...argsFor(['test/b/package.json']).state, notJudged: ['test/a/package.json'] };
    expect(only({ state })).toMatchObject({ entries: ['"test/b/package.json"'], manifests: 1, notSuggested: 1 });
  });

  test('not a path an entry would read as a glob, or that holds another path', () => {
    expect(only({}, ['test/*/package.json', 'test/b/package.json'])).toMatchObject({
      entries: ['"test/b/package.json"'],
      notSuggested: 1,
    });
    expect(only({}, ['test/package.json', 'test/package.json/package.json'])).toMatchObject({
      entries: ['"test/package.json/package.json"'],
      notSuggested: 1,
    });
  });
});

describe('more than ten manifests', () => {
  const eleven = manifestsUnder('test', 11);
  const firstTen = eleven.slice(0, 10).map((path) => JSON.stringify(path));
  const withState = (paths: string[], over: Partial<Args['state']>): Args => {
    const args = argsFor(paths);
    return { ...args, state: { ...args.state, ...over } };
  };

  test('ten are listed one by one', () => {
    expect(testPathExclusions(argsFor(eleven.slice(0, 10)))).toMatchObject({ entries: firstTen, directories: false });
  });

  test('eleven become the shortest test directory', () => {
    expect(testPathExclusions(argsFor(eleven))).toEqual({
      entries: ['"test"'],
      directories: true,
      manifests: 11,
      notSuggested: 0,
    });
  });

  test('one directory for each test directory that holds them', () => {
    const paths = [...manifestsUnder('packages/b/tests/fixtures', 6), ...manifestsUnder('packages/a/test', 6)];
    expect(testPathExclusions(argsFor(paths)).entries).toEqual(['"packages/a/test"', '"packages/b/tests"']);
  });

  const listed = { entries: firstTen, directories: false, manifests: 11 };

  test('no directory when a manifest with no finding is under it', () => {
    const args = withState(eleven, { manifests: ['package.json', ...eleven, 'test/clean/package.json'].map(manifest) });
    expect(testPathExclusions(args)).toEqual({ ...listed, notSuggested: 0 });
  });

  test('no directory when a project is under it, with or without a finding', () => {
    const args = withState(eleven, { projects: projects(['package.json', 'test/plugin/package.json']) });
    expect(testPathExclusions(args)).toEqual({ ...listed, notSuggested: 0 });
  });

  test('no directory when a denied manifest is under it', () => {
    const args = argsFor([...eleven, 'test/z/package.json']);
    const findings = [...args.findings, finding('test/z/package.json', { ruleId: 'denied-package' })];
    expect(testPathExclusions({ ...args, findings })).toEqual({ ...listed, notSuggested: 2 });
  });

  test('no directory when a lockfile, or a manifest that did not parse, is under it', () => {
    const lockfile = { path: 'test/z/yarn.lock', read: false, blobId: null };
    expect(testPathExclusions(withState(eleven, { lockfileInventory: [lockfile] }))).toMatchObject(listed);
    expect(testPathExclusions(withState(eleven, { notParsed: ['test/z/package.json'] }))).toMatchObject(listed);
  });

  // scan() records nothing on a run with one (issue 215); this holds for
  // whoever calls the function anyway.
  test('no directory when a manifest that was not judged is under it', () => {
    const args = withState(eleven, { notJudged: ['test/z/package.json'] });
    expect(testPathExclusions(args)).toEqual({ ...listed, notSuggested: 0 });
  });

  test('no directory whose name an entry would read as a glob', () => {
    const paths = manifestsUnder('*/test', 11);
    // The files cannot be written either, so nothing is suggested at all.
    expect(testPathExclusions(argsFor(paths))).toMatchObject({ entries: [], manifests: 0, notSuggested: 11 });
  });

  test('no directory on a scan of a subdirectory', () => {
    expect(testPathExclusions({ ...argsFor(eleven), prefix: 'test' })).toMatchObject(listed);
  });

  test('no directories when there are more than ten of them', () => {
    const paths = manifestsUnder('packages', 11).map((path) => path.replace('/package.json', '/test/package.json'));
    expect(testPathExclusions(argsFor(paths))).toMatchObject({ directories: false, manifests: 11 });
  });
});
