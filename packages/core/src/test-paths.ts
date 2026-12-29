import { isBlocking } from './gate.js';
import { entryCoversExactly, ignorePathsEntry, writableAsExactEntry } from './git-source.js';
import type { ScanResult } from './scan.js';
import type { RepoState } from './state.js';
import type { FailOn, Finding } from './types.js';

// How many blocking findings sit under a test or fixture path, and, on a
// full scan, which ignorePaths entries would exclude them (issue 216). It
// decides lines of text and the count in run.testPathFindings, nothing
// else: a manifest under test/ is installed by the project's own test job,
// and whoever opens a pull request chooses the path, so no severity, verdict
// or finding depends on it.

// Whole directory names, compared in ASCII lower case. Names people install
// from (spec, e2e, examples, samples, demo, playground, templates) are left
// out on purpose.
const TEST_PATH_SEGMENTS: ReadonlySet<string> = new Set([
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
]);

const MAX_LISTED_ENTRIES = 10;

/**
 * The shortest directory of a repository path whose own name is a test or
 * fixture segment, or null when no directory of it is. The file name never
 * counts.
 */
export function testDirectoryOf(relPath: string): string | null {
  const directories = relPath.split('/').slice(0, -1);
  const at = directories.findIndex((segment) =>
    // ASCII letters only: toLowerCase on the whole segment would fold a
    // non-ASCII letter such as the Kelvin sign into one of these names.
    TEST_PATH_SEGMENTS.has(segment.replace(/[A-Z]/g, (letter) => letter.toLowerCase()))
  );
  return at === -1 ? null : directories.slice(0, at + 1).join('/');
}

export interface TestPathExclusions {
  // ignorePaths entries as JSON string literals (ignorePathsEntry), at most
  // ten: one per manifest, or one per directory when `directories` is true.
  entries: string[];
  directories: boolean;
  // How many manifests an entry could be suggested for, listed or not.
  manifests: number;
  // Blocking findings under test or fixture paths no entry is suggested for.
  notSuggested: number;
}

export interface TestPathReport extends TestPathCounts {
  // run.blockingMatches, the M of the text report's "N of M".
  blockingMatches: number;
  // Null on every run that is not a full scan, and on one that left a
  // manifest unjudged.
  exclusions: TestPathExclusions | null;
}

function blockingUnderTestPaths(findings: readonly Finding[], failOn: FailOn): Finding[] {
  return findings.filter((finding) => isBlocking(finding, failOn) && testDirectoryOf(finding.manifestPath) !== null);
}

/**
 * run.testPathFindings: how many of the run's blocking findings are under a
 * test or fixture path. How many there are in all is run.blockingMatches.
 */
export interface TestPathCounts {
  blocking: number;
}

export function countTestPathFindings(findings: readonly Finding[], failOn: FailOn): TestPathCounts {
  return { blocking: blockingUnderTestPaths(findings, failOn).length };
}

/**
 * The entries a full scan suggests. A manifest gets one only when it is not
 * a project, no deny finding is on it, no lockfile entry is reported against
 * it, and an entry can name it and nothing else.
 *
 * `lockEntryManifests` holds every path a lockfile entry is attributed to
 * (LockEntryChange.manifestPath). A lockfile entry is reported against the
 * first manifest that declares its name, which can be a fixture, and on a
 * full scan an entry for that fixture would drop a finding about what the
 * lockfile installs.
 */
export function testPathExclusions(args: {
  findings: readonly Finding[];
  failOn: FailOn;
  state: Pick<
    RepoState,
    'manifests' | 'projects' | 'notParsed' | 'notJudged' | 'lockfileInventory' | 'pythonLockfiles'
  >;
  lockEntryManifests: ReadonlySet<string>;
  prefix: string;
}): TestPathExclusions {
  const { findings, state, prefix } = args;
  const { projects } = state;
  const counted = blockingUnderTestPaths(findings, args.failOn);
  const parsed = new Set(state.manifests.map((manifest) => manifest.path));
  const known = new Set<string>([
    ...parsed,
    ...(state.notParsed ?? []),
    ...(state.notJudged ?? []),
    ...(state.lockfileInventory ?? []).map((lockfile) => lockfile.path),
    ...(state.pythonLockfiles ?? []).map((lockfile) => lockfile.path),
    ...(projects?.reasons.keys() ?? []),
    ...(projects?.workspaceFields.keys() ?? []),
  ]);
  const refused = new Set<string>(args.lockEntryManifests);
  for (const finding of findings) {
    // lockfileFingerprint: the finding also stands for one on the lockfile.
    if (finding.ruleId === 'denied-package' || finding.details?.lockfileFingerprint !== undefined) {
      refused.add(finding.manifestPath);
    }
  }
  const suggestible = (relPath: string): boolean =>
    projects !== undefined &&
    // With an input it could not read, a scan of a subdirectory counts every
    // manifest in it as a project.
    projects.unreadInputs.length === 0 &&
    (projects.reasons.get(relPath) ?? []).length === 0 &&
    parsed.has(relPath) &&
    !refused.has(relPath) &&
    writableAsExactEntry(relPath, known);

  const manifests = [...new Set(counted.map((finding) => finding.manifestPath))].filter(suggestible).sort();
  const suggested = new Set(manifests);
  const result = {
    manifests: manifests.length,
    notSuggested: counted.filter((finding) => !suggested.has(finding.manifestPath)).length,
  };
  if (manifests.length > MAX_LISTED_ENTRIES) {
    const directories = directoryEntries(manifests, known, prefix);
    if (directories !== null) {
      return { ...result, entries: directories.map(ignorePathsEntry), directories: true };
    }
  }
  return { ...result, entries: manifests.slice(0, MAX_LISTED_ENTRIES).map(ignorePathsEntry), directories: false };
}

// The test directories that together hold every one of these manifests and
// no other path the scan knows of, or null when there is no such short list.
// A scan of a subdirectory does not know what else is in one, so it has none.
function directoryEntries(
  manifests: readonly string[],
  known: ReadonlySet<string>,
  prefix: string
): string[] | null {
  if (prefix !== '') {
    return null;
  }
  const held = new Map<string, Set<string>>();
  for (const relPath of manifests) {
    const directory = testDirectoryOf(relPath);
    if (directory === null) {
      return null;
    }
    held.set(directory, (held.get(directory) ?? new Set<string>()).add(relPath));
  }
  if (held.size > MAX_LISTED_ENTRIES || ![...held].every(([dir, inside]) => entryCoversExactly(dir, inside, known))) {
    return null;
  }
  return [...held.keys()].sort();
}

// Kept beside the result and not on it: the JSON output is the result object
// printed as it is. It carries the count, never the advice or a path.
const exclusionsOf = new WeakMap<ScanResult, TestPathExclusions>();

export function recordTestPathExclusions(result: ScanResult, exclusions: TestPathExclusions): void {
  exclusionsOf.set(result, exclusions);
}

/**
 * What the text report says, read from the run's own fields and never
 * counted again, so the text and the JSON cannot disagree. Null when the
 * count is zero, or when a result built by hand has none.
 */
export function testPathReport(result: ScanResult): TestPathReport | null {
  const { testPathFindings, blockingMatches } = result.run;
  if (testPathFindings === undefined || testPathFindings.blocking === 0) {
    return null;
  }
  return {
    blocking: testPathFindings.blocking,
    blockingMatches,
    exclusions: exclusionsOf.get(result) ?? null,
  };
}
