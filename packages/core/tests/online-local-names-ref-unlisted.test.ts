// A trust-base ref whose file listing cannot be read confirms no setup.cfg
// or setup.py name (git-source.ts, listSetupFileNamesAtRef): the head's
// claim stays unconfirmed, the run exits 2 under "onlineUnchecked": "note",
// and a local-name-listing-unread diagnostic says why.
//
// A ref the scan could load but this one read could not list does not
// happen by arranging files, so the real function is called with a ref
// that does not exist; everything else in git-source.ts is the real module.
// The registry clients are substituted as in online-local-names.test.ts, so
// nothing here touches the network.
import { jest } from '@jest/globals';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { scan as ScanFn } from '../src/scan.js';
import type { fetchPackument, fetchWeeklyDownloads } from '../src/online/registry-client.js';
import type { fetchPypiProject } from '../src/online/pypi-client.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_CORPUS = path.join(__dirname, '..', 'fixtures', 'corpus');
const UNLISTABLE_REF = 'refs/heads/no-such-branch';

const fetchPypiProjectMock: jest.MockedFunction<typeof fetchPypiProject> = jest.fn();
const fetchPackumentMock: jest.MockedFunction<typeof fetchPackument> = jest.fn();
const fetchWeeklyDownloadsMock: jest.MockedFunction<typeof fetchWeeklyDownloads> = jest.fn();

jest.unstable_mockModule('../src/online/pypi-client.js', () => ({
  fetchPypiProject: fetchPypiProjectMock,
  PYPI_JSON_API: 'https://pypi.org/pypi',
}));
jest.unstable_mockModule('../src/online/registry-client.js', () => ({
  fetchWeeklyDownloads: fetchWeeklyDownloadsMock,
  fetchPackument: fetchPackumentMock,
  DEFAULT_REGISTRY: 'https://registry.npmjs.org',
}));

const actualGitSource = await import('../src/git-source.js');
const refsAsked: string[] = [];
jest.unstable_mockModule('../src/git-source.js', () => ({
  ...actualGitSource,
  listSetupFileNamesAtRef: (root: string, ref: string, prefix?: string) => {
    refsAsked.push(ref);
    return actualGitSource.listSetupFileNamesAtRef(root, UNLISTABLE_REF, prefix);
  },
}));

let scan: typeof ScanFn;

function write(dir: string, rel: string, content: string): void {
  mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  writeFileSync(path.join(dir, rel), content);
}

function git(dir: string, ...args: string[]): void {
  execFileSync('git', args, { cwd: dir });
}

beforeEach(async () => {
  refsAsked.length = 0;
  fetchPypiProjectMock.mockReset().mockResolvedValue('absent');
  fetchPackumentMock.mockReset().mockResolvedValue(null);
  fetchWeeklyDownloadsMock.mockReset().mockResolvedValue({ counts: new Map(), noRecord: new Set() });
  process.env.XDG_CACHE_HOME = mkdtempSync(path.join(tmpdir(), 'depguard-ref-unlisted-cache-'));
  ({ scan } = await import('../src/scan.js'));
});

describe('a trust-base ref that cannot be listed', () => {
  test('U1 the reader itself: no name is confirmed, and the note names the ref', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-ref-unlisted-'));
    git(dir, 'init', '-q');

    const listing = await actualGitSource.listSetupFileNamesAtRef(dir, UNLISTABLE_REF);

    expect(listing.manifests).toEqual([]);
    expect(listing.diagnostics.map((entry) => entry.code)).toEqual(['local-name-listing-unread']);
    expect(listing.diagnostics[0]?.message).toContain(UNLISTABLE_REF);
    expect(listing.diagnostics[0]?.message).toContain('stays unconfirmed');
  });

  test('U2 a setup.cfg name the base defines too is then local-name-unconfirmed: exit 2 under "note"', async () => {
    const name = 'acme-internal-auth';
    const dir = mkdtempSync(path.join(tmpdir(), 'depguard-ref-unlisted-'));
    git(dir, 'init', '-q');
    git(dir, 'config', 'user.email', 'test@example.com');
    git(dir, 'config', 'user.name', 'test');
    write(dir, '.dep-guard.json', JSON.stringify({ onlineUnchecked: 'note' }));
    // The base defines the project, so with a listable ref this is P9 in
    // online-local-names.test.ts: local-name, exit 0.
    write(dir, 'libs/acme_auth/setup.cfg', `[metadata]\nname = ${name}\n`);
    write(dir, 'services/api/requirements.txt', 'flask\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'base');
    git(dir, 'tag', 'base');
    write(dir, 'services/api/requirements.txt', `flask\n${name}==1.0\n`);
    git(dir, 'add', '-A');
    git(dir, 'commit', '-q', '-m', 'head');

    const result = await scan({
      repoRoot: dir,
      mode: { kind: 'base', ref: 'base' },
      trustBase: 'base',
      corpusDir: FIXTURE_CORPUS,
      online: true,
    });

    // The scan asked for the trust base; the stand-in made that read fail.
    expect(refsAsked).toEqual(['base']);
    expect(fetchPypiProjectMock.mock.calls.map(([asked]) => asked)).not.toContain(name);
    expect(
      (result.run.online.unchecked?.names ?? []).filter((entry) => entry.name === name).map((entry) => entry.reason)
    ).toEqual(['local-name-unconfirmed']);
    expect(result.exitCode).toBe(2);
    expect(result.run.couldNotRun?.code).toBe('online-local-name-unconfirmed');
    const note = result.run.diagnostics.find((entry) => entry.code === 'local-name-listing-unread')?.message ?? '';
    expect(note).toContain(UNLISTABLE_REF);
    expect(note).toContain('stays unconfirmed');
  });
});
