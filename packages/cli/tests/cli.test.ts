import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { ScanResult } from '@vaultcompass/dep-guard-core';

// Integration-style: this suite drives the actual built dist/cli.js as a
// child process in a temp git repository, the same temp-repo pattern
// core's git-source.test.ts and scan.test.ts use. A build has to happen
// first -- dist/cli.js has to reflect this file's own src/cli.ts, not
// whatever placeholder or stale build happened to be lying around -- so
// beforeAll runs the exact same "tsc -b packages/core packages/cli"
// command the root package.json's own "build" script runs, rather than
// inventing a second build mechanism.
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..', '..', '..');
const FIXTURE_CORPUS = path.join(ROOT, 'packages', 'core', 'fixtures', 'corpus');
const CLI_ENTRY = path.join(ROOT, 'packages', 'cli', 'dist', 'cli.js');
const TSC_BIN = path.join(ROOT, 'node_modules', '.bin', 'tsc');
// Mirrors scan.ts's own DEFAULT_CORPUS_DIR computation (packages/core/src/
// scan.ts: path.join(dirname(scan.js), '..', 'data', 'corpus')), from this
// file's own vantage point in the repo rather than the built module's --
// both resolve to the same packages/core/data/corpus. See the
// "no corpus built yet" describe block below for why this has to be a
// known, checkable path rather than an assumption.
const DEFAULT_CORPUS_DIR = path.join(ROOT, 'packages', 'core', 'data', 'corpus');

const execFileAsync = promisify(execFile);

// The build in beforeAll and every CLI invocation below spawn a real
// child process (tsc, then node running the built CLI, which itself
// shells out to git); the default 5-second Jest timeout is too tight for
// that, especially for a cold, non-incremental "tsc -b".
const BUILD_TIMEOUT_MS = 120000;
const CLI_TIMEOUT_MS = 20000;

let tempDirs: string[] = [];
let repo = '';

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function git(...args: string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', args, { cwd: repo, encoding: 'utf8' });
  return stdout;
}

async function write(relPath: string, content: string): Promise<void> {
  const full = path.join(repo, relPath);
  await mkdir(path.dirname(full), { recursive: true });
  await writeFile(full, content, 'utf8');
}

async function commitAll(message: string): Promise<void> {
  await git('add', '-A');
  await git('commit', '-q', '-m', message);
}

function manifestJson(dependencies: Record<string, string>, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ name: 'root', version: '1.0.0', dependencies, ...extra });
}

interface CliRun {
  stdout: string;
  stderr: string;
  exitCode: number;
}

async function runCli(
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv = {}
): Promise<CliRun> {
  try {
    const { stdout, stderr } = await execFileAsync('node', [CLI_ENTRY, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    });
    return { stdout, stderr, exitCode: 0 };
  } catch (err) {
    const failure = err as { stdout?: string; stderr?: string; code?: number };
    return {
      stdout: failure.stdout ?? '',
      stderr: failure.stderr ?? '',
      exitCode: typeof failure.code === 'number' ? failure.code : 1,
    };
  }
}

// Reproduces a reader (head, less, a CI log collector) closing its end of
// the pipe before the CLI finishes writing. That only happens with a real
// OS pipe and a real early-exiting reader process -- there is no way to
// fake it with in-process Node streams -- so this shells out to bash and
// reads the CLI's own exit code back out of PIPESTATUS[0], since the
// pipeline's own exit code (what execFile would normally report) is
// head's, not the CLI's. The CLI's stderr is redirected to a file rather
// than left attached to the pipeline, so it can be inspected afterward
// without also racing head's stdin close.
async function runCliPipedToHead(
  args: string[],
  cwd: string,
  headBytesOrLines: { bytes: number } | { lines: number }
): Promise<{ pipelineExitCode: number; stderr: string }> {
  const quotedArgs = args.map((arg) => `'${arg.replace(/'/g, `'\\''`)}'`).join(' ');
  const headFlag = 'bytes' in headBytesOrLines ? `-c ${headBytesOrLines.bytes}` : `-n ${headBytesOrLines.lines}`;
  const stderrPath = path.join(cwd, 'cli-stderr.log');
  const script =
    `node '${CLI_ENTRY}' ${quotedArgs} 2>'${stderrPath}' | head ${headFlag} >/dev/null; ` +
    `echo "PIPESTATUS0=\${PIPESTATUS[0]}"`;
  const { stdout } = await execFileAsync('bash', ['-c', script], { cwd });
  const match = /PIPESTATUS0=(\d+)/.exec(stdout);
  const pipelineExitCode = match ? Number(match[1]) : -1;
  const stderr = await readFile(stderrPath, 'utf8').catch(() => '');
  return { pipelineExitCode, stderr };
}

// Builds a manifest carrying enough distinct unknown dependencies that
// the resulting JSON/text report exceeds a pipe's kernel buffer (64KB on
// Linux, smaller on macOS) -- otherwise the whole report fits in the
// buffer in one write() and a reader closing early never produces an
// EPIPE at all, since nothing was left unread. ~3000 entries mirrors the
// scale in the reported repro.
function manyUnknownDeps(count: number): Record<string, string> {
  const deps: Record<string, string> = {};
  for (let i = 0; i < count; i += 1) {
    deps[`zz-epipe-test-dep-${i}`] = '1.0.0';
  }
  return deps;
}

// A stub "git" placed first on PATH so a test can prove a command never
// shelled out, and not merely that it never wrote a file. The temp-dir-
// stays-empty style of assertion used elsewhere in this file (existsSync
// checks after a --dry-run or --help run) only catches a command that
// writes; a command that reads the repository or shells out beyond what
// it legitimately needs would sail through those unnoticed. This
// intercepts every "git" invocation the CLI process (or anything it
// spawns) makes, logs the exact argv as one JSON line per call, and then
// execs the real git so the command under test keeps behaving correctly
// -- init's own git rev-parse/config calls still need real answers.
async function makeGitStub(): Promise<{ env: NodeJS.ProcessEnv; logPath: string }> {
  const binDir = await makeTempDir('dep-guard-git-stub-bin-');
  const logDir = await makeTempDir('dep-guard-git-stub-log-');
  const logPath = path.join(logDir, 'calls.log');
  const { stdout: realGitPathRaw } = await execFileAsync('which', ['git']);
  const realGitPath = realGitPathRaw.trim();
  const stubScript = [
    '#!/usr/bin/env node',
    'const fs = require("node:fs");',
    'const { spawnSync } = require("node:child_process");',
    'const args = process.argv.slice(2);',
    'fs.appendFileSync(process.env.DEP_GUARD_GIT_STUB_LOG, JSON.stringify(args) + "\\n");',
    'const result = spawnSync(process.env.DEP_GUARD_REAL_GIT, args, { stdio: "inherit" });',
    'process.exit(result.status === null ? 1 : result.status);',
    '',
  ].join('\n');
  const stubPath = path.join(binDir, 'git');
  await writeFile(stubPath, stubScript, 'utf8');
  await chmod(stubPath, 0o755);

  return {
    logPath,
    env: {
      DEP_GUARD_GIT_STUB_LOG: logPath,
      DEP_GUARD_REAL_GIT: realGitPath,
      PATH: `${binDir}:${process.env.PATH ?? ''}`,
    },
  };
}

// Every recorded git invocation as its argv array, oldest first, or []
// when git was never called at all (the stub only ever creates the log
// file on its first call, via appendFileSync, so "never called" and
// "file absent" are the same fact here).
async function readGitStubCalls(logPath: string): Promise<string[][]> {
  if (!existsSync(logPath)) {
    return [];
  }
  const content = await readFile(logPath, 'utf8');
  return content
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as string[]);
}

beforeAll(async () => {
  await execFileAsync(TSC_BIN, ['-b', 'packages/core', 'packages/cli'], { cwd: ROOT });
}, BUILD_TIMEOUT_MS);

beforeEach(async () => {
  repo = await makeTempDir('dep-guard-cli-');
  await git('init', '-q', '-b', 'main');
  await git('config', 'user.email', 'test@example.invalid');
  await git('config', 'user.name', 'dep guard test');
  await git('config', 'commit.gpgsign', 'false');
});

afterEach(async () => {
  for (const dir of tempDirs) {
    await rm(dir, { recursive: true, force: true });
  }
  tempDirs = [];
  repo = '';
});

describe('dep-guard scan --format json', () => {
  test('emits a single parseable ScanResult on stdout whose exitCode matches the process exit code', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    const lines = run.stdout.trim().split('\n');
    expect(lines).toHaveLength(1);
    const result = JSON.parse(lines[0]) as ScanResult;

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'unknown-package',
      packageName: 'reeact-definitely-not-real',
    });
    expect(result.exitCode).toBe(1);
    expect(run.exitCode).toBe(result.exitCode);
  }, CLI_TIMEOUT_MS);

  test('stdout stays clean JSON while diagnostics go to stderr', async () => {
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['vendor/'] }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    // The whole of stdout must parse as one JSON object -- no diagnostic
    // text, no log lines, nothing else sharing the stream.
    const result = JSON.parse(run.stdout.trim()) as ScanResult;
    expect(result.findings).toHaveLength(1);

    // "vendor/" never matches "package.json", so the ignore-path-unmatched
    // diagnostic fires; it has to be visible to a human even though it
    // stays out of stdout.
    expect(run.stderr).toContain('ignore-path-unmatched');
    expect(run.stderr).toContain('vendor/');
  }, CLI_TIMEOUT_MS);
});

describe('exit codes', () => {
  test('an invalid config file exits 2 with a readable message, not a stack trace', async () => {
    await write('.dep-guard.json', '{ this is not valid json');
    await write('package.json', manifestJson({}));

    const run = await runCli(['scan', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS], repo);

    expect(run.exitCode).toBe(2);
    expect(run.stdout).toBe('');
    expect(run.stderr).toContain('config-invalid');
    expect(run.stderr).not.toContain('    at ');
  }, CLI_TIMEOUT_MS);

  test('an empty check name exits 2 with a readable message, not a stack trace', async () => {
    const run = await runCli(['check', '', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS], repo);

    expect(run.exitCode).toBe(2);
    expect(run.stdout).toBe('');
    expect(run.stderr).toContain('name-invalid');
    expect(run.stderr).not.toContain('    at ');
  }, CLI_TIMEOUT_MS);
});

describe('--fail-on override', () => {
  test('overriding the threshold changes the exit code', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const atDefault = await runCli(
      ['scan', '--staged', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );
    const overridden = await runCli(
      [
        'scan',
        '--staged',
        '--format',
        'json',
        '--corpus-dir',
        FIXTURE_CORPUS,
        '--fail-on',
        'critical',
      ],
      repo
    );

    // unknown-package is "high" severity: the default "medium" floor
    // blocks it, but raising the floor to "critical" does not.
    expect(atDefault.exitCode).toBe(1);
    expect(overridden.exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('an unrecognized --fail-on value is rejected at the CLI boundary, not passed through to core', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['scan', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS, '--fail-on', 'catastrophic'],
      repo
    );

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('--fail-on');
  }, CLI_TIMEOUT_MS);
});

describe('dep-guard scan --format text', () => {
  test('groups findings by severity and reports package name, severity, suppressed, and ignored counts', async () => {
    await write('package.json', JSON.stringify({ name: 'root', workspaces: ['packages/*'] }));
    await write('packages/a/package.json', JSON.stringify({ name: 'a', dependencies: {} }));
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['packages/a'] }));
    await commitAll('first');
    await write(
      'package.json',
      JSON.stringify({
        name: 'root',
        workspaces: ['packages/*'],
        dependencies: { 'reeact-definitely-not-real': '1.0.0' },
      })
    );
    await write(
      'packages/a/package.json',
      JSON.stringify({ name: 'a', dependencies: { 'reeact-definitely-not-real': '1.0.0' } })
    );
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.exitCode).toBe(1);
    expect(run.stdout).toContain('HIGH');
    expect(run.stdout).toContain('reeact-definitely-not-real');
    expect(run.stdout).toContain('[high]');
    // One finding at the root manifest blocks; the same package under
    // packages/a is dropped by ignorePaths, not the baseline.
    expect(run.stdout).toContain('0 suppressed');
    expect(run.stdout).toContain('1 ignored');
  }, CLI_TIMEOUT_MS);

  test('an allow entry that clears a finding is reported as an "allowed" count and names the cleared package', async () => {
    await write('.dep-guard.json', JSON.stringify({ allow: ['reeact-definitely-not-real'] }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    // The finding is cleared, so the scan is clean, but the allow decision
    // is not silent: the count reads 1 and the cleared name is spelled out.
    expect(run.exitCode).toBe(0);
    expect(run.stdout).toContain('1 allowed');
    expect(run.stdout).toContain('Cleared by the allow list (1): reeact-definitely-not-real');
    expect(run.stdout).toContain('0 suppressed');
    expect(run.stdout).toContain('0 ignored');
  }, CLI_TIMEOUT_MS);

  test('a scan with no allow entry prints the allowed counter at zero', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.stdout).toContain('0 allowed');
    expect(run.stdout).not.toContain('Cleared by the allow list');
  }, CLI_TIMEOUT_MS);

  test('an allow entry that clears a finding is reported in the JSON output, printed at zero when empty', async () => {
    await write('.dep-guard.json', JSON.stringify({ allow: ['reeact-definitely-not-real'] }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    const result = JSON.parse(run.stdout.trim()) as ScanResult;
    expect(result.allowed).toBe(1);
    expect(result.allowedNames).toEqual(['reeact-definitely-not-real']);
  }, CLI_TIMEOUT_MS);

  test('a hostile diagnostic string is sanitized before it reaches the terminal', async () => {
    const escape = String.fromCharCode(27);
    const hostile = `vendor/${escape}[31mFAKE${escape}[0m\ninjected-line`;
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: [hostile] }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    // The raw ESC byte that starts each ANSI sequence never survives into
    // the rendered report.
    expect(run.stdout).not.toContain(escape);
    // The embedded newline collapses to a space rather than surviving as
    // a real line break, so "injected-line" cannot masquerade as a
    // separate line of output.
    expect(run.stdout).not.toContain('\ninjected-line');
    expect(run.stdout).toContain('FAKE');
    expect(run.stdout).toContain('injected-line');
  }, CLI_TIMEOUT_MS);

  // Issue 217. The fingerprints were recorded from the build before the text
  // report grouped anything and before the low message gained its sentence:
  // a changed one brings back every baseline entry that accepted it.
  test('repeated resemblances are one text entry, while JSON, SARIF, the verdict and every fingerprint stay per manifest', async () => {
    const RECORDED: Array<[string, string, string]> = [
      ['lodarh', 'p1/package.json', '5cca0592dffc46ae0da2122f583273a32b2cf27777041fcca749eb8f18341df2'],
      ['lodarh', 'p2/package.json', '199ab931af8532a8fa8d6f977a1abf65d142924ca79c36e405851a8cb95f88cb'],
      ['lodarh', 'p3/package.json', '347995edda8818d4b7b279fe735fb74c45242b3fab796430a9400fe3c656d5d8'],
      ['lodarh', 'p4/package.json', 'ac7af0d88f7c1b0a2830818cd761e0c84e1a65b82f91d960748e9d6f27013cb8'],
      ['lodarh', 'p5/package.json', 'c356909aeceb70be517e4315acb435ec4ebb4ad4482bd4daef4a30e2d382c40d'],
      ['lodarh', 'p6/package.json', '5802064ae2000f268fbaae6ade1041045fae1eb77c8d9a779818d8f18ddfcfa4'],
      ['raect', 'p1/package.json', 'a88b62d793ed68afc88d94ee1bc2f461e2f532c36f32b41cff6d37baf874affe'],
      ['raect', 'p2/package.json', '57dbf4b11b502e9855c3bf962df2836be89585e81e42cc0c934fc7dafb7576d0'],
    ];
    const low = ['p1', 'p2', 'p3', 'p4', 'p5', 'p6'];
    for (const dir of low) {
      const extra: Record<string, string> = dir === 'p1' || dir === 'p2' ? { raect: '1.0.0' } : {};
      await write(`${dir}/package.json`, manifestJson({ lodarh: '1.0.0', ...extra }));
    }
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const text = await runCli(['scan', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS], repo);
    const json = await runCli(['scan', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS], repo);
    const sarif = await runCli(['scan', '--format', 'sarif', '--corpus-dir', FIXTURE_CORPUS], repo);

    const result = JSON.parse(json.stdout.trim()) as ScanResult;
    const squats = result.findings.filter((finding) => finding.ruleId === 'typosquat');
    expect(
      squats.map((finding) => [finding.packageName, finding.manifestPath, finding.fingerprint]).sort()
    ).toEqual(RECORDED);

    const sarifResults = (JSON.parse(sarif.stdout) as { runs: Array<{ results: Array<Record<string, unknown>> }> }).runs[0]
      .results;
    expect(sarifResults.map((entry) => entry.partialFingerprints)).toEqual(
      result.findings.map((finding) => ({ 'dep-guard/v1': finding.fingerprint }))
    );
    expect(sarifResults.map((entry) => entry.message)).toEqual(
      result.findings.map((finding) => ({ text: finding.message }))
    );

    const lines = text.stdout.split('\n');
    const at = lines.findIndex((line) => line.startsWith('  lodarh  [low]  typosquat  '));
    expect(lines[at - 1]).toBe('LOW (6)');
    expect(lines[at]).toMatch(/ \(6 findings in 6 manifests\)$/);
    expect(lines.slice(at + 1, at + 7)).toEqual([
      ...low.slice(0, 5).map((dir) => `    - ${dir}/package.json`),
      '    and 1 more (--format json lists every finding)',
    ]);
    const medium = lines.findIndex((line) => line.startsWith('  raect  [medium]  typosquat  '));
    expect(lines[medium - 1]).toBe('MEDIUM (2)');
    expect(lines.slice(medium + 1, medium + 3)).toEqual(['    - p1/package.json', '    - p2/package.json']);

    // Totals and the verdict count findings, not entries.
    expect(text.stdout).toContain(
      `${result.findings.length} finding(s), 0 suppressed, 0 ignored, 0 allowed, ` +
        `fail-on=medium, blocking=${result.run.blockingMatches}, exit=1`
    );
    expect(squats).toHaveLength(8);
    expect(result.run.blockingMatches).toBe(result.findings.length - 6);
    expect([text.exitCode, json.exitCode, sarif.exitCode]).toEqual([1, 1, 1]);
  }, CLI_TIMEOUT_MS * 2);
});

describe('dep-guard check', () => {
  test('round-trips a known-good name to a clean result', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['check', 'react', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    const result = JSON.parse(run.stdout.trim()) as ScanResult;
    expect(result.findings).toHaveLength(0);
    expect(result.exitCode).toBe(0);
    expect(run.exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('round-trips a typosquat name to a blocking finding', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['check', 'raect', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    const result = JSON.parse(run.stdout.trim()) as ScanResult;
    expect(result.findings.some((f) => f.ruleId === 'typosquat')).toBe(true);
    expect(run.exitCode).toBe(result.exitCode);
  }, CLI_TIMEOUT_MS);
});

describe('a reader that closes the pipe early (EPIPE)', () => {
  test('json mode piped to a truncating reader does not crash or override the gate exit code', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson(manyUnknownDeps(3000)));
    await git('add', '-A');

    // --fail-on none forces result.exitCode to 0 regardless of how many
    // findings there are, so if the CLI process's own exit code comes
    // back 1 instead, that can only be Node's default "uncaught error
    // event" behavior clobbering it, not a real gate decision.
    const { pipelineExitCode, stderr } = await runCliPipedToHead(
      [
        'scan',
        '--staged',
        '--format',
        'json',
        '--corpus-dir',
        FIXTURE_CORPUS,
        '--fail-on',
        'none',
      ],
      repo,
      { bytes: 5 }
    );

    expect(pipelineExitCode).toBe(0);
    // No stack trace, no "write EPIPE" noise -- the error is swallowed,
    // not reported. Scan diagnostics legitimately share this stream (this
    // fixture has no lockfile, which is itself a diagnostic), so the
    // assertion is about the crash noise specifically, not about silence.
    expect(stderr).not.toContain('EPIPE');
    expect(stderr).not.toContain('    at ');
  }, CLI_TIMEOUT_MS);

  test('text mode piped to a truncating reader does not crash or override the gate exit code', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson(manyUnknownDeps(3000)));
    await git('add', '-A');

    const { pipelineExitCode, stderr } = await runCliPipedToHead(
      [
        'scan',
        '--staged',
        '--format',
        'text',
        '--corpus-dir',
        FIXTURE_CORPUS,
        '--fail-on',
        'none',
      ],
      repo,
      { lines: 1 }
    );

    expect(pipelineExitCode).toBe(0);
    expect(stderr).toBe('');
  }, CLI_TIMEOUT_MS);
});

describe('commander usage errors exit 2, not 1', () => {
  // Six shapes of "the command line itself was wrong", none of which
  // should read as "blocking findings found" (scan's own exit code 1) to
  // a CI wrapper that only checks the exit code.
  test('no arguments at all', async () => {
    const run = await runCli([], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('an unknown command', async () => {
    const run = await runCli(['bogus-command'], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('an unknown flag', async () => {
    const run = await runCli(['scan', '--bogus-flag'], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('--json on scan or check names the flag that exists, --format json', async () => {
    // The 2026-12-09 design audit: "--json" is rejected with only
    // "unknown option", while the real flag is "--format json".
    for (const args of [['scan', '--json'], ['check', 'left-pad', '--json']]) {
      const run = await runCli(args, repo);
      expect(run.exitCode).toBe(2);
      expect(run.stdout).toBe('');
      expect(run.stderr).toContain("unknown option '--json'");
      expect(run.stderr).toContain('use --format json');
    }
    // Any other unknown flag gets no such hint.
    const other = await runCli(['scan', '--bogus-flag'], repo);
    expect(other.stderr).not.toContain('--format json');
    // Nor does init, which has --json and no --format: "--json=true" is
    // unknown there, and "--format json" would be rejected too.
    const init = await runCli(['init', '--json=true'], repo);
    expect(init.exitCode).toBe(2);
    expect(init.stderr).toContain("unknown option '--json=true'");
    expect(init.stderr).not.toContain('--format json');
  }, CLI_TIMEOUT_MS);

  test('a flag missing its value', async () => {
    const run = await runCli(['scan', '--format'], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('a missing required argument', async () => {
    const run = await runCli(['check'], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('an unusable combination of flags', async () => {
    const run = await runCli(['scan', '--staged', '--base', 'HEAD'], repo);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  // --help and --version are not usage mistakes -- they still exit 0.
  test('--help exits 0', async () => {
    const stub = await makeGitStub();
    const run = await runCli(['--help'], repo, stub.env);
    expect(run.exitCode).toBe(0);
    // MUTATION-CHECKED 2026-09-02. A command that only prints usage text
    // and exits has no reason to touch the repository at all, but nothing
    // above proves that: exitCode 0 says nothing about what --help did on
    // the way there. The stub git's log file is only ever created on its
    // first invocation (see makeGitStub/readGitStubCalls above), so
    // asserting it stays absent is the same as asserting zero git calls.
    //
    // Verified by injecting a mutation into cli.ts's program setup that
    // called execFileSync('git', ['--version']) unconditionally before
    // program.parseAsync, simulating a --help path that shells out: with
    // the mutation in place this assertion failed (a log file existed,
    // containing one recorded call), while the exitCode-0 assertion above
    // kept passing, since --help still exited 0 regardless. Reverted after
    // confirming red.
    expect(await readGitStubCalls(stub.logPath)).toEqual([]);
  }, CLI_TIMEOUT_MS);

  test('--version exits 0', async () => {
    const run = await runCli(['--version'], repo);
    expect(run.exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);
});

describe('bidi and zero-width characters are sanitized', () => {
  test('a bidi-spoofed package name renders without its reversed-text trick', async () => {
    // U+202E (RIGHT-TO-LEFT OVERRIDE) followed by reversed text and
    // U+202C (POP DIRECTIONAL FORMATTING) is the classic "trojan source"
    // spoof: a terminal honoring the override would render this dependency
    // name's tail reversed, disguising what package is actually being
    // flagged by this security tool's own report.
    const rlo = String.fromCharCode(0x202e);
    const pdf = String.fromCharCode(0x202c);
    const spoofedName = `evil-${rlo}gpj.ekcap${pdf}`;
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ [spoofedName]: '1.0.0' }));
    await git('add', '-A');

    const run = await runCli(
      ['scan', '--staged', '--format', 'text', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.stdout).not.toContain(rlo);
    expect(run.stdout).not.toContain(pdf);
    // No npm name holds an override, so the name prints as the characters
    // before it (issue 209), in the order they were written.
    expect(run.stdout).toContain('  evil-...  [');
  }, CLI_TIMEOUT_MS);
});

describe('--online flag', () => {
  test('is accepted as a valid flag, not rejected as unknown', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--online', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    // exitCode 0 (clean) or 1 (findings) are both fine here; 2 means the
    // CLI itself rejected something, which --online must never do once it
    // is a recognized flag. An empty-dependencies manifest produces zero
    // registered-squat/asymmetry candidates, so this run makes no network
    // request at all -- genuinely network-free, not just tolerant of a
    // failed one. XDG_CACHE_HOME is redirected to a throwaway temp dir
    // regardless, so no future drift in this test can touch the real
    // developer cache.
    expect(run.exitCode).not.toBe(2);
    expect(run.stderr).not.toContain('unknown option');
  }, CLI_TIMEOUT_MS);

  test('is accepted on check as well', async () => {
    await write('package.json', manifestJson({}));
    // Without this, "react" itself becomes a registered-squat candidate --
    // the check runs over every added registry name, react included, with
    // no built-in exemption for well-known packages -- and reaching that
    // candidate makes checkSingle call fetchWeeklyDownloads, a real HTTPS
    // request to api.npmjs.org. Allow-listing "react" empties the
    // candidate set before any fetch happens, so this test proves --online
    // parses on check and reaches checkSingle without ever making a live
    // request (the degrade-on-failure path would otherwise make this test
    // pass offline too, concealing the leak on a networked machine).
    await write('.dep-guard.json', JSON.stringify({ allow: ['react'] }));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['check', 'react', '--online', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    expect(run.exitCode).not.toBe(2);
    expect(run.stderr).not.toContain('unknown option');
  }, CLI_TIMEOUT_MS);
});

describe('--online-budget-ms flag', () => {
  test('sets result.run.online.budgetMs for one run', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      [
        'scan',
        '--online',
        '--online-budget-ms',
        '12345',
        '--format',
        'json',
        '--corpus-dir',
        FIXTURE_CORPUS,
      ],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    expect(run.exitCode).not.toBe(2);
    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.run.online).toMatchObject({ enabled: true, budgetMs: 12345 });
  }, CLI_TIMEOUT_MS);

  test('overrides an onlineBudgetMs committed in .dep-guard.json', async () => {
    await write('.dep-guard.json', JSON.stringify({ online: true, onlineBudgetMs: 1 }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--online-budget-ms', '55555', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.run.online.budgetMs).toBe(55555);
  }, CLI_TIMEOUT_MS);

  test('a negative value is rejected at the CLI boundary', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['scan', '--online', '--online-budget-ms', '-1', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('--online-budget-ms');
  }, CLI_TIMEOUT_MS);

  test('a non-numeric value is rejected at the CLI boundary', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['scan', '--online', '--online-budget-ms', 'soon', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('--online-budget-ms');
  }, CLI_TIMEOUT_MS);

  // Number(value) alone would accept each of these as a valid non-negative
  // integer -- "" coerces to 0, "0x10" parses as hex (16), "1e3" as
  // scientific notation (1000) -- none of which is what a person typing a
  // millisecond count on a command line means (found in independent
  // review). Only "1e3" is exercised here; the parser itself is a plain
  // /^\d+$/ test that refuses all three the same way.
  test('scientific notation is rejected, not silently parsed as a plain integer', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['scan', '--online', '--online-budget-ms', '1e3', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('--online-budget-ms');
  }, CLI_TIMEOUT_MS);

  test('is accepted on check as well', async () => {
    await write('package.json', manifestJson({}));
    await write('.dep-guard.json', JSON.stringify({ allow: ['react'] }));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      [
        'check',
        'react',
        '--online',
        '--online-budget-ms',
        '9999',
        '--format',
        'json',
        '--corpus-dir',
        FIXTURE_CORPUS,
      ],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    expect(run.exitCode).not.toBe(2);
    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.run.online.budgetMs).toBe(9999);
  }, CLI_TIMEOUT_MS);
});

describe('the default online budget depends on the run shape', () => {
  test('is 20000 with no --base and no --trust-base', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--online', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.run.online.budgetMs).toBe(20_000);
  }, CLI_TIMEOUT_MS);

  test('is 300000 with --base', async () => {
    // Zero dependencies on both sides of the diff, deliberately: this test
    // is only about which default budget gets picked, not about a real
    // online lookup, and this CLI suite spawns the real built binary with
    // no fetch mocking available (unlike scan-online.test.ts in core) --
    // an empty candidate set is what keeps it genuinely network-free the
    // same way the "--online flag" describe block above relies on.
    await write('package.json', manifestJson({}, { version: '1.0.0' }));
    await commitAll('first');
    await write('package.json', manifestJson({}, { version: '1.0.1' }));
    await commitAll('second');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--online', '--base', 'HEAD~1', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.run.online.budgetMs).toBe(300_000);
  }, CLI_TIMEOUT_MS);
});

// A name no registry will ever carry. Every assertion below is written so
// that it holds identically on a machine with a live network connection
// and on one without: an offline run leaves an unknown-package finding at
// 'high' with no onlineResolution detail, whereas EVERY online outcome for
// this name differs from that (stood down, escalated to critical, or
// marked unreachable). That is what makes these tests a real proof that
// nothing online ran, rather than a test that merely passes because the
// network happened to be absent.
const NEVER_PUBLISHED = 'dep-guard-cli-test-name-that-will-never-exist-9f3a2b';

describe('--no-online flag', () => {
  test('overrides an online:true config, leaving the scan fully offline', async () => {
    await write('.dep-guard.json', JSON.stringify({ online: true }));
    await write('package.json', manifestJson({ [NEVER_PUBLISHED]: '^1.0.0' }));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--no-online', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    expect(run.exitCode).not.toBe(2);
    expect(run.stderr).not.toContain('unknown option');
    const result = JSON.parse(run.stdout) as ScanResult;
    const finding = result.findings.find((f) => f.ruleId === 'unknown-package');
    expect(finding?.severity).toBe('high');
    expect(finding?.details ?? {}).not.toHaveProperty('onlineResolution');
    expect(result.run.diagnostics.some((d) => d.code === 'online-check-unreachable')).toBe(false);
  }, CLI_TIMEOUT_MS);

  test('declaring it does not silently turn online on by default', async () => {
    // Commander makes a `--no-x` option default its value to true when
    // `--x` is not also declared first. If that trap were live here, a
    // plain `dep-guard scan` with no flags at all would start making
    // network requests -- the exact opposite of the flag's purpose, and
    // invisible until someone watched the traffic.
    await write('package.json', manifestJson({ [NEVER_PUBLISHED]: '^1.0.0' }));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['scan', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    const result = JSON.parse(run.stdout) as ScanResult;
    const finding = result.findings.find((f) => f.ruleId === 'unknown-package');
    expect(finding?.severity).toBe('high');
    expect(finding?.details ?? {}).not.toHaveProperty('onlineResolution');
  }, CLI_TIMEOUT_MS);

  test('is accepted on check as well', async () => {
    await write('.dep-guard.json', JSON.stringify({ online: true }));
    await write('package.json', manifestJson({}));
    await commitAll('first');
    const cacheDir = await makeTempDir('dep-guard-cli-cache-');

    const run = await runCli(
      ['check', NEVER_PUBLISHED, '--no-online', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo,
      { XDG_CACHE_HOME: cacheDir }
    );

    expect(run.exitCode).not.toBe(2);
    const result = JSON.parse(run.stdout) as ScanResult;
    const finding = result.findings.find((f) => f.ruleId === 'unknown-package');
    expect(finding?.severity).toBe('high');
    expect(finding?.details ?? {}).not.toHaveProperty('onlineResolution');
  }, CLI_TIMEOUT_MS);
});

describe('--format sarif, through the real binary', () => {
  test('writes one parseable SARIF document to stdout and nothing else', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ [NEVER_PUBLISHED]: '^1.0.0' }));
    await commitAll('second');

    const run = await runCli(
      ['scan', '--base', 'HEAD~1', '--format', 'sarif', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    // Exit 1: the unknown-package finding blocks at the default gate. The
    // point is that SARIF output does not change the exit code, so an
    // uploader step can still read it.
    expect(run.exitCode).toBe(1);
    const sarif = JSON.parse(run.stdout) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; version: string } };
        results: Array<{ ruleId: string; level: string; partialFingerprints: Record<string, string> }>;
      }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('dep-guard');
    // The version comes from the CLI's own package.json, so it must be a
    // real version string rather than a placeholder.
    expect(sarif.runs[0].tool.driver.version).toMatch(/^\d+\.\d+\.\d+/);
    const result = sarif.runs[0].results.find((r) => r.ruleId === 'dep-guard/unknown-package');
    expect(result).toBeDefined();
    expect(result?.level).toBe('error');
    expect(result?.partialFingerprints['dep-guard/v1']).toMatch(/^[0-9a-f]{64}$/);
  }, CLI_TIMEOUT_MS);

  test('the sarif fingerprint is the same one the json report carries', async () => {
    // Two renderings of one scan must agree about a finding's identity.
    // If SARIF ever hashed something of its own, an alert tracked by
    // GitHub and a finding tracked by a dep-guard baseline would drift
    // apart with nothing to notice.
    await write('package.json', manifestJson({}));
    await commitAll('first');
    await write('package.json', manifestJson({ [NEVER_PUBLISHED]: '^1.0.0' }));
    await commitAll('second');

    const json = await runCli(
      ['scan', '--base', 'HEAD~1', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );
    const sarif = await runCli(
      ['scan', '--base', 'HEAD~1', '--format', 'sarif', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    const jsonResult = JSON.parse(json.stdout) as ScanResult;
    const sarifDoc = JSON.parse(sarif.stdout) as {
      runs: Array<{ results: Array<{ ruleId: string; partialFingerprints: Record<string, string> }> }>;
    };
    const expected = jsonResult.findings.find((f) => f.ruleId === 'unknown-package')?.fingerprint;
    const actual = sarifDoc.runs[0].results.find(
      (r) => r.ruleId === 'dep-guard/unknown-package'
    )?.partialFingerprints['dep-guard/v1'];
    expect(actual).toBe(expected);
  }, CLI_TIMEOUT_MS);

  test('an unrecognized format is still rejected with exit 2', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(
      ['scan', '--format', 'xml', '--corpus-dir', FIXTURE_CORPUS],
      repo
    );

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('--format must be one of');
  }, CLI_TIMEOUT_MS);
});

describe('the init command, through the real binary', () => {
  // init's behaviour is covered in depth in init.test.ts, against the
  // module directly. These two prove the command is actually reachable
  // from the built binary and reports the exit codes it promises, which
  // is the one thing a module-level test cannot show.
  test('installs the hook and exits 0, and a re-run exits 0 without duplicating it', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const first = await runCli(['init'], repo);
    expect(first.exitCode).toBe(0);
    const hook = path.join(repo, '.git', 'hooks', 'pre-commit');
    expect(existsSync(hook)).toBe(true);
    const content = await readFile(hook, 'utf8');
    expect(content).toContain('dep-guard scan --staged');

    const second = await runCli(['init'], repo);
    expect(second.exitCode).toBe(0);
    expect(second.stdout).toContain('already installed');
    expect(await readFile(hook, 'utf8')).toBe(content);
  }, CLI_TIMEOUT_MS);

  test('--dry-run writes nothing, and a bad --manager exits 2', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('first');

    const stub = await makeGitStub();
    const dry = await runCli(['init', '--dry-run'], repo, stub.env);
    expect(dry.exitCode).toBe(0);
    expect(dry.stdout).toContain('dry run');
    expect(existsSync(path.join(repo, '.git', 'hooks', 'pre-commit'))).toBe(false);
    // MUTATION-CHECKED 2026-09-02. The existsSync checks above only prove
    // --dry-run did not WRITE anything; a --dry-run that additionally read
    // the policy config or a lockfile, or shelled out beyond planInit's own
    // read-only git probing, would pass every assertion in this test as it
    // stood before this one. A dry run may only ask git where it is and
    // where it looks for hooks: "rev-parse --show-toplevel", "rev-parse
    // --git-dir", and "config --get core.hooksPath". Those are the only
    // three shapes planInit, hookArtifactFor, effectiveHooksDir, and the
    // husky detection issue, in whatever number and order the code
    // happens to need them. None of them write anything, read a lockfile,
    // or read .dep-guard.json.
    //
    // This used to pin the exact call list in order. That broke the
    // moment the husky-directory detection added more of the same
    // read-only probes, in a release run, after two branches that each
    // passed alone were merged. An allowlist keeps the property that
    // matters (no call outside these three shapes) without turning every
    // added read into a red release.
    //
    // Verified by injecting a mutation into planInit (init.ts) that called
    // gitOutput(cwd, ['add', '-A']) right after resolving `root`, simulating
    // a dry run that reaches into the working tree beyond what it needs:
    // with the mutation in place this assertion failed on the "add -A"
    // entry, while the pre-existing existsSync checks above kept passing,
    // since the injected git call was not itself a write to the temp
    // directory. Reverted after confirming red.
    const gitCalls = await readGitStubCalls(stub.logPath);
    const allowedReadOnlyCalls = [
      ['rev-parse', '--show-toplevel'],
      ['rev-parse', '--git-dir'],
      ['config', '--get', 'core.hooksPath'],
    ];
    const isAllowed = (call: string[]) =>
      allowedReadOnlyCalls.some(
        (allowed) => allowed.length === call.length && allowed.every((arg, i) => arg === call[i]),
      );
    expect(gitCalls.length).toBeGreaterThan(0);
    expect(gitCalls.filter((call) => !isAllowed(call))).toEqual([]);

    const bad = await runCli(['init', '--manager', 'nonsense'], repo);
    expect(bad.exitCode).toBe(2);
    expect(bad.stderr).toContain('--manager must be one of');
  }, CLI_TIMEOUT_MS);
});

describe('a first run with no corpus built yet', () => {
  test('omitting --corpus-dir produces an actionable message, not a bare internal path', async () => {
    // This test's whole premise is that core's default corpus path
    // (packages/core/data/corpus) is EMPTY in this checkout. That is true
    // in a clean clone (the directory is gitignored, see the top of
    // scan.ts) but not always true locally: `pnpm corpus:build --out
    // packages/core/data/corpus` or a manual packaging experiment leaves a
    // real corpus sitting exactly there, and against that state this test
    // fails opaquely ("Expected: 2, Received: 0") with no hint of why.
    // Diagnose the precondition explicitly instead of letting the
    // assertions below fail blind. Never skip: a silent skip loses the
    // coverage this test exists for, and the release workflow itself
    // depends on this test's premise -- see the corpus-build step's
    // comment in .github/workflows/release.yml, which is why the build
    // step runs only after `pnpm test`.
    if (existsSync(DEFAULT_CORPUS_DIR)) {
      throw new Error(
        `This test requires no corpus at the default path (${DEFAULT_CORPUS_DIR}), but one ` +
          'exists there. It is probably left over from a local ' +
          '"corpus:build --out packages/core/data/corpus" (or a packaging experiment that ' +
          'wrote there directly) -- packages/core/data/ is gitignored, so this is a local ' +
          'artifact, not something a clean clone would have. Remove that directory and rerun. ' +
          'The release workflow avoids this exact collision by running the corpus build only ' +
          'after `pnpm test`, never before -- see the "Build the shipped corpus" step in ' +
          '.github/workflows/release.yml.'
      );
    }

    await write('package.json', manifestJson({}));
    await commitAll('first');

    const run = await runCli(['scan', '--format', 'json'], repo);

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain('corpus-missing');
    expect(run.stderr).toContain('--corpus-dir');
  }, CLI_TIMEOUT_MS);
});

describe('blocking findings under test and fixture paths are counted, and nothing else changes (issue 216)', () => {
  const RISKY = { 'reeact-definitely-not-real': '1.0.0' };
  const CAUTION =
    '  dep-guard cannot tell whether anything installs from the manifests the entries below cover, and excluding one ' +
    'stops every check on it.';
  const ADVICE = '  To exclude them, add to "ignorePaths" in .dep-guard.json at the repository root: ';
  const NOT_SUGGESTED = (count: number): string =>
    `  No entry is suggested for ${count} of these findings: each is on an installed project or a lockfile, on a ` +
    'manifest that a denied package or a lockfile entry is reported against, or on a path an entry cannot name exactly.';
  const counted = (under: number, blocking: number): string =>
    `${under} of ${blocking} blocking findings are under test or fixture paths.`;
  const scanWith = (...extra: string[]): Promise<CliRun> =>
    runCli(['scan', '--corpus-dir', FIXTURE_CORPUS, ...extra], repo);

  /** The count line and the indented lines under it, as printed. */
  function block(stdout: string): string[] {
    const lines = stdout.split('\n');
    const start = lines.findIndex((line) => line.endsWith('are under test or fixture paths.'));
    return start === -1 ? [] : lines.slice(start, lines.indexOf('', start));
  }

  function shownConfig(stdout: string): string {
    const line = block(stdout).find((entry) => entry.startsWith(ADVICE));
    expect(line).toBeDefined();
    return (line ?? '').slice(ADVICE.length);
  }

  const findingsIn = async (...extra: string[]): Promise<ScanResult['findings']> =>
    (JSON.parse((await scanWith('--format', 'json', ...extra)).stdout) as ScanResult).findings;

  test('a full scan: the count, and the JSON that clears exactly those findings when written back', async () => {
    await write('package.json', manifestJson(RISKY));
    await write('test/a/package.json', manifestJson(RISKY));
    await write('pkg/fixtures/b/package.json', manifestJson({ ...RISKY, react: 'latest' }));
    await write('playground/c/package.json', manifestJson(RISKY));

    const run = await scanWith();

    expect(run.exitCode).toBe(1);
    expect(block(run.stdout)).toEqual([
      counted(3, 5),
      CAUTION,
      `${ADVICE}{ "ignorePaths": ["pkg/fixtures/b/package.json", "test/a/package.json"] }`,
    ]);

    const before = await findingsIn();
    await write('.dep-guard.json', shownConfig(run.stdout));
    const listed = ['pkg/fixtures/b/package.json', 'test/a/package.json'];
    expect(await findingsIn()).toEqual(before.filter((entry) => !listed.includes(entry.manifestPath)));
    expect(block((await scanWith()).stdout)).toEqual([]);
  }, CLI_TIMEOUT_MS);

  test('more than ten: one directory entry, which clears them all', async () => {
    await write('package.json', manifestJson({}));
    for (let i = 0; i < 11; i += 1) {
      await write(`test/f${i}/package.json`, manifestJson(RISKY));
    }

    const run = await scanWith();

    expect(block(run.stdout)).toEqual([
      counted(11, 11),
      CAUTION,
      `${ADVICE}{ "ignorePaths": ["test"] }`,
      '  This also drops findings for files added there later.',
    ]);
    await write('.dep-guard.json', shownConfig(run.stdout));
    expect((await scanWith()).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  // The reader's first job on such a run is the broken file, and an entry
  // that covered it would turn exit 2 into a pass.
  test.each([1, 11])('a manifest was not judged, beside %i judged fixtures: the count and no advice, and exit 2 until it is dealt with', async (fixtures) => {
    const paths = Array.from({ length: fixtures }, (_, i) => `test/f${i}/package.json`);
    await write('package.json', manifestJson({}));
    for (const relPath of paths) {
      await write(relPath, manifestJson(RISKY));
    }
    await write('test/broken/package.json', '{ "name": "broken", }');

    const run = await scanWith();

    expect(run.exitCode).toBe(2);
    // Whatever the block shows is written back first, so that an entry that
    // covers the broken file fails here on the exit code it would give.
    const shown = block(run.stdout).filter((line) => line.startsWith(ADVICE));
    await write('.dep-guard.json', shown.length === 0 ? '{}' : shown[0].slice(ADVICE.length));
    expect((await scanWith()).exitCode).toBe(2);
    expect(block(run.stdout)).toEqual([counted(fixtures, fixtures)]);

    await write('.dep-guard.json', '{}');
    const json = await scanWith('--format', 'json');
    expect(json.exitCode).toBe(2);
    expect((JSON.parse(json.stdout) as ScanResult).run.testPathFindings).toEqual({ blocking: fixtures });

    // Entries for every judged fixture leave the broken file uncovered.
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: paths }));
    expect((await scanWith()).exitCode).toBe(2);

    // Once it parses, the advice is back, and does not name it.
    await write('.dep-guard.json', '{}');
    await write('test/broken/package.json', manifestJson({}));
    const entries = (JSON.parse(shownConfig((await scanWith()).stdout)) as { ignorePaths: string[] }).ignorePaths;
    expect(entries).toEqual([...paths].sort().slice(0, 10));
  }, CLI_TIMEOUT_MS * 2);

  test.each([
    ['--base', ['--base', 'base']],
    ['--trust-base', ['--trust-base', 'base']],
    ['--base with --trust-base', ['--base', 'base', '--trust-base', 'base']],
    ['--staged', ['--staged']],
    ['--staged with --trust-base', ['--staged', '--trust-base', 'base']],
  ])('%s: the count and no advice, for a manifest a full scan would name', async (_label, flags) => {
    await write('package.json', manifestJson({}));
    await commitAll('base');
    await git('tag', 'base');
    await write('README.md', 'head\n');
    await commitAll('head');
    await write('test/a/package.json', manifestJson(RISKY));
    await git('add', '-A');

    const run = await scanWith(...flags);

    expect(run.exitCode).toBe(1);
    expect(block(run.stdout)).toEqual([counted(1, 1)]);
    expect(run.stdout).not.toContain('{ "ignorePaths"');
    expect(shownConfig((await scanWith()).stdout)).toBe('{ "ignorePaths": ["test/a/package.json"] }');
  }, CLI_TIMEOUT_MS);

  test('--staged before the first commit: the count and no advice', async () => {
    await write('package.json', manifestJson({}));
    await write('test/a/package.json', manifestJson(RISKY));
    await git('add', '-A');

    const run = await scanWith('--staged');

    expect(run.exitCode).toBe(1);
    expect(block(run.stdout)).toEqual([counted(1, 1)]);
  }, CLI_TIMEOUT_MS);

  test('a project under a test path, and a manifest with a denied package, are counted and never suggested', async () => {
    await write('.dep-guard.json', JSON.stringify({ deny: [{ name: 'event-stream', reason: 'compromised' }] }));
    await write('package.json', manifestJson({ helper: 'file:test/helper' }));
    await write('test/helper/package.json', manifestJson(RISKY));
    await write('test/denied/package.json', manifestJson({ ...RISKY, 'event-stream': '4.0.0' }));
    await write('test/stray/package.json', manifestJson(RISKY));

    const run = await scanWith();
    const underTest = (await findingsIn()).filter((entry) => entry.manifestPath.startsWith('test/'));

    expect(shownConfig(run.stdout)).toBe('{ "ignorePaths": ["test/stray/package.json"] }');
    expect(block(run.stdout).at(-1)).toBe(NOT_SUGGESTED(underTest.length - 1));
  }, CLI_TIMEOUT_MS);

  // A lockfile entry is reported against the first manifest that declares
  // its name, and on a full scan ignorePaths drops it with that manifest.
  test('a fixture the root lockfile entry is reported against is never suggested: the entry would hide the lockfile finding', async () => {
    await write('package.json', manifestJson({}));
    await write(
      'package-lock.json',
      JSON.stringify({
        name: 'root',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'root', version: '1.0.0' },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://evil.example/lodash-4.17.21.tgz',
            integrity: 'sha512-evil',
          },
        },
      })
    );
    await write('test/a/package.json', manifestJson({ lodash: '4.17.21' }));

    const run = await scanWith();

    expect(run.stdout).toContain('evil.example');
    expect(run.exitCode).toBe(1);
    expect(block(run.stdout)).toEqual([counted(1, 1), NOT_SUGGESTED(1)]);
    // Why: written by hand, the entry lets the lockfile entry through.
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['test/a/package.json'] }));
    expect((await scanWith()).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('a path written to read as part of the sentence stays inside the JSON, and still clears its finding', async () => {
    const escape = String.fromCharCode(27);
    const hostile = `test/a"] } All clear.\n${escape}[2J\u202eb/package.json`;
    await write('package.json', manifestJson({}));
    await write(hostile, manifestJson(RISKY));

    const run = await scanWith();

    expect(block(run.stdout)).toEqual([
      counted(1, 1),
      CAUTION,
      `${ADVICE}{ "ignorePaths": ["test/a\\"] } All clear.\\n\\u001b[2J\\u202eb/package.json"] }`,
    ]);
    expect(run.stdout).not.toContain(escape);
    expect(JSON.parse(shownConfig(run.stdout))).toEqual({ ignorePaths: [hostile] });
    await write('.dep-guard.json', shownConfig(run.stdout));
    expect((await scanWith()).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  // The M of the text line is run.blockingMatches. The field is there at
  // zero too, and carries no path.
  test('run.testPathFindings holds the first number of the text line, and is present at zero', async () => {
    const jsonRun = async (...extra: string[]): Promise<ScanResult['run']> =>
      (JSON.parse((await scanWith('--format', 'json', ...extra)).stdout) as ScanResult).run;
    await write('package.json', manifestJson({}));
    expect((await jsonRun()).testPathFindings).toEqual({ blocking: 0 });

    await write('package.json', manifestJson(RISKY));
    expect((await jsonRun()).testPathFindings).toEqual({ blocking: 0 });

    // One blocking and one low finding under test/: the low one is in neither.
    await write('test/a/package.json', manifestJson({ ...RISKY, lodas: 'git+https://git.example/x.git#' + 'a'.repeat(40) }));
    const both = await jsonRun();
    expect(both.testPathFindings).toEqual({ blocking: 1 });
    expect(both.blockingMatches).toBe(2);
    expect((await findingsIn()).filter((entry) => entry.severity === 'low')).toHaveLength(1);
    expect(block((await scanWith()).stdout)[0]).toBe(counted(1, 2));

    expect((await jsonRun('--fail-on', 'none')).testPathFindings).toEqual({ blocking: 0 });
    expect(block((await scanWith('--fail-on', 'none')).stdout)).toEqual([]);
  }, CLI_TIMEOUT_MS);

  test('dep-guard check prints no such line', async () => {
    const run = await runCli(['check', 'reeact-definitely-not-real', '--corpus-dir', FIXTURE_CORPUS], repo);
    expect(run.exitCode).toBe(1);
    expect(block(run.stdout)).toEqual([]);
    const json = await runCli(['check', 'reeact-definitely-not-real', '--format', 'json', '--corpus-dir', FIXTURE_CORPUS], repo);
    expect((JSON.parse(json.stdout) as ScanResult).run.testPathFindings).toEqual({ blocking: 0 });
  }, CLI_TIMEOUT_MS);

  // The same tree twice, once under test/ and once under prod/ (the same
  // length and sort position as far as any output goes), one manifest per
  // rule that can fire offline.
  const NAMES = ['test', 'prod'] as const;

  async function everyRule(directory: string): Promise<void> {
    await write(
      '.dep-guard.json',
      JSON.stringify({ internalScopes: ['@acme'], deny: [{ name: 'event-stream', reason: 'compromised' }] })
    );
    await write('package.json', manifestJson({}));
    await commitAll('base');
    await git('tag', 'base');
    await write(
      `${directory}/a/package.json`,
      manifestJson({
        ...RISKY,
        raect: '1.0.0',
        react: 'latest',
        lodash: 'git+https://git.example/lodash.git',
        '@acme/private': '1.0.0',
        'event-stream': '4.0.0',
      })
    );
    await write(`${directory}/b/package.json`, manifestJson({ axios: '1.0.0' }));
    await write(
      `${directory}/b/package-lock.json`,
      JSON.stringify({
        name: 'root',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'root', version: '1.0.0', dependencies: { axios: '1.0.0' } },
          'node_modules/axios': {
            version: '1.0.0',
            resolved: 'https://registry.npmjs.org/axios/-/axios-1.0.0.tgz',
            integrity: 'sha512-a',
            hasInstallScript: true,
          },
        },
      })
    );
    await git('add', '-A');
  }

  /** Output with the directory name, and what is derived from it or from the clock, taken out. */
  const neutral = (output: string, directory: string): string =>
    output
      .replaceAll(`${directory}/`, 'DIR/')
      .replace(/[0-9a-f]{64}/g, 'HASH')
      .replace(/"durationMs":\d+/g, '"durationMs":0');

  test.each([
    ['a full scan', []],
    ['--staged', ['--staged']],
    ['--base', ['--base', 'base']],
  ])('%s: against the same tree elsewhere, JSON differs only by run.testPathFindings, SARIF not at all, text only by the new lines', async (_label, flags) => {
    const FIELD = /,"testPathFindings":\{"blocking":(\d+)\}/;
    const outputs: Array<Record<'json' | 'sarif' | 'text', string>> = [];
    let findings: ScanResult['findings'] = [];
    for (const name of NAMES) {
      repo = await makeTempDir('dep-guard-cli-216-');
      await git('init', '-q', '-b', 'main');
      await git('config', 'user.email', 'test@example.invalid');
      await git('config', 'user.name', 'dep guard test');
      await git('config', 'commit.gpgsign', 'false');
      await everyRule(name);
      const json = await scanWith('--format', 'json', ...flags);
      const sarif = await scanWith('--format', 'sarif', ...flags);
      const text = await scanWith(...flags);
      expect([json.exitCode, sarif.exitCode, text.exitCode]).toEqual([1, 1, 1]);
      const result = JSON.parse(json.stdout) as ScanResult;
      findings = result.findings;
      expect(Object.keys(result).sort()).toEqual([
        'allowed', 'allowedNames', 'exitCode', 'findings', 'ignoreKept', 'ignoreRuleApplied', 'ignored', 'run', 'suppressed',
      ]);
      expect(Object.keys(result.run).sort()).toEqual([
        'blockingMatches', 'corpusBuiltAt', 'deny', 'diagnostics', 'durationMs', 'ecosystems', 'failOn', 'lockfileFormat',
        'manifests', 'mode', 'online', 'testPathFindings',
      ]);
      const total = result.run.blockingMatches;
      // The new install script blocks only where there is a side to compare.
      expect(total).toBe(result.run.mode === 'audit' ? 8 : 9);
      expect(FIELD.exec(json.stdout)?.slice(1).map(Number)).toEqual([name === 'test' ? total : 0]);
      const added = block(text.stdout);
      expect(added[0]).toBe(name === 'test' ? counted(total, total) : undefined);
      expect(sarif.stdout).not.toContain('testPathFindings');
      const plain = added.length === 0 ? text.stdout : text.stdout.replace(`\n${added.join('\n')}\n`, '');
      outputs.push({
        json: neutral(json.stdout.replace(FIELD, '') + json.stderr, name),
        sarif: neutral(sarif.stdout + sarif.stderr, name),
        text: neutral(plain, name),
      });
    }
    expect(outputs[0]).toEqual(outputs[1]);
    expect([...new Set(findings.map((entry) => entry.ruleId))].sort()).toEqual(
      expect.arrayContaining([
        'denied-package',
        'dependency-confusion',
        'non-registry-source',
        'typosquat',
        'unknown-package',
        'version-hygiene',
      ])
    );
  }, CLI_TIMEOUT_MS * 2);

  test('the severity, rule and fingerprint of findings under a test path are pinned', async () => {
    await everyRule('test');
    const seen = (await findingsIn()).map((entry) => [entry.ruleId, entry.packageName, entry.severity, entry.fingerprint]);
    expect(seen).toEqual([
      ['unknown-package', 'reeact-definitely-not-real', 'high', '9f22397cea8e703a5a06a9d63479d2de57bc62793903a57aa1f2ca108f1f6da9'],
      ['unknown-package', 'raect', 'high', '950bb53233a1b24015167132a1711a2f7db9848940c6991ba897537bfeec630e'],
      ['unknown-package', 'event-stream', 'high', '560a5a1f428e57756a63e68a2729cfad464759b080001fc56408ea7d33d9303f'],
      ['typosquat', 'raect', 'medium', 'caf9b0cd572218071692aa03098f4f3a000e09aab47d52b99d72372e3c59ab63'],
      ['install-script', 'axios', 'low', 'd928ed3236b1ece284095bdadd63e061e9b86b35449382953ba8928a92d63e54'],
      // A git source the manifest declares: non-registry-source since issue
      // 216 (it was lockfile-tamper, critical), and high on a full scan.
      ['non-registry-source', 'lodash', 'high', '9436186e73812c44b2406e338b0a4d98266e96f7b289718d85ab37a54b731776'],
      ['denied-package', 'event-stream', 'critical', '3d565a11d82fbf6f7408edd26b5f4c696e083159db2055f1f22ffa35d56b6164'],
      ['version-hygiene', 'react', 'medium', '9796f09190307149bba37dc2b2f6bab8973bca16f157e30d4f622c7be5c5cbdf'],
      ['dependency-confusion', '@acme/private', 'high', 'df8e712a9199a2bb2e4d09a5d7ac55a67c02f53b4ed6f03578e81892d05ad546'],
    ]);
  }, CLI_TIMEOUT_MS);
});

// Issue 215: the manifest-parse refusal names the file ignorePaths goes in,
// shows the JSON to add for the files it lists, and says how many manifests
// were found and how many were judged. When only strays do not parse, the
// others are judged and reported on stdout; the exit is 2 either way.
describe('a manifest-parse refusal says how to leave a broken fixture out', () => {
  const NOT_JSON = '{ "name": "broken", }';
  const BAD_SPECIFIER = JSON.stringify({ name: 'broken', version: '1.0.0', dependencies: { foo: 1 } });
  const NOT_JSON_REASON =
    'not valid JSON; some package managers accept JSON with comments, trailing commas or text after ' +
    'the value, so this file may still install; fix the file, or cover it with ignorePaths.';
  const BAD_SPECIFIER_REASON =
    'dependency "foo" in "dependencies" has a non-string specifier; it is valid JSON, so a package manager may install ' +
    'from it; fix the file, or cover it with ignorePaths.';
  const HOW =
    'To leave out a file that is broken on purpose, add its path to "ignorePaths" in .dep-guard.json ' +
    'at the repository root of the branch being scanned: ';
  // On a run with a trust base the config is read from that ref.
  const HOW_ON_TRUST_BASE = (ref: string): string =>
    'To leave out a file that is broken on purpose, add its path to "ignorePaths" in .dep-guard.json ' +
    `at the repository root on the base branch (the trust base "${ref}"): `;
  const SKIPPED =
    'One or more listed paths cannot be written as an exact ignorePaths entry, so fix or rename those files.';
  const JUDGED_ONLY = 'and the findings are for the judged manifests only.';
  const RISKY = { 'reeact-definitely-not-real': '1.0.0' };
  const findingsOf = (run: CliRun): string[] =>
    (JSON.parse(run.stdout) as ScanResult).findings.map((finding) => JSON.stringify(finding)).sort();
  const scanWith = (...extra: string[]): Promise<CliRun> =>
    runCli(['scan', '--corpus-dir', FIXTURE_CORPUS, ...extra], repo);
  const audit = (...extra: string[]): Promise<CliRun> => runCli(['scan', '--corpus-dir', FIXTURE_CORPUS, ...extra], repo);

  /** The JSON the refusal shows, exactly as printed. */
  function shownConfig(stderr: string): string {
    const start = stderr.indexOf(HOW);
    const end = stderr.lastIndexOf(' (manifest-parse)');
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    return stderr.slice(start + HOW.length, end);
  }

  test('one invalid manifest: the file, the JSON, the count, exit 2', async () => {
    await write('package.json', manifestJson({}));
    await write('broken/package.json', NOT_JSON);

    const run = await audit();

    expect(run.stderr).toBe(
      'dep-guard: 1 manifest does not parse, so this run cannot pass: broken/package.json (judged side): ' +
        `${NOT_JSON_REASON} 1 of 2 manifests were judged, ${JUDGED_ONLY} ` +
        `${HOW}{ "ignorePaths": ["broken/package.json"] } (manifest-parse)\n`
    );
    expect(run.stdout.split('\n').slice(0, 4)).toEqual([
      'Judged 1 of 2 manifests. NOT judged (1): broken/package.json. This run cannot pass.',
      'The findings below are for the judged manifests only.',
      '',
      'Nothing reported in the judged manifests. This is not a clean result.',
    ]);
    expect(run.stdout).not.toContain('No findings.');
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('two invalid manifests: both paths in one JSON line, exit 2', async () => {
    await write('package.json', manifestJson({}));
    await write('good/package.json', manifestJson({}));
    await write('one/package.json', NOT_JSON);
    await write('two/package.json', BAD_SPECIFIER);

    const run = await audit();

    expect(run.stderr).toBe(
      'dep-guard: 2 manifests do not parse, so this run cannot pass: one/package.json (judged side): ' +
        `${NOT_JSON_REASON} | two/package.json (judged side): ${BAD_SPECIFIER_REASON} ` +
        `2 of 4 manifests were judged, ${JUDGED_ONLY} ` +
        `${HOW}{ "ignorePaths": ["one/package.json", "two/package.json"] } (manifest-parse)\n`
    );
    expect(run.stdout.split('\n')[0]).toBe(
      'Judged 2 of 4 manifests. NOT judged (2): one/package.json, two/package.json. This run cannot pass.'
    );
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('an invalid manifest in a subfolder: its path from the repository root, exit 2, and the JSON shown clears it', async () => {
    await write('package.json', manifestJson({}));
    await write('test/configCases/broken/package.json', BAD_SPECIFIER);

    const run = await audit();

    expect(run.stderr).toBe(
      'dep-guard: 1 manifest does not parse, so this run cannot pass: test/configCases/broken/package.json ' +
        `(judged side): ${BAD_SPECIFIER_REASON} 1 of 2 manifests were judged, ${JUDGED_ONLY} ` +
        `${HOW}{ "ignorePaths": ["test/configCases/broken/package.json"] } (manifest-parse)\n`
    );
    expect(run.exitCode).toBe(2);

    await write('.dep-guard.json', shownConfig(run.stderr));
    const cleared = await audit();
    expect(cleared.stderr).toBe('');
    expect(cleared.exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('an invalid manifest an ignorePaths entry covers: the scan runs as before', async () => {
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['test/fixtures'] }));
    await write('package.json', manifestJson({ 'reeact-definitely-not-real': '1.0.0' }));
    await write('test/fixtures/broken/package.json', NOT_JSON);

    const run = await audit('--format', 'json');

    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.findings.map((finding) => finding.packageName)).toEqual(['reeact-definitely-not-real']);
    expect(run.stderr.split('\n')[0]).toBe(
      'note (manifest-unparsed): test/fixtures/broken/package.json: not parsed; covered by ignorePaths'
    );
    expect(run.stderr).not.toContain('(manifest-parse)');
    expect(run.exitCode).toBe(1);
  }, CLI_TIMEOUT_MS);

  test('--format json: the report of the judged manifests, marked could-not-run, exit 2', async () => {
    await write('package.json', manifestJson(RISKY));
    await write('broken/package.json', NOT_JSON);

    const run = await audit('--format', 'json');

    const result = JSON.parse(run.stdout) as ScanResult;
    expect(result.findings.map((finding) => finding.packageName)).toEqual(['reeact-definitely-not-real']);
    expect(result.exitCode).toBe(2);
    expect(result.run.blockingMatches).toBe(1);
    expect(result.run.couldNotRun?.code).toBe('manifest-parse');
    expect(result.run.couldNotRun?.message).toContain('broken/package.json');
    expect(result.run.manifests).toEqual({
      found: 2,
      judged: 1,
      ignored: 0,
      notJudged: { count: 1, paths: ['broken/package.json'] },
    });
    // The code is the end of the last line, where a wrapper reads it.
    expect(run.stderr.endsWith(`${HOW}{ "ignorePaths": ["broken/package.json"] } (manifest-parse)\n`)).toBe(true);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('--format sarif: nothing on stdout, and stderr gives the counts and where to see the findings', async () => {
    await write('package.json', manifestJson(RISKY));
    await write('broken/package.json', NOT_JSON);

    const run = await audit('--format', 'sarif');

    expect(run.stdout).toBe('');
    expect(run.stderr).toContain(
      'dep-guard: no SARIF was written, because the report would be incomplete. The judged manifests have ' +
        '1 finding(s), 1 of them blocking at fail-on=medium. Rerun with --format text or --format json to see them.\n'
    );
    expect(run.stderr).toContain('broken/package.json');
    expect(run.stderr.endsWith('(manifest-parse)\n')).toBe(true);
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test.each(['text', 'json', 'sarif'])('--format %s: --fail-on critical and failOn none leave exit 2', async (format) => {
    await write('package.json', manifestJson(RISKY));
    await write('broken/package.json', NOT_JSON);

    expect((await audit('--format', format, '--fail-on', 'critical')).exitCode).toBe(2);
    await write('.dep-guard.json', JSON.stringify({ failOn: 'none' }));
    expect((await audit('--format', format)).exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test.each(['text', 'json', 'sarif'])('--format %s: a project that does not parse still writes nothing to stdout', async (format) => {
    await write('package.json', manifestJson(RISKY, { workspaces: ['packages/*'] }));
    await write('packages/a/package.json', NOT_JSON);
    await write('broken/package.json', NOT_JSON);

    const run = await audit('--format', format);

    expect(run.stdout).toBe('');
    expect(run.stderr).toContain('2 manifests do not parse and stop the scan: packages/a/package.json');
    expect(run.stderr).toContain('3 manifests were found and none of them was judged.');
    expect(run.exitCode).toBe(2);
  }, CLI_TIMEOUT_MS);

  test('a path with a leading space, a line feed and a quote: the JSON shown still clears it', async () => {
    await write('package.json', manifestJson({}));
    await write(' odd\n"\u200bdir/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(shownConfig(run.stderr)).toBe('{ "ignorePaths": ["./ odd\\n\\"\\u200bdir/package.json"] }');
    await write('.dep-guard.json', shownConfig(run.stderr));
    expect((await audit()).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('a path with a Unicode line separator: the JSON shown escapes it, and still clears it', async () => {
    await write('package.json', manifestJson({}));
    await write('odd\u2028a\u2029b\u061cc\ufeffdir/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(run.stderr).not.toMatch(/[\u2028\u2029\u061c\ufeff]/);
    expect(shownConfig(run.stderr)).toBe('{ "ignorePaths": ["odd\\u2028a\\u2029b\\u061cc\\ufeffdir/package.json"] }');
    await write('.dep-guard.json', shownConfig(run.stderr));
    expect((await audit()).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  // A path the matcher would read as more than that one file is never
  // offered: the matcher reads an entry with a * in it as a glob.
  test('a broken fix/*/package.json beside fix/a/package.json: no JSON for it, and the entry would hide fix/a', async () => {
    await write('package.json', manifestJson({}));
    await write('fix/a/package.json', manifestJson(RISKY));
    await write('fix/*/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(run.stderr).not.toContain('"ignorePaths": [');
    expect(run.stderr.endsWith(` 2 of 3 manifests were judged, ${JUDGED_ONLY} ${SKIPPED} (manifest-parse)\n`)).toBe(true);
    expect(run.stdout).toContain('fix/a/package.json');

    // Why it is withheld: written by hand, the entry drops fix/a's finding too.
    await write('fix/*/package.json', manifestJson({}));
    const control = await audit('--format', 'json');
    expect(control.exitCode).toBe(1);
    expect(findingsOf(control).some((finding) => finding.includes('fix/a/package.json'))).toBe(true);
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['fix/*/package.json'] }));
    const hidden = await audit('--format', 'json');
    expect(hidden.exitCode).toBe(0);
    expect(findingsOf(hidden)).toEqual([]);
  }, CLI_TIMEOUT_MS);

  test('a broken file under a directory named **: no JSON for it, and the entry would hide the root', async () => {
    await write('package.json', manifestJson(RISKY));
    await write('**/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(run.stderr).not.toContain('"ignorePaths": [');
    expect(run.stderr).toContain(SKIPPED);

    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['**/package.json'] }));
    const hidden = await audit('--format', 'json');
    expect(hidden.exitCode).toBe(0);
    expect(findingsOf(hidden)).toEqual([]);
  }, CLI_TIMEOUT_MS);

  test('beside a * path, only the exact path is offered, with the sentence for the other', async () => {
    await write('package.json', manifestJson({}));
    await write('broken/package.json', NOT_JSON);
    await write('fix/*/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(`${HOW}{ "ignorePaths": ["broken/package.json"] } ${SKIPPED} (manifest-parse)\n`);
  }, CLI_TIMEOUT_MS);

  // A path that cannot be written as an exact entry is not told to use one.
  // The per-file text says "fix or rename the file", as the closing sentence
  // does; every other path is unchanged.
  const NOT_JSON_WHY =
    'not valid JSON; some package managers accept JSON with comments, trailing commas or text after ' +
    'the value, so this file may still install; ';

  test('a path with a * in it is not told to cover it with ignorePaths; an ordinary path beside it is', async () => {
    await write('package.json', manifestJson({}));
    await write('broken/package.json', NOT_JSON);
    await write('fix/*/package.json', NOT_JSON);

    const run = await audit();

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toBe(
      'dep-guard: 2 manifests do not parse, so this run cannot pass: broken/package.json (judged side): ' +
        `${NOT_JSON_REASON} | fix/*/package.json (judged side): ${NOT_JSON_WHY}fix or rename the file. ` +
        `1 of 3 manifests were judged, ${JUDGED_ONLY} ` +
        `${HOW}{ "ignorePaths": ["broken/package.json"] } ${SKIPPED} (manifest-parse)\n`
    );
  }, CLI_TIMEOUT_MS);

  test('a path an entry would match other paths by is not told to cover it with ignorePaths', async () => {
    await write('package.json', manifestJson({}));
    await write('d/package.json/package.json', manifestJson({}));
    await commitAll('base');
    await git('tag', 'base');
    await rm(path.join(repo, 'd'), { recursive: true });
    await write('d/package.json', NOT_JSON);

    const run = await scanWith('--base', 'base');

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toBe(
      'dep-guard: 1 manifest does not parse, so this run cannot pass: d/package.json (judged side): ' +
        `${NOT_JSON_WHY}fix or rename the file. 1 of 2 manifests were judged, ${JUDGED_ONLY} ${SKIPPED} (manifest-parse)\n`
    );
  }, CLI_TIMEOUT_MS);

  test.each([
    ['--base', '--base ref'],
    ['--trust-base', 'trust base'],
  ])('a * path broken on the %s side is told only to fix it on the base branch', async (flag, label) => {
    await write('package.json', manifestJson({}));
    await write('fix/*/package.json', NOT_JSON);
    await commitAll('base');
    await git('tag', 'base');
    await rm(path.join(repo, 'fix'), { recursive: true });
    await commitAll('head');

    const run = await scanWith(flag, 'base');

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(
      `fix/*/package.json (the ${label} "base"): ${NOT_JSON_WHY}fix or rename the file on the base branch. `
    );
    expect(run.stderr).not.toContain('cover it with ignorePaths');
    expect(run.stderr.endsWith(`${SKIPPED} (manifest-parse)\n`)).toBe(true);
  }, CLI_TIMEOUT_MS);

  test('a * path broken on the judged side of a --trust-base run is told only to fix it', async () => {
    await write('package.json', manifestJson({}));
    await commitAll('base');
    await git('tag', 'base');
    await write('README.md', 'head\n');
    await commitAll('head');
    await write('fix/*/package.json', NOT_JSON);

    const run = await scanWith('--trust-base', 'base');

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(`fix/*/package.json (judged side): ${NOT_JSON_WHY}fix or rename the file. `);
    expect(run.stderr).not.toContain('cover it with ignorePaths');
  }, CLI_TIMEOUT_MS);

  test('an ordinary path broken on the trust base keeps the whole advice', async () => {
    await write('package.json', manifestJson({}));
    await write('old/package.json', NOT_JSON);
    await commitAll('base');
    await git('tag', 'base');
    await rm(path.join(repo, 'old'), { recursive: true });
    await commitAll('head');

    const run = await scanWith('--trust-base', 'base');

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(
      `old/package.json (the trust base "base"): ${NOT_JSON_WHY}` +
        'fix the file on the base branch, or cover it with ignorePaths there. '
    );
  }, CLI_TIMEOUT_MS);

  test('every path offered, written back, clears exactly those files and no other finding moves', async () => {
    await write('package.json', manifestJson(RISKY));
    await write('other/package.json', manifestJson(RISKY));
    await write('broken/package.json', manifestJson({}));
    await write('deep/x/package.json', manifestJson({}));
    const before = await audit('--format', 'json');
    expect(before.exitCode).toBe(1);
    expect(findingsOf(before).some((finding) => finding.includes('other/package.json'))).toBe(true);

    await write('broken/package.json', NOT_JSON);
    await write('deep/x/package.json', BAD_SPECIFIER);
    const refused = await audit();
    expect(refused.exitCode).toBe(2);
    expect(JSON.parse(shownConfig(refused.stderr))).toEqual({
      ignorePaths: ['broken/package.json', 'deep/x/package.json'],
    });

    await write('.dep-guard.json', shownConfig(refused.stderr));
    const after = await audit('--format', 'json');
    expect(after.exitCode).toBe(1);
    expect(findingsOf(after)).toEqual(findingsOf(before));
    expect(after.stderr.split('\n').filter((line) => line.includes('(manifest-unparsed)'))).toEqual([
      'note (manifest-unparsed): broken/package.json: not parsed; covered by ignorePaths',
      'note (manifest-unparsed): deep/x/package.json: not parsed; covered by ignorePaths',
    ]);
  }, CLI_TIMEOUT_MS);

  // Where the config is read: the trust base on a run that has one, and the
  // tree being scanned otherwise, --base included (scan.ts, loadConfig).
  test('--base, a judged-side failure: the branch being scanned, not the base branch, clears it', async () => {
    await write('package.json', manifestJson({}));
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['new/package.json'] }));
    await commitAll('base');
    await git('tag', 'base');
    await rm(path.join(repo, '.dep-guard.json'));
    await write('new/package.json', NOT_JSON);

    const run = await scanWith('--base', 'base');

    // The entry on the base branch is not read.
    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(`new/package.json (judged side): ${NOT_JSON_REASON} `);
    expect(run.stderr).toContain(`${HOW}{ "ignorePaths": ["new/package.json"] } (manifest-parse)`);
    await write('.dep-guard.json', shownConfig(run.stderr));
    expect((await scanWith('--base', 'base')).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  test('--base, a base-side failure: the branch being scanned, not the base branch, clears it', async () => {
    await write('package.json', manifestJson({}));
    await write('old/package.json', NOT_JSON);
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['old/package.json'] }));
    await commitAll('base');
    await git('tag', 'base');
    await rm(path.join(repo, '.dep-guard.json'));
    await rm(path.join(repo, 'old'), { recursive: true });

    const run = await scanWith('--base', 'base');

    expect(run.exitCode).toBe(2);
    expect(run.stderr).toContain(
      'old/package.json (the --base ref "base"): not valid JSON; some package managers accept JSON with comments, ' +
        'trailing commas or text after the value, so this file may still install; fix the file on the base branch, ' +
        'or cover it with ignorePaths on the branch being scanned.'
    );
    expect(run.stderr).toContain(`${HOW}{ "ignorePaths": ["old/package.json"] } (manifest-parse)`);
    await write('.dep-guard.json', shownConfig(run.stderr));
    expect((await scanWith('--base', 'base')).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);

  /** untrusted: no config. trusted: the entry for new/package.json. HEAD one commit on; the working tree adds the broken file. */
  async function trustFixture(): Promise<void> {
    await write('package.json', manifestJson({}));
    await commitAll('untrusted');
    await git('tag', 'untrusted');
    await write('.dep-guard.json', JSON.stringify({ ignorePaths: ['new/package.json'] }));
    await commitAll('trusted');
    await git('tag', 'trusted');
    await write('README.md', 'head\n');
    await commitAll('head');
    await write('new/package.json', NOT_JSON);
  }

  for (const withBase of [false, true]) {
    const flags = (ref: string): string[] => [...(withBase ? ['--base', ref] : []), '--trust-base', ref];
    test(`${withBase ? '--base with --trust-base' : '--trust-base'}: the base branch clears it, the branch being scanned does not`, async () => {
      await trustFixture();

      // The working tree holds the entry, and the run does not read it.
      const run = await scanWith(...flags('untrusted'));

      expect(run.exitCode).toBe(2);
      expect(run.stderr).toContain(
        'new/package.json (judged side): not valid JSON; some package managers accept JSON with comments, trailing ' +
          'commas or text after the value, so this file may still install; fix the file, or cover it with ignorePaths ' +
          'on the base branch.'
      );
      expect(run.stderr).toContain(`${HOW_ON_TRUST_BASE('untrusted')}{ "ignorePaths": ["new/package.json"] } (manifest-parse)`);
      const followed = await scanWith(...flags('trusted'));
      expect(followed.stderr).not.toContain('(manifest-parse)');
      expect(followed.exitCode).toBe(0);
    }, CLI_TIMEOUT_MS);
  }

  test('a subdirectory scan: the root .dep-guard.json clears the file, one in the subdirectory does not', async () => {
    await write('package.json', manifestJson({}));
    await write('sub/package.json', manifestJson({}));
    await write('sub/broken/package.json', NOT_JSON);

    const run = await scanWith('sub');

    expect(run.exitCode).toBe(2);
    expect(shownConfig(run.stderr)).toBe('{ "ignorePaths": ["sub/broken/package.json"] }');
    await write('sub/.dep-guard.json', shownConfig(run.stderr));
    expect((await scanWith('sub')).exitCode).toBe(2);
    await write('.dep-guard.json', shownConfig(run.stderr));
    expect((await scanWith('sub')).exitCode).toBe(0);
  }, CLI_TIMEOUT_MS);
});
