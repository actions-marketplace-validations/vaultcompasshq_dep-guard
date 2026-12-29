import { afterEach, describe, expect, it } from '@jest/globals';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { BANNED_HASHES, hashToken, scanFile } from '../check-public-hygiene.mjs';

const GUARD_SOURCE_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), '../check-public-hygiene.mjs');
const GUARD_SOURCE = readFileSync(GUARD_SOURCE_PATH, 'utf8');

const tempDirs = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop(), { recursive: true, force: true });
  }
});

// A made-up token that is not, and has never been, a real product codename.
// Its hash is added to a TEST-ONLY copy of the blocklist -- the shipped
// BANNED_HASHES in the real script is never touched, and no real banned
// plaintext is ever written anywhere in this file.
const MADE_UP_TOKEN = 'zzz-fixture-codename-not-real';
const MADE_UP_TOKEN_HASH = hashToken(MADE_UP_TOKEN);

// A second made-up, single-word token (no hyphens) for the snake_case /
// SCREAMING_SNAKE / camelCase splitting tests -- those exercise extraction
// of one embedded word out of a compound identifier, which needs a banned
// token that is itself a single word rather than an already-hyphenated
// compound.
const SINGLE_WORD_TOKEN = 'zzzcodenamefixturenotreal';
const SINGLE_WORD_TOKEN_HASH = hashToken(SINGLE_WORD_TOKEN);

// A made-up two-word name and a made-up three-word one, each blocked by one
// entry: its words joined with nothing.
const MADE_UP_PAIR_HASH = hashToken('zzzfixqqqname');
const MADE_UP_TRIPLE_HASH = hashToken('zzzoneqqqtwovvvthree');

// Built from parts (never a contiguous literal in this source file) so the
// guard does not flag this very test file when it scans the repository.
const FIXTURE_INTERNAL_PATH = ['/Users/someone', 'Projects/some-app/notes'].join('/');
const FIXTURE_MACHINE_PATH = ['', 'Users', 'someone', 'work', 'app'].join('/');

// Builds a throwaway git repo under the OS temp dir (never inside this
// repository) containing a copy of the real guard script -- patched with
// three extra test-only banned hashes -- plus whatever fixture files the test
// supplies. Running the copy proves the actual CLI mechanism (git ls-files,
// the allowlist, exit codes) rather than only the pure functions it is
// built from.
function buildFixtureRepo(files) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'dep-guard-hygiene-'));
  tempDirs.push(dir);

  execFileSync('git', ['init', '--quiet'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });

  const patchedSource = GUARD_SOURCE.replace(
    'const BANNED_HASHES = new Set([',
    `const BANNED_HASHES = new Set([\n  '${MADE_UP_TOKEN_HASH}',\n  '${MADE_UP_PAIR_HASH}',\n  '${MADE_UP_TRIPLE_HASH}',`
  );
  mkdirSync(path.join(dir, 'scripts'), { recursive: true });
  writeFileSync(path.join(dir, 'scripts', 'check-public-hygiene.mjs'), patchedSource);

  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }

  execFileSync('git', ['add', '-A'], { cwd: dir });

  return dir;
}

function runGuard(dir, args = [], env = process.env) {
  return spawnSync(process.execPath, [path.join(dir, 'scripts', 'check-public-hygiene.mjs'), ...args], {
    cwd: dir,
    encoding: 'utf8',
    env,
  });
}

// A commit in the fixture, made without this machine's git configuration or
// hooks.
function commit(dir, message, name = 'A Person', committer = name) {
  execFileSync(
    'git',
    [
      '-c',
      `user.name=${name}`,
      '-c',
      'user.email=person@example.com',
      'commit',
      '--quiet',
      '--allow-empty',
      '-m',
      message,
    ],
    {
      cwd: dir,
      env: {
        ...process.env,
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_CONFIG_SYSTEM: '/dev/null',
        GIT_COMMITTER_NAME: committer,
      },
    }
  );
}

describe('check-public-hygiene (temp-directory fixtures)', () => {
  it('fails when a tracked file contains a token whose hash is blocklisted', () => {
    const dir = buildFixtureRepo({
      'notes.md': `Some notes that mention ${MADE_UP_TOKEN} in passing.\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/notes\.md:1: blocked token \(hash match\)/);
  });

  it('fails when a tracked file contains an em dash', () => {
    const emDash = String.fromCodePoint(0x2014);
    const dir = buildFixtureRepo({
      'prose.md': `This sentence has an em dash ${emDash} in it.\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/prose\.md:1: em\/en dash \(non-ASCII\) in tracked file/);
  });

  it('fails when a tracked file contains an internal home-directory projects path', () => {
    // Split across two literals so this test file's own source never
    // contains the contiguous path shape the guard looks for -- otherwise
    // the guard would flag this very test when scanning the repository.
    const home = '/Users/testuser';
    const rest = 'Projects/widget-app/dist/index.js';
    const dir = buildFixtureRepo({
      'log.txt': `built from ${home}/${rest}\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/log\.txt:1: internal workspace path/);
  });

  // The leading slash is the ONLY thing held apart from the path literals
  // below, and only so this test file does not itself carry the shapes the
  // guard looks for. Everything after it is written out whole, the way a
  // leaked path really appears, so the fixture content is a genuine
  // contiguous path rather than a decomposition that mirrors the pattern.
  const S = '/';

  it('fails when a tracked file contains a temporary-directory path', () => {
    // The shape a scratch repository, a captured fixture or an agent
    // scratchpad actually leaves behind. It has no "projects" segment, so
    // the internal workspace pattern does not match it.
    const dir = buildFixtureRepo({
      'capture.sh': `INSTALL=${S}private/tmp/claude-502/session-id/probe/bin/tool\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/capture\.sh:1: machine-specific absolute path/);
  });

  it('fails on a real per-user temporary directory path', () => {
    const dir = buildFixtureRepo({
      'log.txt': `wrote ${S}var/folders/ab/cd/T/out\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/log\.txt:1: machine-specific absolute path/);
  });

  it('passes on a URL whose path happens to start with a root directory name', () => {
    // https://example.com/home/docs/page is not a filesystem path, and a
    // guard that fires on one trains everybody to allowlist.
    const dir = buildFixtureRepo({
      'links.md': `See https:${S}${S}example.com/home/docs/page for the guide.\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(0);
    expect(result.stderr).toBe('');
  });

  it('passes on prose naming a root directory with one segment under it', () => {
    const dir = buildFixtureRepo({
      'notes.md': `Scratch work goes under ${S}private/tmp on this platform.\n`,
    });

    const result = runGuard(dir);

    expect(result.status).toBe(0);
  });

  it('passes silently on a clean tree', () => {
    const dir = buildFixtureRepo({
      'readme.txt': 'A perfectly ordinary sentence with nothing to flag.\n',
    });

    const result = runGuard(dir);

    expect(result.status).toBe(0);
    expect(result.stderr).toBe('');
    expect(result.stdout).toMatch(/no blocked tokens, machine paths, or non-ASCII dashes/);
  });

  it('flags a two-word or three-word name however it is spaced or cased, from one entry', () => {
    const dir = buildFixtureRepo({
      'spaced.md': 'the Zzzfix Qqqname repository\n',
      'camel.md': 'const zzzfixQqqname = 1;\n',
      'joined.md': 'see zzzfixqqqname\n',
      'snake.md': 'ZZZFIX_QQQNAME=1\n',
      'hyphen.md': 'clone zzzfix-qqqname first\n',
      'triple.md': 'the Zzzone Qqqtwo-vvvthree service\n',
      'brand.md': 'the ZzzFix QqqName repository\n',
      'brandhyphen.md': 'clone ZzzFix-QqqName first\n',
      'buried.md': 'const theZzzfixQqqnameClient = 1;\n',
      'apart.md': 'zzzfix and then qqqname\n',
      'fused.md': 'see zzzfixqqqname2\n',
      'lines.md': 'the Zzzfix\nQqqname repository\n',
    });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    const flagged = result.stderr
      .split('\n')
      .filter((line) => line.startsWith('x '))
      .sort();
    expect(flagged).toEqual(
      ['brand', 'brandhyphen', 'buried', 'camel', 'hyphen', 'joined', 'snake', 'spaced', 'triple'].map(
        (name) => `x ${name}.md:1: blocked token (hash match)`
      )
    );
  });

  it('checks a tracked file under node_modules like any other', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const vendored = path.join(dir, 'node_modules', 'pkg');
    mkdirSync(vendored, { recursive: true });
    writeFileSync(path.join(vendored, 'readme.md'), `mentions ${MADE_UP_TOKEN} here\n`);
    // Forced: a machine's own ignore rules may name node_modules.
    execFileSync('git', ['add', '-f', 'node_modules/pkg/readme.md'], { cwd: dir });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x node_modules\/pkg\/readme\.md:1: blocked token \(hash match\)$/m);
  });

  it('reads a tracked symbolic link as its target path', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    symlinkSync(`../${MADE_UP_TOKEN}/notes`, path.join(dir, 'link'));
    execFileSync('git', ['add', '-A'], { cwd: dir });

    const result = runGuard(dir);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x link:1: blocked token \(hash match\)$/m);
  });

  it('exits 2 when a tracked file cannot be read, and still checks its name', () => {
    const dir = buildFixtureRepo({
      'clean.md': 'plain ascii text\n',
      [`${MADE_UP_TOKEN}.md`]: 'plain\n',
      'gone.md': 'plain\n',
    });
    unlinkSync(path.join(dir, `${MADE_UP_TOKEN}.md`));
    unlinkSync(path.join(dir, 'gone.md'));

    const result = runGuard(dir);

    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/could not read 2 tracked file\(s\), so they were not checked: .*gone\.md/);
    expect(result.stderr).toMatch(/blocked token in file path/);
  });
});

describe('check-public-hygiene --commits and --text', () => {
  it('--commits flags a blocked token in a commit message and passes a clean range', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'first: plain words');
    commit(dir, `second: plain subject\n\nbody that names ${MADE_UP_TOKEN} once`);

    const flagged = runGuard(dir, ['--commits', 'HEAD']);
    expect(flagged.status).toBe(1);
    // Line 1 is the author, line 2 the committer, the subject is line 3.
    expect(flagged.stderr).toMatch(/^x commit [0-9a-f]{12}:5: blocked token \(hash match\)$/m);
    expect(flagged.stderr.match(/^x /gm)).toHaveLength(1);

    const clean = runGuard(dir, ['--commits', 'HEAD~1']);
    expect(clean.stderr).toBe('');
    expect(clean.status).toBe(0);
    expect(clean.stdout).toMatch(/in 1 commit\(s\) and 0 text file\(s\)/);
  });

  it('--commits reads the author and committer, and holds a message to the dash and path rules', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'plain words', 'Zzzfix Qqqname');
    commit(dir, `a dash ${String.fromCodePoint(0x2014)} here`);
    commit(dir, `ran in ${FIXTURE_MACHINE_PATH}`);

    const result = runGuard(dir, ['--commits', 'HEAD']);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:1: blocked token/m);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:2: blocked token/m);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:3: em\/en dash/m);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:3: machine-specific absolute path/m);
  });

  it('--commits reads a committer who is not the author', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'plain words', 'A Person', 'Zzzfix Qqqname');

    const result = runGuard(dir, ['--commits', 'HEAD']);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:2: blocked token/m);
    expect(result.stderr.match(/^x /gm)).toHaveLength(1);
  });

  it('--text holds a file to the dash and machine path rules', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const body = path.join(dir, 'body.md');
    writeFileSync(body, `a dash ${String.fromCodePoint(0x2014)} here\nran in ${FIXTURE_MACHINE_PATH}\n`);

    const result = runGuard(dir, ['--text', body]);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x text body\.md:1: em\/en dash/m);
    expect(result.stderr).toMatch(/^x text body\.md:2: machine-specific absolute path/m);
  });

  it('--commits reads the whole of a message that holds a record separator byte', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, `plain subject\n\nbefore ${String.fromCharCode(0x1e)} after ${MADE_UP_TOKEN} here`);

    const result = runGuard(dir, ['--commits', 'HEAD']);

    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/^x commit [0-9a-f]{12}:5: blocked token/m);
  });

  it('--text reads a file that is not tracked, such as a pull request body', () => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const body = path.join(dir, 'body.md');
    writeFileSync(body, `A title\n\nMerged after the ${MADE_UP_TOKEN} review.\n`);
    const flagged = runGuard(dir, ['--text', body]);
    expect(flagged.status).toBe(1);
    expect(flagged.stderr).toMatch(/^x text body\.md:3: blocked token/m);

    writeFileSync(body, 'A title\n\nPlain words.\n');
    const clean = runGuard(dir, ['--text', body]);
    expect(clean.stderr).toBe('');
    expect(clean.status).toBe(0);
    expect(clean.stdout).toMatch(/in 0 commit\(s\) and 1 text file\(s\)/);
  });

  it.each([
    ['a range that does not resolve', ['--commits', 'no-such-ref'], /could not read what was named/],
    ['a text file that does not exist', ['--text', 'no-such-file'], /could not read what was named/],
    ['a range with no commits in it', ['--commits', 'HEAD..HEAD'], /names no commits, so nothing was checked/],
    ['--commits with no value', ['--commits'], /^usage: /],
    ['--text with no value', ['--text'], /^usage: /],
    ['an empty value', ['--commits', ''], /^usage: /],
    ['a value git would take as an option', ['--commits', '-1'], /^usage: /],
    ['a flag where a file name belongs', ['--text', '--commits'], /^usage: /],
    ['an unknown argument', ['--unknown', 'x'], /^usage: /],
  ])('exits 2, not 0, on %s', (_name, args, message) => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'plain words');

    const result = runGuard(dir, args);

    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(message);
  });

  it.each([
    ['the wrong number of fields', `${'a'.repeat(40)}\\0two\\0three\\0`],
    ['four fields that do not start with a commit id', 'one\\0two\\0three\\0four\\0'],
  ])('exits 2 on a log with %s', (_name, output) => {
    const dir = buildFixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const bin = path.join(dir, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nprintf '${output}'\n`, { mode: 0o755 });

    const result = runGuard(dir, ['--commits', 'HEAD'], { ...process.env, PATH: bin });

    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/did not come back as four fields a commit/);
  });
});

describe('scanFile (unit)', () => {
  it.each([
    '3ec900badc79b9f25cd59ea8ff598a059b0a420af487d5885996483dee900d1e',
    '59635f0011d5a29e42b33c85636dbc3731ae7a677061f467d2027072f5cdf048',
    '6447b51bcdc9771e8a0e85712368324e9b84883fe4e5f94f0dda70b6f6fb4357',
    'd48252d877fa16da1a1147f81e45b653dcf9d00f72490770e4cbe63739f65ae9',
    'ed7a79f651d7def2eb4df8655189f46f542fae1a10011b746cb15e2b27d3fbea',
    '96fc40cc1841bb72e90ac5b0c66ec66c2233984d1984d631ab0405a7749b5d8a',
  ])('ships the blocklist entry %s', (hash) => {
    expect(BANNED_HASHES.has(hash)).toBe(true);
  });

  it('flags a token whose hash is in the injected blocklist', () => {
    const bannedHashes = new Set([MADE_UP_TOKEN_HASH]);
    const findings = scanFile('fixture.md', `contains ${MADE_UP_TOKEN} here`, {
      allowlisted: false,
      bannedHashes,
    });
    expect(findings).toEqual(['fixture.md:1: blocked token (hash match)']);
  });

  it('does not flag an unrelated token against the injected blocklist', () => {
    const bannedHashes = new Set([MADE_UP_TOKEN_HASH]);
    const findings = scanFile('fixture.md', 'nothing interesting here', {
      allowlisted: false,
      bannedHashes,
    });
    expect(findings).toEqual([]);
  });

  it('flags an internal home-directory projects path even without Desktop in it', () => {
    const findings = scanFile('fixture.md', `${FIXTURE_INTERNAL_PATH}\n`, {
      allowlisted: false,
      bannedHashes: new Set(),
    });
    expect(findings).toEqual(['fixture.md:1: internal workspace path']);
  });

  // As above: only the leading slash is held apart, so each path below is
  // otherwise a whole literal.
  const S = '/';

  it.each([
    ['a macOS temporary directory', `${S}private/tmp/agent-scratch/probe/hook`],
    ['a macOS per-user temporary directory', `${S}var/folders/ab/cd/T/out`],
    ['a Linux home directory', `${S}home/runner/work/repo/dist/index.js`],
    ['a macOS home directory with no projects segment', `${S}Users/someone/Desktop/notes.txt`],
  ])('flags an absolute path under %s', (_name, leaked) => {
    const findings = scanFile('fixture.md', `built at ${leaked}\n`, {
      allowlisted: false,
      bannedHashes: new Set(),
    });
    expect(findings).toEqual(['fixture.md:1: machine-specific absolute path']);
  });

  it.each([
    ['a macOS temporary directory', `${S}private/tmp`],
    ['a per-user temporary directory', `${S}var/folders`],
    ['a macOS home directory', `${S}Users/someone`],
    ['a Linux home directory', `${S}home/runner`],
  ])('does not flag %s named in prose, with one segment under the root', (_name, root) => {
    // This repository's own prose names these when it explains the rule.
    // Every root takes the same two-segment requirement, so none of them is
    // stricter than the sentence describing it.
    expect(
      scanFile('fixture.md', `work goes under ${root} on this platform\n`, {
        allowlisted: false,
        bannedHashes: new Set(),
      })
    ).toEqual([]);
  });

  it.each([
    ['a URL path', `https:${S}${S}example.com/home/docs/page`],
    ['a URL under a temporary-looking path', `https:${S}${S}cdn.example.com/private/tmp/a/b`],
    ['a URL with a port', `https:${S}${S}example.com:8443/home/docs/page`],
  ])('does not flag %s, which is not a filesystem path', (_name, url) => {
    expect(
      scanFile('fixture.md', `see ${url} for details\n`, {
        allowlisted: false,
        bannedHashes: new Set(),
      })
    ).toEqual([]);
  });

  it.each([
    ['an opening square bracket', `cwd=[${S}home/runner/work/repo]`],
    ['an opening parenthesis', `(${S}private/tmp/agent-scratch/probe)`],
    ['a colon', `host:${S}Users/someone/Desktop/notes.txt`],
  ])('flags a machine path that comes straight after %s', (_name, leaked) => {
    expect(
      scanFile('fixture.md', `built at ${leaked}\n`, { allowlisted: false, bannedHashes: new Set() })
    ).toEqual(['fixture.md:1: machine-specific absolute path']);
  });

  it.each([
    ['on its own', `file:${S}${S}${S}Users/someone/work/app/index.mjs`],
    ['in a stack trace', `at run (file:${S}${S}${S}home/runner/work/repo/dist/cli.js:12:7)`],
  ])('flags a machine path written as a file URL %s', (_name, leaked) => {
    expect(
      scanFile('fixture.md', `${leaked}\n`, { allowlisted: false, bannedHashes: new Set() })
    ).toEqual(['fixture.md:1: machine-specific absolute path']);
  });

  it.each([
    ['a passwd line', `alice:x:1000:1000:Alice:${S}home/alice:/bin/bash`],
    ['a search path list', `PATH=${S}private/tmp:/usr/local/bin`],
    ['a Markdown link', `[${S}private/tmp](/docs/scratch)`],
    ['a parenthesis', `(${S}home/runner)/or/elsewhere`],
  ])('does not count what follows the end of a one-segment path in %s', (_name, text) => {
    // A colon or a closing bracket ends the first segment, so the next
    // path along is not read as a second one.
    expect(
      scanFile('fixture.md', `${text}\n`, { allowlisted: false, bannedHashes: new Set() })
    ).toEqual([]);
  });

  it('reports one finding for a line, however many of its tokens match', () => {
    const findings = scanFile('fixture.md', `${MADE_UP_TOKEN} and ${SINGLE_WORD_TOKEN}\n${MADE_UP_TOKEN}\n`, {
      allowlisted: false,
      bannedHashes: new Set([MADE_UP_TOKEN_HASH, SINGLE_WORD_TOKEN_HASH]),
    });
    expect(findings).toEqual([
      'fixture.md:1: blocked token (hash match)',
      'fixture.md:2: blocked token (hash match)',
    ]);
  });

  it('reports the line the path is on, not the line before it', () => {
    // The rule fires on what precedes the path, and consuming that
    // character would put a path at the start of a line on the previous
    // one.
    const text = `first line\n${S}private/tmp/scratch/probe/out\n`;
    expect(scanFile('fixture.md', text, { allowlisted: false, bannedHashes: new Set() })).toEqual([
      'fixture.md:2: machine-specific absolute path',
    ]);
  });

  it('reports a home-directory projects path once, under its own more specific name', () => {
    // Both patterns match it. Two findings about one path would read as two
    // problems.
    const findings = scanFile('fixture.md', `${FIXTURE_INTERNAL_PATH}\n`, {
      allowlisted: false,
      bannedHashes: new Set(),
    });
    expect(findings).toEqual(['fixture.md:1: internal workspace path']);
  });

  it('skips only the path rules for allowlisted files: the dash rule and the token scan still apply', () => {
    const emDash = String.fromCodePoint(0x2014);
    const text = `${MADE_UP_TOKEN} and ${FIXTURE_INTERNAL_PATH} and an ${emDash} dash`;
    const findings = scanFile('CONTRIBUTING.md', text, {
      allowlisted: true,
      bannedHashes: new Set([MADE_UP_TOKEN_HASH]),
    });
    // No internal-path finding (the allowlist exists so CONTRIBUTING.md can
    // show example paths), but the blocked token is still reported.
    expect(findings).toEqual([
      'CONTRIBUTING.md:1: em/en dash (non-ASCII) in tracked file',
      'CONTRIBUTING.md:1: blocked token (hash match)',
    ]);
  });

  it('flags a blocked token in the body of an allowlisted file', () => {
    const findings = scanFile('CONTRIBUTING.md', `Prose.\nA line naming ${MADE_UP_TOKEN} here.\n`, {
      allowlisted: true,
      bannedHashes: new Set([MADE_UP_TOKEN_HASH]),
    });
    expect(findings).toEqual(['CONTRIBUTING.md:2: blocked token (hash match)']);
  });

  it('reports the correct line number for a finding past line 1', () => {
    const emDash = String.fromCodePoint(0x2014);
    const text = `line one\nline two\nline three has an ${emDash} dash\n`;
    const findings = scanFile('fixture.md', text, { allowlisted: false, bannedHashes: new Set() });
    expect(findings).toEqual(['fixture.md:3: em/en dash (non-ASCII) in tracked file']);
  });

  it('flags a banned token that appears only in the file path, not the contents', () => {
    // "fixtures/<codename>/notes.md" -- the token sits between two path
    // separators, so it is isolated exactly the way it would be as a
    // hyphenated token in file content.
    const rel = `fixtures/${MADE_UP_TOKEN}/notes.md`;
    const findings = scanFile(rel, 'Nothing sensitive in the body.\n', {
      allowlisted: false,
      bannedHashes: new Set([MADE_UP_TOKEN_HASH]),
    });
    expect(findings).toEqual([`${rel}: blocked token in file path (hash match)`]);
  });

  it('flags a banned token embedded in a hyphenated path segment', () => {
    // "docs/<codename>-migration.md" -- the token is a hyphenated part of
    // a longer segment.
    const rel = `docs/${SINGLE_WORD_TOKEN}-migration.md`;
    const findings = scanFile(rel, 'Nothing sensitive in the body.\n', {
      allowlisted: false,
      bannedHashes: new Set([SINGLE_WORD_TOKEN_HASH]),
    });
    expect(findings).toEqual([`${rel}: blocked token in file path (hash match)`]);
  });

  it('scans both the path and the body of an allowlisted file for blocked tokens', () => {
    const rel = `docs/${SINGLE_WORD_TOKEN}-migration.md`;
    const findings = scanFile(rel, `Body mentions ${MADE_UP_TOKEN} too.\n`, {
      allowlisted: true,
      bannedHashes: new Set([SINGLE_WORD_TOKEN_HASH, MADE_UP_TOKEN_HASH]),
    });
    expect(findings).toEqual([
      `${rel}: blocked token in file path (hash match)`,
      `${rel}:1: blocked token (hash match)`,
    ]);
  });

  it('catches a banned token embedded in a snake_case identifier', () => {
    const findings = scanFile('fixture.js', `const value = "my_${SINGLE_WORD_TOKEN}_thing";\n`, {
      allowlisted: false,
      bannedHashes: new Set([SINGLE_WORD_TOKEN_HASH]),
    });
    expect(findings).toEqual(['fixture.js:1: blocked token (hash match)']);
  });

  it('catches a banned token embedded in a SCREAMING_SNAKE_CASE env var', () => {
    const envVar = `${SINGLE_WORD_TOKEN.toUpperCase()}_API_KEY`;
    const findings = scanFile('fixture.env', `${envVar}=secret\n`, {
      allowlisted: false,
      bannedHashes: new Set([SINGLE_WORD_TOKEN_HASH]),
    });
    expect(findings).toEqual(['fixture.env:1: blocked token (hash match)']);
  });

  it('catches a banned token embedded in a camelCase identifier', () => {
    const capitalized = SINGLE_WORD_TOKEN[0].toUpperCase() + SINGLE_WORD_TOKEN.slice(1);
    const findings = scanFile('fixture.js', `const the${capitalized}App = init();\n`, {
      allowlisted: false,
      bannedHashes: new Set([SINGLE_WORD_TOKEN_HASH]),
    });
    expect(findings).toEqual(['fixture.js:1: blocked token (hash match)']);
  });

  it('still yields the whole hyphenated compound alongside its individual words', () => {
    const compound = `some-${SINGLE_WORD_TOKEN}-thing`;
    const compoundHash = hashToken(compound);
    const findings = scanFile('fixture.md', `${compound}\n`, {
      allowlisted: false,
      bannedHashes: new Set([compoundHash]),
    });
    expect(findings).toEqual(['fixture.md:1: blocked token (hash match)']);
  });
});
