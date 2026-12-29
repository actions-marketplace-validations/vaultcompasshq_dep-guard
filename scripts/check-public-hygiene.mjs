#!/usr/bin/env node
// Public-repo hygiene guard: fail if tracked files contain tokens whose
// SHA-256 (lowercased) matches the blocklist below, an absolute path rooted
// in a per-machine directory, or a non-ASCII em/en dash. Plaintext product
// codenames are never stored in this repo -- only hashes. To add an entry
// locally, hash the lowercased token with SHA-256 and paste the digest into
// BANNED_HASHES. See CONTRIBUTING.md, public repository hygiene section.
//
//   node scripts/check-public-hygiene.mjs                    tracked files
//   node scripts/check-public-hygiene.mjs --commits <range>  commit messages,
//                                                            authors, committers
//   node scripts/check-public-hygiene.mjs --text <file>      any text file, such
//                                                            as a pull request
//                                                            title and body
//
// A commit message and a pull request description are as public as a file,
// and neither is a tracked file. Exit 0 clean, 1 on a finding, 2 when the
// arguments, the range or the file cannot be read, or the range names no
// commits.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

// SHA-256(lowercase token) -- no plaintext codenames in the repository.
// The hashes travel between repositories without any of them ever writing
// down the plaintext they stand for.
//
// The undated entries are the UNION across the family (dep-guard,
// vault-guard, intent-guard, conductor), reconciled 2026-08-18. Before that
// the lists had silently diverged, so a name guarded in one public
// repository was unguarded in another, which is the same as unguarded. A
// blocklist that differs per repository protects the intersection and
// advertises the difference, so a new entry belongs in every repository.
// The six dated 2026-12-25 below were carried from a sibling repository's
// list; the other family repositories receive them in their own changes, so
// the lists may differ until those land.
export const BANNED_HASHES = new Set([
  'bcbff8a223bdb66059e43ae951a28ed12598c9e782fb65c58dabcd347f65cabe',
  'ec4e8dbcdbe500197bb27e769cee7864c0a4b4876a604998a23c80bbcc979d4c',
  '8bb4b7a9e837acadf49af332f3211a29f98e2239aa985825f1fe62cdf780c068',
  'cd800cbc9cd106b8f8646762b9ba7c530812555958e019b97c0a9878b005c52f',
  '9f9f3ba21e38f52a4a40f521490c33c4a2da799b5235c53374ad159ea8d0000b',
  'd52aa800a6d18843a0369b60f374fefb59b2cb91318b83c040f9e9d561ee96c4',
  'e44dbe116f27c5aef9c3386906b82f94f8b557a48c4b036a248f3ba75ddaece1',
  '57cd823001a8558b03746dd1dac01fe13b4fc442728bed4b5840703a755b810e',
  '59f5eae64585bb2483b57c4618b144e92011ba0656565003a42db23f029f8bd5',
  'c227174107761c30f27338905527dc53032ac5daf6d225ce9561ba4110344d7d',
  'd792a2b651ecea40434f60efb0435efcef8eb60aaefaa85f0660e718d074de76',
  '7f5f6e890b491a749b2a764e033c6b8d19fc0a0022697d391438dd11af101b95',
  'c3b53b09f7f132caa42bd4ddb8acd99972439acb571e9322fe9607135197154b',
  // Added 2026-12-25, each as its words joined with nothing (see wordRuns).
  '3ec900badc79b9f25cd59ea8ff598a059b0a420af487d5885996483dee900d1e',
  '59635f0011d5a29e42b33c85636dbc3731ae7a677061f467d2027072f5cdf048',
  '6447b51bcdc9771e8a0e85712368324e9b84883fe4e5f94f0dda70b6f6fb4357',
  'd48252d877fa16da1a1147f81e45b653dcf9d00f72490770e4cbe63739f65ae9',
  'ed7a79f651d7def2eb4df8655189f46f542fae1a10011b746cb15e2b27d3fbea',
  '96fc40cc1841bb72e90ac5b0c66ec66c2233984d1984d631ab0405a7749b5d8a',
]);

// Files exempt from the PATH checks only (internal workspace path, machine
// path): CONTRIBUTING.md and this script have to show example paths. The
// exemption never covers the blocked-token scan or the dash rule, which run
// on every tracked file: an allowlist that exempted the token scan would let
// exactly the file people paste notes into carry the names this guard exists
// to keep out.
const ALLOWLIST = new Set(['CONTRIBUTING.md', 'scripts/check-public-hygiene.mjs']);

// Internal home-directory path shape: any absolute /Users/<name>/... path
// that runs through a directory named "projects" (any case, any depth),
// rather than one fixed machine layout.
const INTERNAL_PATH = /\/Users\/[^/\s]+\/(?:[^/\s]+\/)*[Pp]rojects\/[^/\s]+/;

// The broader shape: any absolute path rooted somewhere per-machine. The
// pattern above requires a "projects" segment, so it does not match a path
// under a temporary directory, and a temporary directory is exactly where
// scratch repositories, captured fixtures and agent working directories
// live.
//
// Built from source strings rather than a literal so this file does not
// contain the shapes it looks for. Segments stop at quotes as well as at
// whitespace, so a path inside a quoted string ends where the string does.
//
// TWO OR MORE segments under the root are required, and the same rule
// applies to all four roots, so prose that only names a root such as
// /private/tmp is not a finding.
//
// The lookbehind is what keeps an ordinary URL path out of it:
// https://example.com/home/... has a path that starts with a root directory
// name, and it is not a filesystem path. Only a start of input, whitespace,
// an equals sign, a quote, an opening "[" or "(", or a colon may precede the
// leading slash, and the slash that begins a URL's path follows a host name
// or a port. A home-style path after "=", ":", "(" or "[" further inside a
// URL (a query value, say) IS flagged; reword it. The one other way in is a
// file URL with an empty host, as Node prints in ES module stack traces:
// there the slash follows "file://". It is a LOOKBEHIND rather than a
// consumed character on purpose: consuming a preceding newline would report
// a path at the start of a line as being on the line above it.
//
// The first segment also stops at a colon, "]" or ")". Each of those ends a
// path in the places that put a "[", "(" or colon before one: without that,
// a passwd line (a home directory, a colon, then the shell's path) and a
// Markdown link whose text is a path would each read as two segments. The
// cost: a directory or user name that contains one of those three
// characters, as the first segment under the root, is not matched.
const MACHINE_ROOTS = ['/Users', '/home', '/var/folders', '/private'];
const MACHINE_PATH = new RegExp(
  '(?:(?<![^\\s=\'"`[(:])|(?<=\\bfile://))' +
    `(?:${MACHINE_ROOTS.join('|')})` +
    '/[^/\\s\'"`:)\\]]+' +
    '/[^\\s\'"`]+'
);

// Em dash (code point 0x2014) and en dash (code point 0x2013), built from
// code points rather than typed as literal characters so this file itself
// never contains one -- the guard should not need an exemption from its own
// rule. This repo's prose and commit messages are plain ASCII; either
// character is the most common way a non-ASCII dash slips in from a pasted
// or generated sentence.
const DASH = new RegExp(`[${String.fromCodePoint(0x2014)}${String.fromCodePoint(0x2013)}]`);

const TOKEN = /\b[a-z][a-z0-9]*(?:-[a-z0-9]+)*\b/gi;

export function hashToken(token) {
  return createHash('sha256').update(token.toLowerCase()).digest('hex');
}

function lineNumberAt(text, index) {
  return text.slice(0, index).split('\n').length;
}

// "_" is a word character to JavaScript's \b, so \b never fires inside a
// run like "my_codename_thing" or "CODENAME_API_KEY" -- the whole
// underscore-joined run is invisible to \b-based extraction, which is
// exactly the shape a codename most plausibly takes in source (an
// identifier or an env var). camelCase compounds ("theCodenameApp") have no
// non-word separator between humps at all, so they have the same problem.
// Insert a real breaking space at every underscore and every
// lower-to-upper camelCase hump before handing the text to the token
// regex, so each embedded word becomes its own \b-delimited token.
function splitCompoundWords(text) {
  return text.replace(/_/g, ' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2');
}

// A name written as two or three words ("Made Up") has no single token to
// hash. Each run of two or three neighbouring words is a candidate too,
// joined with nothing, so one entry for "madeup" finds "Made Up", "made-up",
// "made_up", "madeUp", "MadeUp" and "madeup". Words are what is left after
// every character that is not a letter or a digit is taken as a gap, and
// the runs are taken twice: over the text as written, and over a copy split
// at underscores and camelCase humps. The first finds a name whose words
// have capitals inside them ("MaDe Up"), the second one buried in a longer
// identifier ("theMadeUpClient").
//
// NOT found: a name split across two lines (the scan is line by line), a
// name of four or more words, one whose words are joined by an escape
// ("Made%20Up", a backslash-n in a string), and one with other letters or
// digits fused to it ("MadeUp2").
function wordRuns(text) {
  const runs = [];
  const split = splitCompoundWords(text);
  for (const source of split === text ? [text] : [text, split]) {
    const words = source.split(/[^A-Za-z0-9]+/).filter(Boolean);
    for (let i = 0; i + 1 < words.length; i++) {
      runs.push(`${words[i]}${words[i + 1]}`);
      if (i + 2 < words.length) {
        runs.push(`${words[i]}${words[i + 1]}${words[i + 2]}`);
      }
    }
  }
  return runs;
}

// Extracts every candidate token from a string: the hyphenated
// \b-delimited tokens (so "some-codename-thing" yields the whole hyphenated
// compound), the same extraction re-run over a snake_case/camelCase-split
// copy of the text (so "my_codename_thing", "CODENAME_API_KEY", and
// "theCodenameApp" each yield "codename" among their tokens), each
// individual word of any hyphenated token (so "some-codename-thing" also
// yields "codename" on its own), and each run of two or three neighbouring
// words.
function extractTokens(text) {
  const tokens = new Set();

  for (const match of text.matchAll(TOKEN)) {
    tokens.add(match[0]);
  }
  for (const match of splitCompoundWords(text).matchAll(TOKEN)) {
    tokens.add(match[0]);
  }
  for (const token of [...tokens]) {
    if (token.includes('-')) {
      for (const part of token.split('-')) {
        tokens.add(part);
      }
    }
  }
  for (const run of wordRuns(text)) {
    tokens.add(run);
  }

  return tokens;
}

// bannedHashes is injectable (default: the real, shipped blocklist) so
// tests can prove the hash-matching mechanism itself with a made-up token
// and a test-only hash, instead of needing a real banned plaintext.
export function scanFile(rel, text, { allowlisted, bannedHashes = BANNED_HASHES }) {
  const findings = [];
  const lines = text.split('\n');

  for (const [lineNum, line] of lines.entries()) {
    if (DASH.test(line)) {
      findings.push(`${rel}:${lineNum + 1}: em/en dash (non-ASCII) in tracked file`);
    }
  }

  // The file's own path is visible on the public file tree whether or not
  // its contents are scanned, so this check runs even for allowlisted
  // files. A path like "docs/<codename>-migration.md" or a directory like
  // "fixtures/<codename>/" leaks the same way a line of file content
  // would, and gets a distinct message so the two cases are
  // distinguishable in the output.
  for (const token of extractTokens(rel)) {
    if (bannedHashes.has(hashToken(token))) {
      findings.push(`${rel}: blocked token in file path (hash match)`);
      break;
    }
  }

  // The allowlist exempts the PATH checks only. The token scan below runs for
  // every file, allowlisted or not.
  if (!allowlisted) {
    // The specific pattern first, and only one finding per file: every
    // internal workspace path is also a machine-specific one, and reporting
    // both would read as two problems where there is one.
    const pathMatch = text.match(INTERNAL_PATH);
    if (pathMatch) {
      findings.push(`${rel}:${lineNumberAt(text, pathMatch.index)}: internal workspace path`);
    } else {
      const machineMatch = text.match(MACHINE_PATH);
      if (machineMatch) {
        findings.push(
          `${rel}:${lineNumberAt(text, machineMatch.index)}: machine-specific absolute path`
        );
      }
    }
  }

  for (const [lineNum, line] of lines.entries()) {
    // One finding for a line, however many of its tokens match.
    for (const token of extractTokens(line)) {
      if (bannedHashes.has(hashToken(token))) {
        findings.push(`${rel}:${lineNum + 1}: blocked token (hash match)`);
        break;
      }
    }
  }

  return findings;
}

const USAGE = 'usage: check-public-hygiene.mjs [--commits <range>] [--text <file>]...';

// Every commit in a git range: its message, and the name and address of its
// author and committer, which are as public as the message. In a finding,
// line 1 is the author, line 2 the committer, and the message starts at
// line 3. A single ref is a range too: every commit reachable from it.
//
// The fields and the commits are separated by NUL (-z), the one byte a
// commit cannot hold, so nothing a message contains can end its record
// early and leave the rest unread. A log that is not four fields a commit
// is an error, and so is a range with no commits in it: a check that read
// nothing has not passed.
export function scanCommits(range, { cwd = ROOT, bannedHashes = BANNED_HASHES } = {}) {
  const log = execFileSync(
    'git',
    ['log', '-z', '--format=%H%x00%an <%ae>%x00%cn <%ce>%x00%B', range, '--'],
    { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  const fields = log.split('\0');
  if (fields.at(-1) === '') fields.pop();
  if (fields.length === 0) {
    throw new Error(`the range ${range} names no commits, so nothing was checked`);
  }
  if (
    fields.length % 4 !== 0 ||
    fields.some((field, index) => index % 4 === 0 && !/^[0-9a-f]{40,64}$/.test(field))
  ) {
    throw new Error(`git log for ${range} did not come back as four fields a commit`);
  }
  const findings = [];
  for (let i = 0; i < fields.length; i += 4) {
    const [sha, author, committer, message] = fields.slice(i, i + 4);
    findings.push(
      ...scanFile(`commit ${sha.slice(0, 12)}`, `${author}\n${committer}\n${message}`, {
        allowlisted: false,
        bannedHashes,
      })
    );
  }
  return { count: fields.length / 4, findings };
}

function parseArgs(argv) {
  const modes = { commits: [], text: [] };
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i] === '--commits' ? 'commits' : argv[i] === '--text' ? 'text' : null;
    const value = argv[i + 1];
    // A value that starts with a dash would reach git as an option.
    if (key === null || value === undefined || value === '' || value.startsWith('-')) {
      throw new Error(USAGE);
    }
    modes[key].push(value);
    i++;
  }
  return modes;
}

function report(findings, what, clean) {
  if (findings.length > 0) {
    for (const finding of findings) {
      console.error(`x ${finding}`);
    }
    console.error(`\ncheck-public-hygiene: remove the flagged content from ${what}.`);
    console.error('See CONTRIBUTING.md, public repository hygiene section.');
    process.exit(1);
  }
  console.log(`check-public-hygiene: ${clean}`);
}

function main() {
  let modes;
  try {
    modes = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
  if (modes.commits.length > 0 || modes.text.length > 0) {
    const findings = [];
    let commits = 0;
    try {
      for (const range of modes.commits) {
        const scanned = scanCommits(range);
        commits += scanned.count;
        findings.push(...scanned.findings);
      }
      for (const name of modes.text) {
        findings.push(
          ...scanFile(`text ${path.basename(name)}`, readFileSync(name, 'utf8'), { allowlisted: false })
        );
      }
    } catch (error) {
      console.error(
        `check-public-hygiene: could not read what was named: ${String(error.stderr || error.message).trim()}`
      );
      process.exit(2);
    }
    report(
      findings,
      'the commits (reword them before they are pushed) or the text',
      `no blocked tokens, machine paths, or non-ASCII dashes in ${commits} commit(s) and ${modes.text.length} text file(s).`
    );
    return;
  }

  const files = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'buffer' })
    .toString('utf8')
    .split('\0')
    .filter(Boolean);

  const allFindings = [];
  const unreadable = [];

  for (const rel of files) {
    const abs = path.join(ROOT, rel);
    let text;
    try {
      // A tracked symbolic link is its target path, which is what the
      // repository stores and shows; the file it points at is not read.
      text = lstatSync(abs).isSymbolicLink() ? readlinkSync(abs) : readFileSync(abs, 'utf8');
    } catch (error) {
      // A submodule is a directory here and has no text of its own. Anything
      // else that cannot be read (deleted in the working tree but still in
      // the index, no permission) is still published by a commit, so it is
      // an error, not a pass. The name is checked either way.
      if (error.code !== 'EISDIR') unreadable.push(rel);
      text = '';
    }

    allFindings.push(...scanFile(rel, text, { allowlisted: ALLOWLIST.has(rel) }));
  }

  if (unreadable.length > 0) {
    for (const finding of allFindings) {
      console.error(`x ${finding}`);
    }
    console.error(
      `check-public-hygiene: could not read ${unreadable.length} tracked file(s), so they were not checked: ${unreadable.join(', ')}`
    );
    process.exit(2);
  }
  report(
    allFindings,
    'tracked files',
    'no blocked tokens, machine paths, or non-ASCII dashes in tracked files.'
  );
}

// realpath both sides before comparing: on macOS the OS temp dir (and other
// mount points) resolve through a symlink -- import.meta.url reports the
// resolved path, process.argv[1] reports whatever the caller typed -- so a
// naive string comparison can silently disagree and skip main() entirely.
function isMainModule() {
  if (process.argv[1] === undefined) {
    return false;
  }
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isMainModule()) {
  main();
}
