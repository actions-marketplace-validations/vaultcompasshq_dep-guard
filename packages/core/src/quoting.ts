// How a finding message or a diagnostic prints a value that a manifest or a
// lockfile supplied: a package name, a lockfile key, a specifier, a version,
// the origin of a resolved URL (issue 209).
//
// Whoever writes the change under review writes those values. Printed raw, one
// of them can hold a newline and a markdown heading, a workflow command, or
// tens of thousands of characters, and the message is read in a terminal, a
// pull-request comment and a job log. So there is one rule, here, and every
// message goes through it:
//
//   - a package name prints as written when it has the shape npm or PyPI
//     gives a name;
//   - any other value prints as written when it is one line of text within
//     its cap, with no character a report strips (text.ts, CONTROL_CHARS) and
//     no live marker (WORKFLOW_COMMAND, LINK_JOIN). No grammar is held
//     against it: package managers accept versions, specifiers, index names
//     and paths with spaces, quotes, brackets and any letter in them, and a
//     wrong cut would hide an ordinary value. So one can still read as a
//     phrase;
//   - what does not print as written prints as a fragment, its leading run of
//     name characters, capped (manifest.ts, npmNameFragment; python-names.ts,
//     invalidNameFragment), and is said to be not shaped like its kind.
//
// For messages and the text report's name column. packageName, details, the
// signal, the fingerprint and the severity all keep the value as the file has
// it.

import { DENY_PYPI_PREFIX, isNpmPackageNameShape } from './config.js';
import type { DependencyDelta } from './delta.js';
import { npmNameFragment } from './manifest.js';
import { invalidNameFragment, isValidPythonName } from './python-names.js';
import { hasStrippedCharacter } from './text.js';
import type { Finding } from './types.js';

// details.source of a finding on a pnpm onlyBuiltDependencies entry
// (checks/install-script.ts).
export const ONLY_BUILT_SOURCE = 'pnpm-workspace.yaml';

// The npm registry's own limit on a name, also used for a Python name, which
// PyPI bounds nowhere the project name grammar says.
const MAX_NAME_LENGTH = 214;
// Above any key, version or URL origin a package manager writes.
const MAX_KEY_LENGTH = 2048;
const MAX_SPECIFIER_LENGTH = 1024;

export type QuotedKind =
  | 'npm-name'
  // The scope of an npm name, "@" included.
  | 'npm-scope'
  // A pnpm onlyBuiltDependencies entry: a name, a name with "*" in it, or
  // either one with versions after an "@".
  | 'built-entry'
  // A normalised or written PyPI project name.
  | 'python-name'
  // The name of a Python dependency, which for a bare git or URL
  // requirement is made from the URL (its host and last path segment).
  | 'python-source'
  // A key of a lockfile's packages map, an npm install path or a pnpm key, or
  // the directory a link entry names.
  | 'lockfile-key'
  // A pnpm key that stands in for a package name (npmNameKind).
  | 'raw-key'
  | 'version'
  // An npm lockfileVersion as JSON text ("3" with its quotes, 1, null), or
  // "(absent)" (lockfiles/npm.ts).
  | 'lockfile-version'
  // What a package.json writes after a dependency's name.
  | 'specifier'
  // A URL's host, or its scheme and host. For a hostless URL
  // (resolution.ts) the origin holds the path as well.
  | 'origin'
  // Where a Python index or find-links option points (python-index.ts,
  // normalizeIndexOrigin), "no index" for --no-index (python-manifest.ts), or
  // the label a Pipfile.lock index name gets (python-lockfiles.ts):
  // index "<name>".
  | 'index-origin'
  // A package.json "packageManager" value.
  | 'package-manager'
  // A workspaces entry, or a packages entry of pnpm-workspace.yaml.
  | 'workspace-pattern';

interface Kind {
  wellShaped: (value: string) => boolean;
  fragment: (value: string) => string;
  what: string;
}

// What a job log acts on: an older workflow command ("##[error]") and the
// current form ("::error::", "::error file=x::"), including its opening left
// at the end of a value, which the text after the value could complete. No
// kind prints a value that holds one. A search that skips characters with no
// width (a soft hyphen, a word joiner) still finds a marker written around
// them, so they may stand anywhere in one here. "::word:" alone is no marker:
// an IPv6 host reads that way ("[::ab:1]").
const IGNORABLE = '\\p{Cf}\\p{Default_Ignorable_Code_Point}';
const WORKFLOW_COMMAND = new RegExp(
  `#[${IGNORABLE}]*#[${IGNORABLE}]*\\[|:[${IGNORABLE}]*:[${IGNORABLE}]*[a-z][\\w${IGNORABLE}\\-]*(?::[${IGNORABLE}]*:|\\s|$)`,
  'iu'
);
// The join of a markdown link. Two bracketed segments can meet in a path, so
// the kinds that are paths allow it; no other kind does.
const LINK_JOIN = '](';

function isPathText(value: string, max = MAX_KEY_LENGTH): boolean {
  return value.length <= max && !hasStrippedCharacter(value) && !WORKFLOW_COMMAND.test(value);
}

function isLineText(value: string, max = MAX_KEY_LENGTH): boolean {
  return isPathText(value, max) && !value.includes(LINK_JOIN);
}

// How a pnpm key or allowlist entry names a local path.
const LOCAL_PATH = /^(?:(?:file|link|portal|workspace):|(?:\.\.?|~)?\/)/;

// What prints as a gap: white space, the Hangul fillers and the empty Braille
// pattern.
const BLANK = /[\s\u115F\u1160\u2800\u3164\uFFA0]/;

function isSpacelessText(value: string): boolean {
  return isLineText(value) && !BLANK.test(value);
}

// A lockfile key where a name is expected: a local path, which may hold a
// space as any path may, or a line of text with no space in it.
function isKeyText(value: string): boolean {
  return LOCAL_PATH.test(value) ? isPathText(value) : isSpacelessText(value);
}

// npm took these characters in a name before it limited new names to fewer,
// and those packages still install ("excited!").
const LEGACY_NPM_NAME = /^[A-Za-z0-9@/._~'!()*-]+$/;

function isNpmName(value: string): boolean {
  return isNpmPackageNameShape(value) || (value.length <= MAX_NAME_LENGTH && LEGACY_NPM_NAME.test(value));
}

const BUILT_NAME = /^!?(?:@[A-Za-z0-9._~*-]+\/)?[A-Za-z0-9._~*-]+$/;

function isBuiltEntry(value: string): boolean {
  // pnpm can list a local, git or tarball dependency by where it comes from.
  if ((LOCAL_PATH.test(value) || value.includes(':')) && isKeyText(value)) {
    return true;
  }
  const at = value.indexOf('@', 1);
  const name = at === -1 ? value : value.slice(0, at);
  return name.length <= MAX_NAME_LENGTH && BUILT_NAME.test(name) && isLineText(value, MAX_SPECIFIER_LENGTH);
}

// The specifier's protocol wrapper is kept, and the rest prints as a name
// fragment does, so text written after "npm:" never prints whole.
export function specifierFragment(value: string): string {
  const prefix = value.startsWith('npm:') ? 'npm:' : '';
  const rest = value.slice(prefix.length);
  return rest === '' ? prefix : `${prefix}${npmNameFragment(rest)}`;
}

const NPM_NAME = 'an npm package name';
const PYTHON_NAME = 'a Python project name';
const LOCKFILE_KEY = 'a lockfile key';

const KINDS: Readonly<Record<QuotedKind, Kind>> = {
  'npm-name': { wellShaped: isNpmName, fragment: npmNameFragment, what: NPM_NAME },
  'npm-scope': { wellShaped: isNpmName, fragment: npmNameFragment, what: 'an npm scope' },
  'built-entry': { wellShaped: isBuiltEntry, fragment: npmNameFragment, what: NPM_NAME },
  'python-name': {
    wellShaped: (value) => value.length <= MAX_NAME_LENGTH && isValidPythonName(value),
    fragment: invalidNameFragment,
    what: PYTHON_NAME,
  },
  'python-source': { wellShaped: (value) => isLineText(value), fragment: npmNameFragment, what: PYTHON_NAME },
  'lockfile-key': { wellShaped: (value) => isPathText(value), fragment: npmNameFragment, what: LOCKFILE_KEY },
  'raw-key': { wellShaped: isKeyText, fragment: npmNameFragment, what: LOCKFILE_KEY },
  version: { wellShaped: (value) => isLineText(value), fragment: npmNameFragment, what: 'a version' },
  'lockfile-version': {
    wellShaped: (value) => isLineText(value, MAX_NAME_LENGTH),
    fragment: (value) => npmNameFragment(value.replace(/^"/, '')),
    what: 'a lockfile version',
  },
  specifier: {
    wellShaped: (value) => isLineText(value, MAX_SPECIFIER_LENGTH),
    fragment: specifierFragment,
    what: 'a version specifier',
  },
  origin: { wellShaped: (value) => isLineText(value), fragment: npmNameFragment, what: 'a URL origin' },
  'index-origin': { wellShaped: (value) => isLineText(value), fragment: npmNameFragment, what: 'a package index' },
  'package-manager': { wellShaped: (value) => isLineText(value), fragment: npmNameFragment, what: 'a package manager version' },
  'workspace-pattern': { wellShaped: (value) => isPathText(value), fragment: npmNameFragment, what: 'a workspace pattern' },
};

/** Whether `value` prints as written. */
export function isWellShaped(kind: QuotedKind, value: string): boolean {
  return KINDS[kind].wellShaped(value);
}

/**
 * The value, or for one that is not shaped like its kind the fragment that
 * may be printed of it. For a place that has its own words around it.
 */
export function fragmentOf(kind: QuotedKind, value: string): string {
  return isWellShaped(kind, value) ? value : KINDS[kind].fragment(value);
}

function suffix(kind: QuotedKind, value: string): string {
  return isWellShaped(kind, value) ? '' : ` (not shaped like ${KINDS[kind].what})`;
}

/** The value in double quotes, as a message names a package or a key. */
export function quoted(kind: QuotedKind, value: string): string {
  return `"${fragmentOf(kind, value)}"${suffix(kind, value)}`;
}

/** The value without quotes, for a list, a version or a bare path. */
export function shown(kind: QuotedKind, value: string): string {
  return `${fragmentOf(kind, value)}${suffix(kind, value)}`;
}

/** "name@version" in double quotes, each half under its own rule. */
export function quotedRelease(nameKind: QuotedKind, name: string, version: string): string {
  return `"${fragmentOf(nameKind, name)}@${fragmentOf('version', version)}"${suffix(nameKind, name)}${suffix('version', version)}`;
}

const rawKeyCache = new WeakMap<object, ReadonlySet<string>>();

// A pnpm lockfile before v9 keys a git or tarball dependency by where it
// comes from ("github.com/<owner>/<repo>/<commit>"), and an entry that
// records no name of its own is named by that key (lockfiles/pnpm.ts,
// unsplitEntry). Those names are lockfile keys, and are read as such.
function rawKeysOf(delta: DependencyDelta): ReadonlySet<string> {
  const cached = rawKeyCache.get(delta);
  if (cached !== undefined) {
    return cached;
  }
  const keys = new Set<string>();
  for (const entry of delta.lockEntryChanges) {
    if (entry.after.pnpmRawKey !== undefined) {
      keys.add(entry.after.pnpmRawKey);
    }
  }
  rawKeyCache.set(delta, keys);
  return keys;
}

/**
 * The kind an npm finding's package name is read as: an npm package name,
 * except a pnpm key that stands in for one.
 */
export function npmNameKind(delta: DependencyDelta, name: string): QuotedKind {
  return !isNpmPackageNameShape(name) && rawKeysOf(delta).has(name) ? 'raw-key' : 'npm-name';
}

/** The kind the scope of that name is read as. */
export function npmScopeKind(delta: DependencyDelta, name: string): QuotedKind {
  return npmNameKind(delta, name) === 'raw-key' ? 'raw-key' : 'npm-scope';
}

/** The place a lockfile entry sits: its key, or its name when it has none. */
export function shownEntryPlace(key: string | undefined, name: string): string {
  return key === undefined ? shown('npm-name', name) : shown('lockfile-key', key);
}

const PNPM_LOCKFILE = /(?:^|\/)pnpm-lock\.yaml$/;
const NPM_LOCKFILE =/(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/;
const NODE_FILE = /(?:^|\/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml)$/;

/**
 * A finding's package name for the text report's name column: as written
 * when it is well shaped, else a fragment, as in its message.
 */
export function shownPackageName(
  finding: Pick<Finding, 'ruleId' | 'packageName' | 'manifestPath' | 'lockfilePath' | 'details'>
): string {
  const name = finding.packageName;
  const { details, lockfilePath, manifestPath } = finding;
  // Two findings are about a lockfile and carry its path as the name.
  if (name === lockfilePath) {
    return name;
  }
  if (details?.ecosystem === 'pypi' || String(details?.denyEntry ?? '').startsWith(DENY_PYPI_PREFIX)) {
    return fragmentOf('python-name', name);
  }
  if (finding.ruleId === 'install-script' && details?.source === ONLY_BUILT_SOURCE) {
    return fragmentOf('built-entry', name);
  }
  // A declared git or url source outside those files is a Python one.
  if (finding.ruleId === 'non-registry-source' && !NODE_FILE.test(manifestPath)) {
    return fragmentOf('python-source', name);
  }
  // Only a pnpm lockfile names a package by its key, and an npm one never
  // does. A finding that names neither lockfile does not say, so its name may
  // be a key too, read as one when it has no space in it.
  const onPnpm = PNPM_LOCKFILE.test(lockfilePath ?? '') || PNPM_LOCKFILE.test(manifestPath);
  const mayBeKey = onPnpm || (!NPM_LOCKFILE.test(lockfilePath ?? manifestPath) && isSpacelessText(name));
  return fragmentOf(mayBeKey && isKeyText(name) ? 'raw-key' : 'npm-name', name);
}

/** An npm finding's package name in double quotes. */
export function quotedNpmName(delta: DependencyDelta, name: string): string {
  return quoted(npmNameKind(delta, name), name);
}

/**
 * An error's text with each name that is not well shaped replaced by its
 * fragment. A registry error names the URL it asked, and the URL holds the
 * name percent-encoded, so both spellings are replaced.
 */
export function boundedErrorText(
  kind: QuotedKind | ((name: string) => QuotedKind),
  text: string,
  names: readonly string[]
): string {
  const kindOf = typeof kind === 'string' ? (): QuotedKind => kind : kind;
  let bounded = text;
  const odd = names.filter((name) => name !== '' && !isWellShaped(kindOf(name), name));
  for (const name of [...odd].sort((left, right) => right.length - left.length)) {
    const fragment = fragmentOf(kindOf(name), name);
    for (const spelling of [encodedForm(name), name]) {
      if (spelling !== null) {
        bounded = bounded.split(spelling).join(fragment);
      }
    }
  }
  return bounded;
}

/** The same for npm names, each read as npmNameKind reads it. */
export function boundedNpmErrorText(delta: DependencyDelta, text: string, names: readonly string[]): string {
  return boundedErrorText((name) => npmNameKind(delta, name), text, names);
}

function encodedForm(name: string): string | null {
  try {
    return encodeURIComponent(name);
  } catch {
    // An unpaired surrogate: no URL could be built from this name.
    return null;
  }
}
