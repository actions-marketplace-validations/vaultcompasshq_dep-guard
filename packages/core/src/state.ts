import { createHash } from 'node:crypto';
import { NPM_LOCKFILE_V1_CODE } from './lockfiles/npm.js';
import type { ParsedLockfile } from './lockfiles/types.js';
import type { ParsedManifest } from './manifest.js';
import type { PythonLockfile } from './python-types.js';
import { withoutByteOrderMark } from './text.js';

// The digest RepoState.manifestDigests records: the SHA-256 of the text
// exactly as read, so two sides agree only on identical bytes.
export function manifestTextDigest(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

// A lockfile whose entries this tool parses, at the root or below it: npm
// with a "packages" map, or pnpm. Everything else (a v1 npm file, yarn,
// bun) is present but unread.
export function isReadLockfile(lockfile: ParsedLockfile): boolean {
  if (lockfile.notRead === true) {
    return false;
  }
  if (lockfile.format === 'pnpm') {
    return true;
  }
  return (
    lockfile.format === 'npm' &&
    !lockfile.diagnostics.some((diagnostic) => diagnostic.code === NPM_LOCKFILE_V1_CODE)
  );
}

// One file carrying a known lockfile name, anywhere in the tree, on one
// side of a scan. The inventory lists every such file whether or not this
// tool reads it, because a lockfile the scan does not read is still one a
// package manager may install from: what the scan cannot judge has to be
// visible, and a change to it has to be noticed.
export interface LockfileInventoryEntry {
  // Repository path, "/"-separated. A root lockfile has no "/" in it.
  path: string;
  // True for an npm lockfile with a "packages" map, or a pnpm lockfile,
  // at the repository root or below it. A yarn or bun lockfile, and a v1
  // npm file, stay false.
  read: boolean;
  // The git blob id of the file's bytes on this side, or null when it
  // could not be computed (a directory or other non-file under a lockfile
  // name, a failed git call). Null never compares equal to anything, so a
  // file whose identity is unknown always counts as changed.
  blobId: string | null;
}

// One fully parsed side of a scan (the "before" or the "after").
// git-source.ts builds these from git blobs or the working tree; the
// delta engine only ever sees the parsed result, which is what keeps it
// testable without a repository.
export interface RepoState {
  manifests: ParsedManifest[];
  lockfile: ParsedLockfile | null;
  // Every OTHER npm or pnpm lockfile present at the same root, in
  // precedence order after `lockfile`. A repository can hold several
  // (package-lock.json beside pnpm-lock.yaml, or an npm-shrinkwrap.json
  // beside a package-lock.json) and which one an install honours depends on
  // the package manager and the developer's machine, not on anything the
  // scanner can see, so a clean file must never stand in for a tampered
  // one: computeDelta diffs each of these too. Absent on a state built by
  // hand with one lockfile.
  extraLockfiles?: ParsedLockfile[];
  // Every file with a known lockfile name on this side, at any depth, read
  // or not (see LockfileInventoryEntry). Absent on a state built by hand,
  // which then reads as an empty inventory.
  lockfileInventory?: LockfileInventoryEntry[];
  // The SHA-256 of each parsed package.json's text on this side, by path:
  // what a deny-list acknowledgement of an unread lockfile compares with
  // the comparison side, so a changed installing manifest breaks it.
  // Absent on a state built by hand, which then reads as every manifest
  // unknown (and so changed).
  manifestDigests?: ReadonlyMap<string, string>;
  onlyBuilt: string[];
  // The raw project .npmrc on this side, or null when there is none. Only
  // compared for equality between sides, never parsed from here. Absent on
  // a state built by hand.
  npmrcContent?: string | null;
  npmrcRegistryPins: Map<string, string>;
  // The project .npmrc's unscoped default registry ("registry=..."), or
  // null when the file has none or does not exist. pnpm does not record
  // which registry served an ordinary (non-tarball-URL) resolution -- see
  // lockfiles/pnpm.ts's resolvedUrl handling -- so a resolved lockfile
  // entry with no resolvedUrl at all could come from ANY configured
  // registry, and online/publish-age.ts's isNonPublicResolution needs this
  // value to tell a pnpm repository whose default registry is private from
  // one that never set one at all, the only two cases that reach it with
  // no resolvedUrl to judge an origin from.
  npmrcDefaultRegistry: string | null;
  // Every name this side's lockfiles record as workspace-local AND that
  // git-source.ts confirmed: the lockfile is the npm lockfile its directory
  // installs from, and the link points at a package.json on this side with
  // exactly that name. A lockfile's own claim (ParsedLockfile.
  // workspaceLocalNames) never reaches here unconfirmed.
  //
  // workspaceLocalNamesByDir is the same set keyed by the directory of the
  // lockfile that confirmed each name, and is the one the name checks read:
  // a name is workspace-local only for the manifests that lockfile covers.
  // workspaceLocalNames is the union, kept for consumers that judge a lock
  // entry rather than a manifest line. Optional so a state built by hand
  // falls back to the union.
  workspaceLocalNames: ReadonlySet<string>;
  workspaceLocalNamesByDir?: ReadonlyMap<string, ReadonlySet<string>>;
  // poetry.lock, uv.lock, pdm.lock and Pipfile.lock files on this side,
  // read for names only (python-lockfiles.ts). Deliberately separate from
  // `lockfile` and `extraLockfiles`: those drive the npm and pnpm tamper
  // rules, the downgrade rule and lockfile-missing, and a Python lockfile
  // must not take part in any of them. Absent on a state built by hand.
  pythonLockfiles?: PythonLockfile[];
  // Every listed file with a pip archive extension on this side, so a
  // [tool.uv.sources] archive target is confirmed only when it exists.
  pythonArchiveFiles?: string[];
  // Paths of go.mod and go.sum on this side (not under node_modules or a
  // skipped directory). dep-guard reads neither; they are listed only so the
  // coverage statement can say Go was seen and not read. Absent on a state
  // built by hand.
  goFiles?: string[];
  // Manifests on this side that did not parse and were dropped because
  // ignorePaths covers them (manifest-unparsed), counted in
  // run.ecosystems.*.notParsed. Absent on a state built by hand.
  notParsed?: string[];
  // Manifests on the judged side that did not parse, that ignorePaths does
  // not cover, and that the run left out while it judged the rest (issue
  // 215): strays only, and the run is exit 2. Listed in
  // run.manifests.notJudged. Absent or empty on every other side and run.
  notJudged?: string[];
  // Which manifests are projects on this side, and every reason each one
  // is (git-source.ts, classifySide), computed over the whole listing
  // whatever the scan prefix. The ignorePaths rule and the link exemption
  // both read this one value (docs/design/2026-10-18-head-defined-projects-
  // and-ignore-paths.md). Set on every side git-source.ts loads; absent on
  // a state built by hand.
  projects?: ProjectClassification;
}

// What makes a manifest a project: classifySide's rules 1 to 5, plus a
// requirements file another requirements file includes with -r or -c.
export type ProjectRule =
  | 'root'
  | 'root-member'
  | 'install-root-member'
  | 'uv-member'
  | 'beside-lockfile'
  | 'reference-target'
  | 'link-target'
  | 'requirements-include';

// One reason a path is a project on one side: the rule, the install root
// directory it is relative to, the input file that says so, and the
// workspace pattern text when the match was not exact. Two sides record
// the same reason exactly when all four agree.
export interface ProjectReason {
  rule: ProjectRule;
  root: string;
  input: string;
  pattern?: string;
  // For messages only, never part of the key: the symlinks a workspace
  // member was reached through, or the one symlink that could not be
  // followed (every manifest of that kind on the side then carries it).
  // An unfollowed link's cause, when it is not that the link could not be
  // read or placed: 'cycle' when it loops back into a directory already on
  // its path, 'fan-out' when the links under it run past the visit limit of
  // one input, 'side-fan-out' when the walks of every input on the side
  // together run past the side's visit limit.
  link?: { paths: string[]; followed: boolean; cause?: 'cycle' | 'fan-out' | 'side-fan-out' };
}

export interface ProjectClassification {
  // Every project path on this side, with every reason it is one.
  reasons: ReadonlyMap<string, readonly ProjectReason[]>;
  // The "workspaces" field of every package.json on this side that parsed,
  // keyed by its path, as written (each with its own negations), and an
  // empty list when the field is absent. The link exemption reads this.
  workspaceFields: ReadonlyMap<string, readonly string[]>;
  // Inputs outside the scan prefix that could not be read and would have
  // stopped a root scan (classification-input-unread). A side with any
  // excuses nothing under the prefix.
  unreadInputs: readonly string[];
  // Every path a parse failure would stop the scan for on this side, with
  // the rule in words. Narrower than `reasons`, which also holds the
  // fail-closed reasons that give no position (classifySide, standIn).
  // Absent when the side could not be classified, or on one built by hand.
  positions?: ReadonlyMap<string, string>;
  // Every file with a manifest name in this side's whole listing, whatever
  // the scan prefix and whatever directory names are on its path, parsed or
  // not. `positions` can name a path the side does not have (the root
  // package.json is always given one), so a reader that asks whether a
  // project is on a side checks it against this. Absent when the side could
  // not be classified, or on one built by hand.
  manifestPaths?: ReadonlySet<string>;
}

export function projectReasonKey(reason: ProjectReason): string {
  return JSON.stringify([reason.rule, reason.root, reason.input, reason.pattern ?? null]);
}

export const EMPTY_PROJECTS: ProjectClassification = {
  reasons: new Map(),
  workspaceFields: new Map(),
  unreadInputs: [],
};

const SCOPE_PIN_SUFFIX = ':registry';

// A key or value as the ini parser npm and pnpm read .npmrc with decodes it
// (ini 1.3.8, ini.js `unsafe`, reached through config-chain 1.1.13 and
// @pnpm/npm-conf): trimmed; a value quoted in double or single quotes is
// unquoted and JSON-decoded when it decodes; anything else ends at the first
// unescaped ";" or "#", with "\;", "\#" and "\\" read as the character.
function iniUnsafe(raw: string): string {
  let value = raw.trim();
  const quoted =
    (value.charAt(0) === '"' && value.slice(-1) === '"') || (value.charAt(0) === "'" && value.slice(-1) === "'");
  if (quoted) {
    if (value.charAt(0) === "'") {
      value = value.slice(1, -1);
    }
    try {
      const decoded: unknown = JSON.parse(value);
      return typeof decoded === 'string' ? decoded : String(decoded);
    } catch {
      return value;
    }
  }
  let escaped = false;
  let out = '';
  for (const char of value) {
    if (escaped) {
      out += '\\;#'.includes(char) ? char : `\\${char}`;
      escaped = false;
    } else if (char === ';' || char === '#') {
      break;
    } else if (char === '\\') {
      escaped = true;
    } else {
      out += char;
    }
  }
  if (escaped) {
    out += '\\';
  }
  return out.trim();
}

// The top-level key/value pairs of an .npmrc, in order, read the way ini
// 1.3.8 `decode` reads them: lines split on any run of CR and LF, a line
// whose first non-blank character is ";" or "#" is a comment, "key=value"
// with the key up to the first "=", and both sides decoded by iniUnsafe. A
// "[section]" line moves every key after it into that section, where npm and
// pnpm do not read it as a top-level setting, so reading stops there. A key
// with no "=" is the boolean true in ini and names no registry, so it is
// left out.
function npmrcTopLevelPairs(content: string): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  // npm's ini parser honours the first line after a byte order mark, so
  // the mark is dropped and that line read like any other.
  for (const line of withoutByteOrderMark(content).split(/[\r\n]+/)) {
    if (line === '' || /^\s*[;#]/.test(line)) {
      continue;
    }
    if (/^\[[^\]]*\]$/.test(line)) {
      break;
    }
    const match = /^([^=]+)=(.*)$/.exec(line);
    if (match === null) {
      continue;
    }
    pairs.push([iniUnsafe(match[1]), iniUnsafe(match[2])]);
  }
  return pairs;
}

// Matches a URL scheme prefix ("https:", but also "user:" -- any label-colon).
const SCHEME_PREFIX = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

// A maximal run of non-slash, non-whitespace characters sitting immediately
// before an "@": the textual shape of userinfo. "/@acme/" does not match
// (the character before the "@" is a slash), so registry paths that carry a
// scope segment are untouched. No colon group: ":" is already inside the
// class, so "user:tok@" is one run, and the earlier optional "(:...)?"
// spelling of the same language backtracked cubically on colon-dense input
// with no "@" at all -- a measurable stall on a value an attacker writes.
const CREDENTIAL_RUN = /[^/\s@]+@/g;

// Nothing legitimate is anywhere near this long; anything longer is capped
// before any parsing or redaction so attacker-sized input cannot buy work.
const MAX_PIN_LENGTH = 4096;

// The parser only "succeeds" for this function's purposes when it found a
// real authority; "user:token@host/path" parses fine as a "user:" scheme
// with everything after the colon as an opaque path, and treating that as
// success would store the token.
function tryParseWithHost(input: string): URL | null {
  try {
    const url = new URL(input);
    return url.host === '' ? null : url;
  } catch {
    return null;
  }
}

function withoutUserinfo(url: URL): string {
  return url.protocol + '//' + url.host + url.pathname + url.search + url.hash;
}

function hostAndPath(url: URL): string {
  return url.host + url.pathname + url.search + url.hash;
}

// Removes any userinfo from a registry pin value. A pinned registry may
// legally carry credentials ("https://user:token@host/"), and stored values
// reach finding messages, CI logs, and SARIF, so the secret is dropped at
// the point of parsing rather than trusted to every consumer downstream.
// Never throws.
//
// Three rounds of review each found a pseudo-URL shape a hand-rolled
// authority scan missed ("//user:tok@h/", "///user:tok@h/",
// "///https://user:tok@h/"), so this no longer tries to locate the one true
// authority itself. Instead it asks the platform parser, generously: the
// value as written, then -- because npm accepts protocol-relative and the
// reviewers kept hiding URLs behind slash runs -- the value with its leading
// slash run peeled off, both bare and behind an "https://" placeholder. Any
// interpretation that yields a userinfo wins, and the value is rebuilt from
// parsed components without it, keeping the original prefix style (a
// scheme'd value keeps its scheme, a slash run is put back verbatim, a bare
// value stays bare).
//
// Whatever survives parsing -- the rebuilt value or one that parsed clean --
// then passes a textual floor: a credential-like run may still hide before
// the query (WHATWG reads "https:///https://user:tok@h/" as host "https"
// with the token in the PATH), so the pre-query part is redacted while
// query and fragment survive -- a credential inside the query of a parseable
// value is the documented consumer-side residual. If nothing parses at all,
// the whole value gets the redaction. Either can mangle a legitimately
// weird path, and that is the accepted trade: a value that strange cannot
// serve as a working registry, so mangling is the safe direction and
// leaking is the unsafe one.
function stripCredentials(rawValue: string): string {
  // A truncated value cannot be a working registry, so capping oversized
  // input is safe-direction mangling like everything else here.
  const value =
    rawValue.length > MAX_PIN_LENGTH ? rawValue.slice(0, MAX_PIN_LENGTH) : rawValue;
  const slashRun = /^\/+/.exec(value)?.[0] ?? '';
  const remainder = value.slice(slashRun.length);
  const attempts: Array<[string, (url: URL) => string]> = [];
  if (slashRun === '') {
    attempts.push([value, withoutUserinfo]);
    attempts.push(['https://' + value, hostAndPath]);
  } else {
    if (SCHEME_PREFIX.test(remainder)) {
      attempts.push([remainder, (url) => slashRun + withoutUserinfo(url)]);
    }
    attempts.push(['https://' + remainder, (url) => slashRun + hostAndPath(url)]);
  }
  let parsed = false;
  let candidate: string | null = null;
  for (const [input, rebuild] of attempts) {
    const url = tryParseWithHost(input);
    if (url === null) {
      continue;
    }
    if (url.username !== '' || url.password !== '') {
      candidate = rebuild(url);
      break;
    }
    parsed = true;
  }
  if (candidate === null) {
    if (!parsed) {
      return value.replace(CREDENTIAL_RUN, '');
    }
    candidate = value;
  }
  // The textual floor runs over the REBUILT value as well, not only over a
  // value that parsed clean: returning a rebuild directly would let a
  // throwaway userinfo in front ("https://a:b@x/user:tok@h/") shield a
  // second token in the path from redaction. Path runs of the shape
  // "name@rest" are redacted by design (safe-direction mangling, pinned by
  // a test); slash-preceded "@" segments and everything after the first
  // "?" or "#" survive.
  const boundary = candidate.search(/[?#]/);
  const head = boundary === -1 ? candidate : candidate.slice(0, boundary);
  const tail = boundary === -1 ? '' : candidate.slice(boundary);
  const redactedHead = head.replace(CREDENTIAL_RUN, '');
  return redactedHead === head ? candidate : redactedHead + tail;
}

// Reads the scope-to-registry pins out of a project .npmrc, e.g.
// "@acme:registry=https://npm.acme.example.com/". Only keys that start
// with "@" and end with ":registry" are kept, which excludes the unscoped
// default registry (not a pin, so it cannot signal confusion) and every
// other setting, including the credential lines ("//host/:_authToken=...")
// that sit alongside the pins in a real .npmrc. Credentials embedded in a
// pin's own URL are stripped from the stored value. A Map rather than an
// object because scope names come from a file an attacker may have
// written.
export function parseNpmrcPins(content: string | null): Map<string, string> {
  const pins = new Map<string, string>();
  if (content === null) {
    return pins;
  }
  for (const [key, value] of npmrcTopLevelPairs(content)) {
    if (!key.startsWith('@') || !key.endsWith(SCOPE_PIN_SUFFIX)) {
      continue;
    }
    const scope = key.slice(0, key.length - SCOPE_PIN_SUFFIX.length);
    if (scope.length < 2) {
      continue;
    }
    if (value === '') {
      continue;
    }
    pins.set(scope, stripCredentials(value));
  }
  return pins;
}

// Reads the project .npmrc's unscoped default registry, e.g.
// "registry=https://npm.corp.example/". Unlike parseNpmrcPins, this key has
// no "@scope:" prefix and no ":registry" suffix -- it is the bare key
// "registry" -- so it needs its own scan rather than a branch inside the
// pin loop above, and it is deliberately kept a *sibling* function so the
// existing scoped map's shape and callers are untouched.
//
// A repeated "registry=" line follows the same last-write-wins rule real
// npmrc parsing uses for any duplicate key, which is why this returns the
// LAST non-empty value seen rather than the first. Credentials are
// stripped from the stored value for the same reason parseNpmrcPins strips
// them from a pin: this value can reach a diagnostic message, and a
// project .npmrc may legally carry credentials in the registry URL itself.
//
// This only tells the caller what the PROJECT declares. A user-level
// ~/.npmrc default registry, or an npm_config_registry environment
// variable, is invisible here (and to the rest of the scan) -- see the
// docs note on online/publish-age.ts and README.md for what a repository
// relying on either of those has to configure instead.
export function parseNpmrcDefaultRegistry(content: string | null): string | null {
  if (content === null) {
    return null;
  }
  let registry: string | null = null;
  for (const [key, value] of npmrcTopLevelPairs(content)) {
    if (key !== 'registry') {
      continue;
    }
    if (value === '') {
      continue;
    }
    registry = stripCredentials(value);
  }
  return registry;
}
