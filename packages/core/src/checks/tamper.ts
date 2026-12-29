import {
  acceptedTransitiveAliasTarget,
  comparedOnlyWithUnknown,
  unknownEarlierEntryNote,
  type DepChange,
  type LockEntryChange,
} from '../delta.js';
import type { LockEntry, UnreadLocationField } from '../lockfiles/types.js';
import type { Resolution } from '../resolution.js';
import {
  registryTarballIdentity,
  registryTarballPackageName,
  resolutionOf,
  resolutionKindOf,
} from '../resolution.js';
import { quoted, quotedNpmName, shown } from '../quoting.js';
import { agreementAcrossCandidates } from './agreement.js';
import { NON_REGISTRY_SOURCE_RULE } from '../source-rules.js';
import { comparisonSignal, type ComparisonTamperSignal } from '../tamper-signals.js';
import type { Diagnostic, Finding } from '../types.js';
import type { Check } from './types.js';

// Lockfile tampering: an attacker (or a compromised registry) rewrites the
// resolution of a dependency without ever touching package.json, or
// repoints the manifest specifier itself at a source the registry never
// vouched for.
//
// Two rule ids come out of this check, decided by which walk read the fact
// and by nothing else. What a manifest declares (a git or url specifier) is
// non-registry-source; everything read from a lockfile is lockfile-tamper.
// Never keyed on whether a lockfile exists: an attacker controls that, and
// the id would flip when one was added or removed (issue 216).
//
// Three independent signals, each severe enough on its own to be
// critical, and each looked for on both an added AND a changed
// dependency. The git/url-source swap in particular tends to arrive as a
// changed specifier -- a pinned "^4.17.21" rewritten to
// "github:evil/lodash" -- never as a brand-new dependency, so gating any
// of this on kind === 'added' alone would miss the shape the attack
// actually takes.
//
// Only meaningful for the two lockfile formats this tool parses
// resolution metadata from at all.
//
// Each finding carries a stable details.signal: a single dependency can
// trip more than one of these three rules at once -- a git-source swap
// that also lost its integrity hash, say -- and the fingerprint hashes
// only (ruleId, packageName, manifestPath), so without a per-finding
// signal, baselining one would silently suppress the others.
//
// Where a signal has a value-bearing subject, that value is part of the
// signal string, not merely of details. A baseline entry records a fact a
// user accepted; "this package's resolution moved hosts" is not a fact,
// it is a category, and accepting the category would accept every later
// move too -- including the one to an attacker's host. The value folded
// in is the resolution the bytes now come from, which is exactly what the
// user was shown and accepted. It cannot move under a corpus refresh or a
// version bump, which is what the fingerprint-stability contract actually
// protects.
//
// allow is deliberately NOT consulted here. allow's own doctrine is "I
// know about this package"; where the bytes are fetched from is not a
// property of the package, and a resolution swap under an allowed name is
// exactly the attack an allow entry must not buy.

// How a finding names an unread location field, never its value.
const UNREAD_LOCATION_WORDS: Record<UnreadLocationField, string> = {
  _resolved: 'a "_resolved" field',
  resolved: 'a "resolved" that is not a URL or a link path',
  version: 'no "resolved" and a "version" that is not a plain semver version',
};

// An integrity value is not one opaque string: it names the algorithm that
// produced the digest ("sha512-<base64>"), and comparing two of them
// without reading that prefix conflates three different events. The
// algorithms are ordered explicitly rather than compared as strings --
// "sha1" sorts after "sha384" and before "sha512" lexically, which is two
// wrong answers out of two.
//
// Higher is stronger. An algorithm absent from this list is unknown, which
// is not the same as weak: the comparison fails closed and reports, because
// the one thing that must not happen is a hash the engine cannot read being
// treated as a hash it approved.
// A resolution the engine could not parse is coverage it did not give, and
// coverage it did not give is said out loud rather than left to look like a
// clean result.
const UNREADABLE_RESOLUTION_CODE = 'tamper-resolution-unreadable';

// The delta owns this code, but not the decision behind it any more: see
// certainFindings below for why the announcement now has to be raised by
// the code that does the suppressing.
const AMBIGUOUS_LOCK_ENTRY_CODE = 'delta-ambiguous-lock-entry';

// The signal of the escalation below. Deliberately NOT a member of
// COMPARISON_TAMPER_SIGNALS: that list is the set of verdicts the
// comparison rules reach, and it is what the lost-coverage diagnostics
// enumerate. This is not a verdict about a resolution at all -- it is a
// statement that a verdict could not be attributed -- so listing it there
// would have audit mode claiming it could not evaluate a signal that does
// not exist without a comparison in the first place.
//
// It carries no value-bearing subject, and that is the stability contract
// rather than an oversight. The subject would be WHICH verdicts were
// undecided, and that set moves as a lockfile gains and loses nested
// duplicates -- which happens on ordinary refreshes -- so folding it in
// would mint a fresh fingerprint no baseline could absorb, exactly the
// trap local-source-changed fell into. The list lives in the details,
// where nothing hashes it.
const AMBIGUOUS_CRITICAL_SIGNAL = 'ambiguous-critical';

const HASH_STRENGTH: ReadonlyMap<string, number> = new Map([
  ['md5', 1],
  ['sha1', 2],
  ['sha256', 3],
  ['sha384', 4],
  ['sha512', 5],
]);

// Subresource-integrity values may carry several space-separated hashes,
// and what such a value is worth is its strongest one. A value with no
// recognized algorithm in it at all reads as unknown.
function integrityStrength(value: string): number | null {
  let strongest: number | null = null;
  for (const token of value.trim().split(/\s+/)) {
    const separator = token.indexOf('-');
    if (separator <= 0) {
      continue;
    }
    const strength = HASH_STRENGTH.get(token.slice(0, separator).toLowerCase());
    if (strength !== undefined && (strongest === null || strength > strongest)) {
      strongest = strength;
    }
  }
  return strongest;
}

// What a hash rewritten in place, with the version and the resolved URL
// both unchanged, actually means. Three outcomes, and the middle one is the
// reason this ladder exists at all.
function integrityVerdict(before: string, after: string): 'forged' | 'downgraded' | null {
  const beforeStrength = integrityStrength(before);
  const afterStrength = integrityStrength(after);
  if (beforeStrength === null || afterStrength === null) {
    // Fail closed. An unreadable algorithm on either side means the engine
    // cannot say the rehash was benign, and "cannot say" may never resolve
    // to silence in this rule.
    return 'forged';
  }
  if (afterStrength > beforeStrength) {
    // A rehash upward is what an npm lockfile migration does to every entry
    // it touches (sha1 to sha512), and it re-derives the digest from the
    // same bytes. Reporting it would file a critical per dependency on a
    // routine upgrade.
    return null;
  }
  if (afterStrength < beforeStrength) {
    // The spec's tamper rule covers hashes "removed or downgraded", and
    // this is the downgraded half: an attacker who cannot forge a sha512
    // digest can try to get the lockfile to accept a weaker one instead.
    return 'downgraded';
  }
  // Same algorithm, different digest. A registry tarball is immutable, so
  // one version fetched from one URL has one digest under one algorithm
  // forever -- there is no innocent version of this.
  return 'forged';
}

// Used only for the git/url specifier message below: a host is worth
// naming in the message, and an empty host (the "github:owner/repo"
// shorthand parses with no host at all) collapses to null so the message
// omits the parenthetical instead of printing an empty string.
function hostOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.host === '' ? null : parsed.host;
  } catch {
    return null;
  }
}

// A git specifier's ref is whatever follows the first "#". A full commit
// object id -- 40 hex characters for sha1, 64 for the sha256 object format
// git repositories are migrating to -- names bytes that cannot change. Any
// other ref (a branch, a tag, an abbreviated SHA, or no ref at all) names
// bytes that whoever controls the repository can replace under a
// dependent, with nothing in the manifest moving.
//
// Deliberately git only. A url source names a tarball at a URL, and the
// bytes behind a URL can be swapped however hex-shaped its fragment
// happens to look, so there is no pin to recognise there.
//
// The ref is read to classify the pin and never echoed anywhere. A
// specifier is where a credential appears, and userinfo sits before the
// host, so it can never reach this function's return value -- but nothing
// downstream prints the ref either, which is what keeps that true if the
// parsing ever changes.
const IMMUTABLE_GIT_REF = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

function isCommitPinnedGitSpecifier(specifier: string): boolean {
  const hashIndex = specifier.indexOf('#');
  if (hashIndex === -1) {
    return false;
  }
  return IMMUTABLE_GIT_REF.test(specifier.slice(hashIndex + 1));
}

// pip's and uv's VCS grammar, for a URL a Python manifest's user wrote:
// "git+<scheme>://<netloc><path>@<ref>[?query][#fragment]". The ref is what
// follows the LAST "@" of the path, the way pip splits it (urlsplit, then
// path.rsplit("@", 1)); the fragment carries egg= and subdirectory=, never a
// ref. The netloc ends at the first "/", "?" or "#", so an "@" in userinfo
// ("git+ssh://git@host/...", "git+https://user:token@host/...") is never
// read as one. git+ schemes only: an hg, svn or bzr revision is not judged
// here, and the scp-like "git+git@host:path" form, which pip does not
// accept, has no "://" and reads as unpinned. The ref must pass the same
// full-object-id test as the "#" form above.
function isCommitPinnedPythonGitUrl(specifier: string): boolean {
  if (!/^git\+[a-z][a-z0-9+.-]*:\/\//i.test(specifier)) {
    return false;
  }
  const rest = specifier.slice(specifier.indexOf('://') + 3);
  const netlocEnd = rest.search(/[/?#]/);
  if (netlocEnd === -1 || rest[netlocEnd] !== '/') {
    return false;
  }
  const afterNetloc = rest.slice(netlocEnd);
  const pathEnd = afterNetloc.search(/[?#]/);
  const urlPath = pathEnd === -1 ? afterNetloc : afterNetloc.slice(0, pathEnd);
  const at = urlPath.lastIndexOf('@');
  if (at === -1) {
    return false;
  }
  return IMMUTABLE_GIT_REF.test(urlPath.slice(at + 1));
}

// Which grammar applies is decided by where the specifier came from, never
// by its shape. A Python URL the user wrote (DepChange.pipGrammar) is read
// in pip's grammar alone: pip ignores a fragment that is not egg= or
// subdirectory= and installs the default branch, so "#<sha>" there pins
// nothing. A poetry, [tool.uv.sources] or Pipfile git table
// (DepChange.gitTable) pins by its own rev key alone: its specifier is
// display text, and a "#" or "@" inside the table's git value is URL text the
// installer hands to pip, while a tag or branch key names a ref that moves.
// A Python git dependency with neither provenance is not credited at all.
// An npm specifier is read by its "#" ref.
function isCommitPinnedChange(change: DepChange): boolean {
  if (change.protocol !== 'git') {
    return false;
  }
  if (change.python !== true) {
    return isCommitPinnedGitSpecifier(change.specifier);
  }
  if (change.gitTable !== undefined) {
    return change.gitTable.rev !== null && IMMUTABLE_GIT_REF.test(change.gitTable.rev);
  }
  return change.pipGrammar === true && isCommitPinnedPythonGitUrl(change.specifier);
}

// The `kind` a source-swap finding reports. `DepChange['kind']` is
// 'added' | 'changed' everywhere else in the engine, and the
// comparison-derived signals keep exactly those two because they describe
// events. The specifier-based signals add a third value: with no earlier
// revision to compare against they report a standing state, and 'present'
// is the word install-script already uses for the same situation. It is
// declared here rather than left implicit inside a
// Record<string, unknown>, so the third value is part of the contract
// instead of an accident of one expression.
type ReportedKind = DepChange['kind'] | 'present';

const SEVERITY_RANK: Readonly<Record<Finding['severity'], number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

// Which of two findings under one dedupe key is the one to keep: the higher
// severity, and at equal severity the one that does not credit a commit pin.
// A finding with no commitPinned detail (every non-git signal) counts as not
// crediting one. A full tie keeps the finding already held, so the order of
// the input decides nothing either of these two facts could see.
function worseThan(candidate: Omit<Finding, 'fingerprint'>, held: Omit<Finding, 'fingerprint'>): boolean {
  const bySeverity = SEVERITY_RANK[candidate.severity] - SEVERITY_RANK[held.severity];
  if (bySeverity !== 0) {
    return bySeverity > 0;
  }
  return held.details?.commitPinned === true && candidate.details?.commitPinned !== true;
}

// Severity and wording for the git-source and url-source signals.
//
// The rule that matters, and the one this got wrong first: the demotion
// belongs to the STATE case alone. A commit pin says the bytes cannot
// change FROM HERE. It says nothing about whether moving to them was the
// change under review, and an attacker's fork pinned to a commit is still
// an attacker's fork -- the pin makes it more attractive, not less,
// because it looks deliberate and reviewed. Deciding severity from the
// specifier alone therefore reported "^4.17.21" rewritten to
// "github:attacker/lodash#<sha>" at low and exited 0, which is the exact
// attack shape named in this check's own header.
//
// So `low` requires BOTH a full commit object id and the absence of a
// comparison base. With a comparison base every branch here blocks,
// whether the dependency was added or changed in that revision: with a
// base, `added` means genuinely newly added and deserves the look. Without
// one, everything reads as added falsely, which is the situation the
// demotion exists for and the only one it covers.
//
// Three messages rather than two, because a pinned source in delta mode
// gets a blocking severity and must not carry reassuring wording. A
// critical finding whose message says the commit "cannot change under you"
// is the same self-contradiction the host-changed rule avoids by naming
// full origins: the reader is told the severity and the text disagree, and
// believes the text.
//
// An unpinned source is critical, with one exception: one a MANIFEST
// declares, seen with no comparison base AND no trust base, is high (issue
// 216). There is no evidence on such a scan that anything moved, and high
// still blocks at the default medium gate. With a comparison base it stays
// critical, lockfile or no lockfile, because a registry version rewritten to
// a git source is the attack and nothing the change controls may lower it.
// A run that names a trust base and no --base has no comparison base, but it
// is a pull-request run all the same: the head may be what rewrote the
// dependency, so it keeps critical too, as it had before the exception
// existed. `trustBaseGiven` moves that one cell and nothing else; the pinned
// demotion above reads the comparison base alone. `readFrom` is a parameter
// so that a source read from a lockfile keeps its critical.
function sourceSwapReport(
  readFrom: 'manifest' | 'lockfile',
  protocol: 'git' | 'url',
  named: string,
  quotedName: string,
  pinned: boolean,
  hasComparisonBase: boolean,
  trustBaseGiven: boolean
): { severity: Finding['severity']; message: string } {
  const opening = `${quotedName} resolves via ${named} instead of the registry`;
  if (pinned && !hasComparisonBase) {
    return {
      severity: 'low',
      message:
        `${opening}, pinned to an immutable commit. This scan has no earlier revision to compare ` +
        'against, so it cannot tell whether the pin is new; a pin that was already here bypasses ' +
        'the integrity guarantees a registry resolution carries, but cannot change under you.',
    };
  }
  if (pinned) {
    return {
      severity: 'critical',
      message:
        `${opening}, pinned to an immutable commit. The commit cannot change under you, but this ` +
        'revision is what moved the dependency off the registry, and a fork pinned to a commit is ' +
        'still whatever that fork contains.',
    };
  }
  return {
    severity: readFrom === 'manifest' && !hasComparisonBase && !trustBaseGiven ? 'high' : 'critical',
    message:
      `${opening}, on a reference that is not a pinned commit, so the code it installs can change ` +
      'without this manifest changing.',
  };
}

// The resolvedUrl comparison below cannot reuse hostOf: its
// empty-host-to-null collapse is correct for a message but wrong for an
// equality check -- a file: URL legitimately has an empty host, so a
// registry resolution swapped for file:///tmp/payload.tgz would have both
// "hosts" fail their non-null requirement and the rule would skip itself
// entirely on exactly the resolution swap it exists to catch. The parsing
// itself lives in resolution.ts instead, because delta.ts pairs entries by
// the same notion of origin this rule judges them by, and two copies of it
// would let the delta pair two entries this check then calls different.
//
// If the message and details named the host alone, a scheme-only change
// (the origin's identity now differs, but the host string does not) would
// produce a self-contradicting message -- "resolves from host X instead of
// X" -- with details.beforeHost equal to details.afterHost, leaving no
// consumer able to tell what changed. Both report the full origin instead,
// and the detail keys are named accordingly (beforeOrigin/afterOrigin)
// rather than "Host" names for a value that can carry a scheme.
// What the two entry-comparison rules need to know about whatever produced
// the pair, so that one implementation serves both the manifest walk (a
// declared dependency's selected entries) and the lockfile walk (every
// entry, declared or not). Keeping one implementation is the point: the two
// callers disagreeing about what counts as tampering is how this check came
// to be blind to transitive entries in the first place.
interface ComparisonSubject {
  packageName: string;
  manifestPath: string;
  kind: 'added' | 'changed';
  before: LockEntry;
  after: LockEntry;
  // How many before entries this comparison is one of. One for a decided
  // pairing; more when the delta could not say which earlier entry the
  // after entry succeeds, in which case a message may only state what is
  // true of every one of them.
  candidateCount: number;
  // The entries come from a pnpm lockfile, which records a registry
  // resolution as an integrity hash alone and writes a tarball URL only
  // when it is not the registry's standard one. See impliedRegistryEntry.
  pnpmEntries?: boolean;
}

const DEFAULT_REGISTRY = 'https://registry.npmjs.org/';

// pnpm omits "tarball" from a registry entry's resolution whenever the URL
// is the registry's standard one for that name and version, so "no URL"
// does not mean "no location": it means the tarball the configured registry
// serves for name@version. Comparing a bare entry to one that has gained a
// URL as though the bare one had nowhere to compare from let an entry go
// from {integrity: A} to {integrity: B, tarball: <any host>} at the same
// version and scan clean. The implied URL is what makes that move a
// host-changed or tarball-repointed comparison like any other.
//
// Only an entry that has an integrity hash and no URL is a registry
// resolution: a pnpm git, directory, or tarball-by-URL entry carries no
// hash and no implied location, and giving it one would invent a
// registry origin for something that never came from one. The registry is
// the scope's pin if the project .npmrc has one, else its default
// registry, else the public registry -- the same precedence npm and pnpm
// apply. A registry value that does not parse as an http(s) URL implies
// nothing, which leaves the entry as it was rather than guessing.
function impliedRegistryEntry(
  entry: LockEntry,
  name: string,
  pins: Map<string, string>,
  defaultRegistry: string | null | undefined
): LockEntry {
  if (entry.resolvedUrl !== undefined || entry.integrity === undefined || entry.version === undefined) {
    return entry;
  }
  const scope = name.startsWith('@') && name.includes('/') ? name.slice(0, name.indexOf('/')) : null;
  const registry = (scope === null ? undefined : pins.get(scope)) ?? defaultRegistry ?? DEFAULT_REGISTRY;
  const base = registry.endsWith('/') ? registry : `${registry}/`;
  let parsed: URL;
  try {
    parsed = new URL(base);
  } catch {
    return entry;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return entry;
  }
  const basename = name.includes('/') ? name.slice(name.lastIndexOf('/') + 1) : name;
  return { ...entry, resolvedUrl: `${base}${name}/-/${basename}-${entry.version}.tgz` };
}

// The hosts a project legitimately fetches registry tarballs from: the two
// public registries, plus every host named by a scope pin or the default
// registry in the project .npmrc.
export function registryHostsOf(
  pins: Map<string, string>,
  defaultRegistry: string | null | undefined
): ReadonlySet<string> {
  const hosts = new Set<string>(['registry.npmjs.org', 'registry.yarnpkg.com']);
  for (const value of [...pins.values(), ...(defaultRegistry === null || defaultRegistry === undefined ? [] : [defaultRegistry])]) {
    const host = hostOf(value.includes('://') ? value : `https://${value.replace(/^\/+/, '')}`);
    if (host !== null) {
      hosts.add(host);
    }
  }
  return hosts;
}

// The path each .npmrc-named registry is mounted under, per host, for a
// registry that serves its tarballs below a path ("/api/npm/remote/"). The
// tarball-name rule strips it before reading a name out of the path, and so
// does the deny list (checks/deny.ts).
export function registryBasePathsOf(
  pins: Map<string, string>,
  defaultRegistry: string | null | undefined
): Map<string, string[]> {
  const byHost = new Map<string, string[]>();
  for (const value of [...pins.values(), ...(defaultRegistry === null || defaultRegistry === undefined ? [] : [defaultRegistry])]) {
    let parsed: URL;
    try {
      parsed = new URL(value.includes('://') ? value : `https://${value.replace(/^\/+/, '')}`);
    } catch {
      continue;
    }
    const pathname = parsed.pathname.endsWith('/') ? parsed.pathname : `${parsed.pathname}/`;
    if (pathname === '/') {
      continue;
    }
    byHost.set(parsed.host, [...(byHost.get(parsed.host) ?? []), pathname]);
  }
  return byHost;
}

const COMMIT_ID_SEGMENT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

// GitHub Packages serves an npm tarball from
// /download/@scope/name/<version>/<sha>, with no "/-/" segment.
const GITHUB_PACKAGES_PATH = /^\/download\/(?:@[^/]+\/)?[^/]+\/[^/]+\/[0-9a-f]+$/;

// A canonical "host repo" identity for a git source, so a specifier
// ("github:o/r#sha", "o/r", "git+ssh://git@github.com/o/r.git",
// "git@github.com:o/r.git") and a lockfile resolution
// ("git+ssh://git@github.com/o/r.git#sha", a codeload archive of o/r) that
// name the SAME repository compare equal, and nothing else does.
const HOSTED_SCHEME_HOSTS: Record<string, string> = {
  'github:': 'github.com',
  'gitlab:': 'gitlab.com',
  'bitbucket:': 'bitbucket.org',
  'gist:': 'gist.github.com',
  'sourcehut:': 'git.sr.ht',
};

function canonicalRepo(host: string, repoPath: string): string {
  const cleaned = repoPath.split('#')[0].replace(/^\/+/, '').replace(/\.git$/i, '').toLowerCase();
  const segments = cleaned.split('/');
  const repo = host.toLowerCase() === 'codeload.github.com' ? segments.slice(0, 2).join('/') : cleaned;
  return `${host.toLowerCase() === 'codeload.github.com' ? 'github.com' : host.toLowerCase()} ${repo}`;
}

// The identity of the source a manifest specifier declares, or null when it
// cannot be established (in which case nothing is treated as already
// reported for it).
function declaredSourceIdentity(protocol: 'git' | 'url', specifier: string): string | null {
  if (protocol === 'url') {
    try {
      const url = new URL(specifier);
      return `url ${url.host.toLowerCase()} ${url.pathname}`;
    } catch {
      return null;
    }
  }
  const lower = specifier.toLowerCase();
  for (const [scheme, host] of Object.entries(HOSTED_SCHEME_HOSTS)) {
    if (lower.startsWith(scheme)) {
      return `git ${canonicalRepo(host, specifier.slice(scheme.length))}`;
    }
  }
  const bare = specifier.replace(/^git\+/i, '');
  if (bare.includes('://')) {
    try {
      const url = new URL(bare);
      return url.host === '' ? null : `git ${canonicalRepo(url.host, url.pathname)}`;
    } catch {
      return null;
    }
  }
  const scp = /^[^@\s/:]+@([^:\s/]+):(.+)$/.exec(specifier);
  if (scp !== null) {
    return `git ${canonicalRepo(scp[1], scp[2])}`;
  }
  return `git ${canonicalRepo('github.com', specifier)}`;
}

// What a lockfile entry says about where its bytes come from, judged from
// the resolved URL alone, for an entry with nothing earlier to compare
// against. git: a git scheme, or a forge's source archive (the shape pnpm
// writes for a github dependency). url: any other source that is not a
// registry the project vouches for.
//
// An http(s) URL is judged by HOST first. A host outside the registry set
// (the two public registries plus every host the project .npmrc names) is a
// url source whatever its path looks like: the path is the one part of the
// URL an attacker chooses freely, so a registry-shaped path
// ("/name/-/file.tgz") on an unknown host proves nothing. The path shape is
// used only to grade severity (`shaped`), never to clear an entry. A
// registry that serves tarballs from any path at all (GitHub Packages, for
// one) is recognised by being named in .npmrc, which is where npm needs it
// anyway. A local file resolution is not a network source and is left alone.
function lockEntrySource(
  entry: LockEntry,
  registryHosts: ReadonlySet<string>
): { protocol: 'git' | 'url'; host: string | null; pinned: boolean; shaped: boolean; identity: string | null } | null {
  if (entry.resolvedUrl === undefined) {
    return null;
  }
  const resolution = resolutionOf(entry.resolvedUrl);
  if (resolution === null) {
    return null;
  }
  const host = resolution.host === '' ? null : resolution.host;
  const kind = resolutionKindOf(resolution);
  let parsed: URL | null = null;
  try {
    parsed = new URL(entry.resolvedUrl);
  } catch {
    parsed = null;
  }
  if (kind === 'git') {
    const pathPinned = COMMIT_ID_SEGMENT.test(parsed?.pathname.split('/').pop() ?? '');
    return {
      protocol: 'git',
      host,
      pinned: pathPinned || isCommitPinnedGitSpecifier(entry.resolvedUrl),
      shaped: false,
      identity: parsed === null || host === null ? null : `git ${canonicalRepo(host, parsed.pathname)}`,
    };
  }
  if (kind === 'url') {
    return {
      protocol: 'url',
      host,
      pinned: false,
      shaped: false,
      identity: parsed === null ? null : `url ${parsed.host.toLowerCase()} ${parsed.pathname}`,
    };
  }
  if (kind === 'registry' && !registryHosts.has(resolution.host)) {
    const shaped =
      registryTarballPackageName(entry.resolvedUrl) !== null ||
      (parsed !== null && GITHUB_PACKAGES_PATH.test(parsed.pathname));
    return {
      protocol: 'url',
      host,
      pinned: false,
      shaped,
      identity: parsed === null ? null : `url ${parsed.host.toLowerCase()} ${parsed.pathname}`,
    };
  }
  return null;
}

// Whether an entry is fetched from a registry this project names: no
// resolved URL (npm fetches the name and version from the configured
// registry) or a registry-shaped URL on one of `registryHosts`. A git, url,
// local or off-host source is not.
export function resolvesFromNamedRegistry(entry: LockEntry, registryHosts: ReadonlySet<string>): boolean {
  if (entry.resolvedUrl === undefined) {
    return true;
  }
  const resolution = resolutionOf(entry.resolvedUrl);
  return resolution !== null && resolutionKindOf(resolution) === 'registry' && registryHosts.has(resolution.host);
}

function subjectOfChange(change: DepChange, pnpmEntries: boolean): ComparisonSubject | null {
  const { before, after } = change;
  if (before === undefined || after === undefined) {
    return null;
  }
  return {
    pnpmEntries,
    packageName: change.registryName,
    manifestPath: change.manifestPath,
    kind: change.kind,
    before,
    after,
    candidateCount: 1,
  };
}

// How a message refers to the before side. A decided pairing has one, and
// says "before"; a guessed one may only describe all the candidates at
// once, since naming any single one of them would be reporting the guess.
function priorSide(subject: ComparisonSubject): string {
  return subject.candidateCount > 1
    ? `every one of the ${subject.candidateCount} earlier entries recorded under this name`
    : 'before';
}

// A comparison signal in a message: its name, and the origin folded into it
// (comparisonSignal) the way every message prints one.
function shownSignal(signal: string): string {
  const colon = signal.indexOf(':');
  return colon === -1 ? signal : `${signal.slice(0, colon)}:${shown('origin', signal.slice(colon + 1))}`;
}

// Every before entry a changed lock entry might be the successor of. One
// when the delta could decide the pairing; several when it could not.
//
// If a guessed pairing returned nothing at all here, that blanket
// suppression would be constructible: any name carrying two before entries
// -- which nested duplicates make ubiquitous in a real lockfile -- could
// be repointed to any host in one move, since giving the evil entry a
// version no candidate shares makes every narrowing step fail and every
// comparison signal go quiet. What the guess actually costs is the
// before-value a message would print, never the verdict itself: an entry
// resolving from a host none of the candidates ever resolved from has
// moved whichever one it succeeds. So each candidate is compared and a
// verdict they all reach is reported, worded in terms of what is certain.
function candidatesOfLockEntry(entryChange: LockEntryChange): LockEntry[] {
  if (entryChange.beforeCandidates !== undefined && entryChange.beforeCandidates.length > 0) {
    return entryChange.beforeCandidates;
  }
  return entryChange.before === undefined ? [] : [entryChange.before];
}

// Whether the two sides of a pair name the same place, for the purpose of
// deciding what a rewritten integrity hash means. Identical URL text is the
// easy case (and covers a pair with no resolved URL at all on either side);
// beyond that the question is the one resolution.ts answers, so that this
// rule and the delta's own pairing never disagree about what "the same
// place" is. Two URLs that differ in origin are somebody else's finding --
// host-changed, scheme-downgrade or local-source-changed, all below -- and
// a pair the engine cannot parse is neither held nor moved, so it says no.
function sameOriginPair(before: LockEntry, after: LockEntry): boolean {
  if (before.resolvedUrl === after.resolvedUrl) {
    return true;
  }
  if (before.resolvedUrl === undefined || after.resolvedUrl === undefined) {
    return false;
  }
  const beforeRes = resolutionOf(before.resolvedUrl);
  const afterRes = resolutionOf(after.resolvedUrl);
  return beforeRes !== null && afterRes !== null && beforeRes.origin === afterRes.origin;
}

// The origin, and the tarball path, of an entry whose resolved URL has
// already been established as parseable by sameOriginPair. The fallbacks
// are unreachable from that one caller and exist so neither helper widens
// its return type to null for a value the caller has already checked.
function originLabel(entry: LockEntry): string {
  const resolution = entry.resolvedUrl === undefined ? null : resolutionOf(entry.resolvedUrl);
  return resolution?.origin ?? 'unknown';
}

function pathLabel(entry: LockEntry): string {
  if (entry.resolvedUrl === undefined) {
    return 'none';
  }
  try {
    return new URL(entry.resolvedUrl).pathname;
  } catch {
    return 'unreadable';
  }
}

// Whether a pair is a same-origin REGISTRY tarball move: both sides parse,
// both name a registry resolution, the origin holds, and the PATHNAME
// differs. This is the gate for the hashless repoint branch below, and
// every clause of it earns its place.
//
// The pathname, never the raw resolved URL. A raw-string comparison fires
// on things that are not a tarball move at all: userinfo rotated on a
// private registry (`ci:OLD@` to `ci:NEW@`), a proxy's `?token=` query
// param cycling, a changed fragment. All three leave the tarball exactly
// where it was, and all three would have produced a blocking finding whose
// own reported beforePath and afterPath were byte-identical -- the
// self-contradicting output the resolutionFinding comment above already
// refuses for scheme-only changes. Gating on pathLabel, the very function
// whose output the finding reports, is what makes "the paths differ" true
// by construction rather than by hope. None of those three cases gets a
// diagnostic either: the comparison ran and reached a verdict (nothing
// moved), so there is no lost coverage to announce.
//
// Registry only, on both sides. A git-sourced resolution is hashless BY
// DESIGN -- npm writes `git+ssh://...#<sha>`, pnpm writes a codeload
// tarball -- so a commit bump under a held version satisfies every other
// precondition here. For the codeload shape the sha rides in the PATH, so
// the pathname genuinely moves and the pathname gate alone would not stop
// it: without this clause every github-dependency commit bump would file a
// blocking high, on top of the git-source finding the manifest walk already
// raises for the same dependency, and it would quietly reverse
// sourceSwapReport's deliberate demotion of a pinned git source. A git
// source's integrity is git's own, and judging it is git-source's job.
function sameOriginRegistryPathMove(before: LockEntry, after: LockEntry): boolean {
  if (before.resolvedUrl === undefined || after.resolvedUrl === undefined) {
    return false;
  }
  const beforeRes = resolutionOf(before.resolvedUrl);
  const afterRes = resolutionOf(after.resolvedUrl);
  if (beforeRes === null || afterRes === null) {
    return false;
  }
  if (beforeRes.origin !== afterRes.origin) {
    return false;
  }
  if (resolutionKindOf(beforeRes) !== 'registry' || resolutionKindOf(afterRes) !== 'registry') {
    return false;
  }
  return pathLabel(before) !== pathLabel(after);
}

function resolutionFinding(
  subject: ComparisonSubject,
  quotedName: string,
  signal: Extract<ComparisonTamperSignal, 'host-changed' | 'scheme-downgrade' | 'local-source-changed'>,
  beforeRes: Resolution,
  afterRes: Resolution
): Omit<Finding, 'fingerprint'> {
  const ambiguous = subject.candidateCount > 1;
  return {
    ruleId: 'lockfile-tamper',
    severity: 'critical',
    packageName: subject.packageName,
    message: ambiguous
      ? `${quotedName} now resolves from origin ${quoted('origin', afterRes.origin)}, which is not where ${priorSide(subject)} resolved from.`
      : `${quotedName} now resolves from origin ${quoted('origin', afterRes.origin)} instead of ${quoted('origin', beforeRes.origin)}.`,
    manifestPath: subject.manifestPath,
    details: {
      // The destination is part of the signal, so a baseline entry accepts
      // the move that was reviewed and nothing else.
      //
      // local-source-changed is the exception, and it is the stability
      // contract that makes it one rather than taste. A hostless origin IS
      // the path, and a vendored tarball's path moves on every bump of it
      // -- so folding it in would mint a new fingerprint for each bump,
      // which no baseline could ever absorb, and the rule that a value may
      // enter a signal only if it cannot move under a version bump exists
      // precisely to stop that. Both origins stay in the details, where
      // nothing hashes them.
      signal:
        signal === 'local-source-changed'
          ? comparisonSignal(signal)
          : comparisonSignal(signal, afterRes.origin),
      kind: subject.kind,
      // The before origin is one candidate's, so it is only a fact when
      // there was one candidate. Where there were several, what the
      // details can honestly carry instead is how many.
      ...(ambiguous
        ? { counterpartCandidates: subject.candidateCount }
        : { beforeOrigin: beforeRes.origin }),
      afterOrigin: afterRes.origin,
    },
  };
}

export const tamperCheck: Check = (ctx) => {
  const { delta } = ctx;
  // The format gate does not belong above everything. The manifest walk's
  // git-source and url-source findings (non-registry-source) read a
  // specifier and need no lockfile -- the audit-mode diagnostic says so, and
  // the yarn and bun loaders promise users that lockfile-backed checks fall
  // back to manifest evidence -- so gating them on a lockfile format would leave a
  // specifier rewritten to "git+https://evil/..." completely unreported in
  // a yarn, a bun, or a lockfile-less repository. The gate sits where the
  // resolution-comparison walks begin instead, which is the only part of
  // this check that needs a lockfile this tool can read.
  const comparableLockfile = delta.lockfileFormat === 'npm' || delta.lockfileFormat === 'pnpm';

  const findings: Omit<Finding, 'fingerprint'>[] = [];
  // Two DepChanges resolving to the same (manifestPath, registryName) --
  // two aliases retargeting one package that both suffer the same
  // lockfile tamper, say -- would each independently produce a finding
  // for the SAME signal, and those hash identically (the fingerprint
  // never sees which alias or manifest key produced the change). Deduped
  // on (ruleId, manifestPath, packageName, signal)
  // rather than the pair alone: this check legitimately emits several
  // DISTINCT signals for one dependency (a git-source swap that also
  // lost its integrity hash), and those must not suppress each other.
  //
  // The dedupe is also what keeps the two walks below from double-reporting
  // one fact: a tampered entry that a manifest DOES declare is reached by
  // both, produces the same signal string for the same package at the same
  // manifest path, and is reported once.
  //
  // On a collision the WORSE finding is kept, wherever it sits in the input:
  // one manifest can declare a dependency twice (two marker lines, a main
  // dependency and a dev group), and keeping the first meant a pinned line
  // above a branch line reported the dependency pinned while the same file
  // with the lines swapped reported it critical. The kept finding stays at
  // the slot the first one took, so the output order does not move either.
  const seen = new Map<string, number>();
  // The sources the specifier walk already reported, per (manifestPath,
  // package), as canonical source identities. The lockfile walk skips an
  // added entry only when its own source IS one of these -- the same repo or
  // the same url -- so a declared git dependency is not reported a second
  // time under a differently spelled signal, while a different source
  // resolved under the same name (a nested copy from another host) is still
  // reported on its own.
  const sourceReported = new Map<string, Set<string>>();
  const registryHosts = registryHostsOf(ctx.npmrcRegistryPins, ctx.npmrcDefaultRegistry);
  // A null lockfilePath says the finding has no lockfile to name at all (a
  // Python dependency, which no npm or pnpm lockfile records); undefined
  // falls back to the delta's primary lockfile.
  const report = (finding: Omit<Finding, 'fingerprint'>, lockfilePathArg?: string | null): void => {
    const lockfilePath = lockfilePathArg === null ? undefined : (lockfilePathArg ?? delta.lockfilePath);
    const signal = typeof finding.details?.signal === 'string' ? finding.details.signal : '';
    // The lockfile is part of the key: the same signal for the same package
    // in two lockfiles is two facts, and each file has to be named. So is the
    // rule id: a manifest's git source and another repository's on the same
    // host carry one signal string, and folding the lockfile's finding into
    // the manifest's would let a baseline entry for the declared source take
    // the other with it. The same source seen by both walks never gets this
    // far twice (sourceReported below).
    const key = JSON.stringify([finding.ruleId, finding.manifestPath, finding.packageName, signal, lockfilePath ?? '']);
    // A lockfile finding is a fact about that lockfile, and for a
    // transitive entry the manifest path is only an anchor -- the
    // lockfile is the file a reader has to open.
    const placed = lockfilePath === undefined ? finding : { ...finding, lockfilePath };
    const at = seen.get(key);
    if (at === undefined) {
      seen.set(key, findings.length);
      findings.push(placed);
      return;
    }
    if (worseThan(placed, findings[at])) {
      findings[at] = placed;
    }
  };

  // Diagnostics are deduplicated on the way in rather than on the way out:
  // one note per package, however many of its entries produced it. The point
  // of each of them is that a comparison did not run for that package, and
  // repeating it per entry buries the diagnostics that name something else.
  const note = (diagnostic: Diagnostic): void => {
    for (const existing of ctx.diagnostics) {
      if (existing.code === diagnostic.code && existing.message === diagnostic.message) {
        return;
      }
    }
    ctx.diagnostics.push(diagnostic);
  };

  const noteUnknownEarlier = (entryChange: LockEntryChange, outcome: string): void => {
    note(unknownEarlierEntryNote(entryChange.name, entryChange.after, entryChange.lockfilePath, outcome));
  };

  const noteUnreadableResolution = (packageName: string): void => {
    const inLockfile = delta.lockfilePath === undefined ? '' : ` in ${delta.lockfilePath}`;
    note({
      code: UNREADABLE_RESOLUTION_CODE,
      message:
        `${quotedNpmName(delta, packageName)} has a lockfile entry${inLockfile} whose resolved location could not be read ` +
        'as a URL, so the host-changed, scheme-downgrade and local-source-changed comparisons could ' +
        'not be evaluated for it',
    });
  };

  // What a guessed pairing actually cost, said out loud, in the one place
  // that can know it: a verdict some of the candidates reached and others
  // did not, dropped because reporting it would have been reporting the
  // guess. The signals are named because a reader has to be able to go and
  // look; the candidates are counted rather than named, for the same reason
  // a message may not print one candidate's origin.
  const noteSuppressedByPairing = (
    packageName: string,
    candidateCount: number,
    signals: string[]
  ): void => {
    const inLockfile = delta.lockfilePath === undefined ? '' : ` in ${delta.lockfilePath}`;
    note({
      code: AMBIGUOUS_LOCK_ENTRY_CODE,
      message:
        `${quotedNpmName(delta, packageName)}: each of the ${candidateCount} earlier entries recorded under this name` +
        `${inLockfile} could be the counterpart of a changed entry, and they do not agree about it -- ` +
        `the ${signals.map(shownSignal).join(', ')} signal held against some of them and not the others, so it was ` +
        'not reported',
    });
  };

  // Compares one before/after pair, whichever walk produced it, and hands
  // back what it found rather than reporting it directly: when the before
  // side was a guess between several candidates, the caller runs this once
  // per candidate and keeps only the verdicts all of them reached.
  const compare = (subject: ComparisonSubject): Omit<Finding, 'fingerprint'>[] => {
    const before =
      subject.pnpmEntries === true
        ? impliedRegistryEntry(subject.before, subject.packageName, ctx.npmrcRegistryPins, ctx.npmrcDefaultRegistry)
        : subject.before;
    const after =
      subject.pnpmEntries === true
        ? impliedRegistryEntry(subject.after, subject.packageName, ctx.npmrcRegistryPins, ctx.npmrcDefaultRegistry)
        : subject.after;
    const quotedName = quotedNpmName(delta, subject.packageName);
    const raised: Omit<Finding, 'fingerprint'>[] = [];
    const raise = (finding: Omit<Finding, 'fingerprint'>): void => {
      raised.push(finding);
    };

    // An integrity hash that was present and is now gone is stripping,
    // not de-escalation -- a legitimate republish keeps or updates the
    // hash, it does not remove it.
    if (before.integrity !== undefined && after.integrity === undefined) {
      raise({
        ruleId: 'lockfile-tamper',
        severity: 'critical',
        packageName: subject.packageName,
        message:
          subject.candidateCount > 1
            ? `${quotedName} had an integrity hash recorded on ${priorSide(subject)} and has none now.`
            : `${quotedName} had an integrity hash recorded before and has none now.`,
        manifestPath: subject.manifestPath,
        details: { signal: comparisonSignal('integrity-removed'), kind: subject.kind },
      });
    } else if (
      before.integrity !== undefined &&
      after.integrity !== undefined &&
      before.integrity !== after.integrity &&
      before.version === after.version &&
      sameOriginPair(before, after)
    ) {
      // A hash rewritten rather than deleted, with the version held and the
      // bytes still coming from the same place. The version has to be
      // unchanged for this to mean anything -- an ordinary bump moves the
      // version, the URL and the hash together -- and a move to a different
      // origin is already the more specific host-changed, scheme-downgrade
      // or local-source-changed finding, so this branch deliberately says
      // nothing about either. The else-if is what keeps a removed hash from
      // being reported twice.
      if (before.resolvedUrl !== after.resolvedUrl) {
        // The URL moved WITHIN the origin. This is otherwise two rules'
        // blind spot at once -- the branch above requires an unchanged
        // URL, and the resolution comparison below dismisses a path-only
        // difference on a real host as a version's tarball moving -- so
        // repointing a package at another tarball on a host the project
        // already trusts, carrying that tarball's own genuine hash, would
        // scan completely clean. One version has one tarball, and that
        // tarball has one hash: a URL and a hash that moved together while
        // the version stood still is a different artifact being installed
        // under the same name. The algorithm ladder deliberately does not
        // run here -- it forgives a rehash of the SAME bytes at the same
        // URL, which is not what this is.
        raise({
          ruleId: 'lockfile-tamper',
          severity: 'critical',
          packageName: subject.packageName,
          message: `${quotedName} still resolves to the same version from origin ${quoted('origin', originLabel(after))} as ${priorSide(subject)}, but from a different tarball with a different integrity hash.`,
          manifestPath: subject.manifestPath,
          details: {
            // The value-bearing subject is the origin the bytes come from,
            // which is the one part of this finding that cannot move under
            // a version bump. The tarball path is deliberately out of it
            // (see local-source-changed below).
            signal: comparisonSignal('tarball-repointed', originLabel(after)),
            kind: subject.kind,
            // The tarball paths, never the URLs: a resolved URL is one of
            // the places a credential can appear, and the same rule that
            // keeps a git specifier out of a finding keeps a full URL out of
            // this one. A pathname carries no userinfo.
            //
            // The before path is one candidate's, so it is only a fact when
            // there was one candidate -- the same rule resolutionFinding
            // follows for beforeOrigin. Emitting it regardless would
            // report the delta's guess about which earlier entry this one
            // succeeds as though it were a reading of the lockfile.
            ...(subject.candidateCount > 1
              ? { counterpartCandidates: subject.candidateCount }
              : { beforePath: pathLabel(before) }),
            afterPath: pathLabel(after),
          },
        });
      } else {
        // Which of the two signals a rewrite in place is (and whether it is
        // one at all) is the algorithm ladder's answer, not this branch's.
        //
        // The ladder's forgiveness of an upward rehash rests on the same URL
        // meaning the same bytes. The install reads the judged side's
        // .npmrc, so when that file differs from the comparison side's, the
        // same URL text no longer pins the bytes, and nothing is forgiven:
        // the rewrite is reported as the integrity-changed it would be
        // without the ladder.
        const laddered = integrityVerdict(before.integrity, after.integrity);
        const verdict = laddered === null && ctx.npmrcChanged === true ? 'forged' : laddered;
        if (verdict === 'forged') {
          raise({
            ruleId: 'lockfile-tamper',
            severity: 'critical',
            packageName: subject.packageName,
            message: `${quotedName} resolves to the same version from the same URL as ${priorSide(subject)}, but its integrity hash was rewritten.`,
            manifestPath: subject.manifestPath,
            details: { signal: comparisonSignal('integrity-changed'), kind: subject.kind },
          });
        } else if (verdict === 'downgraded') {
          raise({
            ruleId: 'lockfile-tamper',
            severity: 'critical',
            packageName: subject.packageName,
            message: `${quotedName} resolves to the same version from the same URL as ${priorSide(subject)}, but its integrity hash was re-recorded under a weaker algorithm.`,
            manifestPath: subject.manifestPath,
            details: { signal: comparisonSignal('integrity-downgraded'), kind: subject.kind },
          });
        }
      }
    } else if (
      before.integrity !== undefined &&
      after.integrity !== undefined &&
      before.integrity !== after.integrity &&
      before.version === after.version &&
      (before.resolvedUrl === undefined) !== (after.resolvedUrl === undefined)
    ) {
      // A hash rewritten at a held version while exactly one side names a
      // location at all. sameOriginPair cannot say "same place" about a pair
      // where one side has no URL, and the early return further down skips
      // the whole resolution comparison for such a pair, so without this
      // the rewrite was reported by nothing. (For pnpm the implied registry
      // URL usually settles the question earlier and this is not reached;
      // it remains for a pair no URL could be implied for, and for npm
      // entries that drop "resolved".) There is no location to hold
      // constant, so the algorithm ladder's forgiveness of a same-URL rehash
      // does not apply: one version has one tarball and one hash.
      //
      // The ladder may still RELABEL here, never forgive: a move to a
      // weaker algorithm is reported as integrity-downgraded, and every
      // other answer, an upward rehash included, stays integrity-changed.
      const downgraded = integrityVerdict(before.integrity, after.integrity) === 'downgraded';
      raise({
        ruleId: 'lockfile-tamper',
        severity: 'critical',
        packageName: subject.packageName,
        message: downgraded
          ? `${quotedName} resolves to the same version as ${priorSide(subject)}, but its integrity hash was re-recorded under a weaker algorithm and only one side records where the tarball comes from.`
          : `${quotedName} resolves to the same version as ${priorSide(subject)}, but its integrity hash was rewritten and only one side records where the tarball comes from.`,
        manifestPath: subject.manifestPath,
        details: {
          signal: comparisonSignal(downgraded ? 'integrity-downgraded' : 'integrity-changed'),
          kind: subject.kind,
        },
      });
    } else if (
      before.integrity === undefined &&
      before.version === after.version &&
      sameOriginRegistryPathMove(before, after)
    ) {
      // The hashless sibling of tarball-repointed above, and one rung below
      // it in certainty rather than in kind. That branch requires an
      // integrity hash on BOTH sides and reads a rewritten one as proof the
      // bytes differ; this branch is the case where the before side carried
      // no hash at all, so there is nothing to prove the move against. npm
      // writes hashless entries for some resolutions, and a partially
      // hand-edited lockfile has them, so without this the two rules'
      // blind spots compose exactly as they did for the hashed case: the
      // integrity branches all require before.integrity, and a same-origin
      // path move clears host-changed, scheme-downgrade and
      // local-source-changed alike (same host, same scheme, and for a
      // hosted URL the path is not part of the origin). The result was that
      // a held-version repoint to another tarball on a host the project
      // already trusts, on an entry that never had a hash, scanned clean.
      //
      // The version has to be unchanged for the same reason it does above --
      // an ordinary bump moves the version and the URL together -- and the
      // move has to be within one origin, because a move to a different
      // origin is already the more specific host-changed, scheme-downgrade
      // or local-source-changed finding below, which this else-if leaves to
      // them.
      //
      // What counts as a move, and which resolutions are in scope at all,
      // is sameOriginRegistryPathMove's business: the PATHNAME has to differ
      // (so a rotated credential, a proxy query param or a changed fragment
      // is not a move), and both sides have to be REGISTRY resolutions (so a
      // git or codeload source, hashless by design, is left to git-source).
      // Read the comment on that helper before widening either clause.
      //
      // High, not critical: unlike tarball-repointed there is no differing
      // hash asserting the bytes changed, only a URL that moved while the
      // version stood still and no hash that could have caught it. High
      // still blocks at the default medium gate, which is the point -- a
      // same-version repoint on a trusted host is a real supply-chain signal
      // -- but the severity does not overclaim a certainty the evidence does
      // not carry, the same honesty the ambiguous-critical escalation keeps.
      raise({
        ruleId: 'lockfile-tamper',
        severity: 'high',
        packageName: subject.packageName,
        // The polarity of this sentence is the whole finding: the branch
        // fires precisely BECAUSE there was no hash, so the message must say
        // that. An earlier draft read "the earlier entry carried an
        // integrity hash to verify the move", the exact inverse of the
        // condition, which would have told a reader the opposite of why the
        // finding exists.
        message: `${quotedName} still resolves to the same version from origin ${quoted('origin', originLabel(after))} as ${priorSide(subject)}, but from a different tarball path on the same host, and there was no integrity hash ${subject.candidateCount > 1 ? 'on any of those earlier entries' : 'recorded before'} to verify the move.`,
        manifestPath: subject.manifestPath,
        details: {
          // The value-bearing subject is the origin, exactly as
          // tarball-repointed folds it in: a host cannot move under a
          // version bump, so it satisfies the fingerprint stability
          // contract, while the tarball path (which does move) stays out of
          // the signal and lives in the details below.
          signal: comparisonSignal('tarball-repointed-unverified', originLabel(after)),
          kind: subject.kind,
          // The tarball paths, never the resolved URLs: a URL is where a
          // credential can appear, and a pathname carries none. The before
          // path is one candidate's, so it is a fact only when there was a
          // single candidate -- the same rule tarball-repointed follows for
          // beforePath.
          ...(subject.candidateCount > 1
            ? { counterpartCandidates: subject.candidateCount }
            : { beforePath: pathLabel(before) }),
          afterPath: pathLabel(after),
        },
      });
    }

    if (before.resolvedUrl === undefined || after.resolvedUrl === undefined) {
      return raised;
    }
    const beforeRes = resolutionOf(before.resolvedUrl);
    const afterRes = resolutionOf(after.resolvedUrl);
    if (beforeRes === null || afterRes === null) {
      // If this returned and said nothing: npm writes resolutions this
      // parser cannot read -- a bare relative path such as
      // "vendor/payload.tgz" is a shape it genuinely produces -- so
      // repointing an entry at one of them, with the integrity hash
      // rewritten to match, would be a silent success for an attacker. Two
      // rules this engine states outright forbid that: coverage the engine
      // cannot provide owes a diagnostic rather than silence, and a URL or
      // a hash it cannot read must never be treated as one it approved.
      //
      // The diagnostic is unconditional, because whichever way this ends
      // the host, scheme and local-source comparisons did not run for this
      // entry. The finding is what the engine can still say without them:
      // the resolution moved to or from something unreadable, and nothing
      // vouches for the bytes at the other end. An identical hash on both
      // sides does vouch for them -- the same settlement local-source-
      // changed already makes -- and an unreadable pair that did not move
      // at all has no repoint in it to report.
      noteUnreadableResolution(subject.packageName);
      const bytesVouchedFor =
        before.integrity !== undefined &&
        after.integrity !== undefined &&
        before.integrity === after.integrity;
      const somethingToGoOn =
        beforeRes !== null || afterRes !== null || before.integrity !== after.integrity;
      // Both sides unreadable, no hash on either, the version held, and the
      // location text moved: no hash proves the bytes changed, but nothing
      // vouches for them either, and the same version from a different
      // place is a different artifact. High rather than critical, for the
      // same reason as tarball-repointed-unverified. A version that moved
      // stays a diagnostic, as a bump does everywhere else in this engine.
      const heldAndHashless =
        before.integrity === undefined &&
        after.integrity === undefined &&
        before.version !== undefined &&
        before.version === after.version;
      if (
        before.resolvedUrl !== after.resolvedUrl &&
        !bytesVouchedFor &&
        (somethingToGoOn || heldAndHashless)
      ) {
        raise({
          ruleId: 'lockfile-tamper',
          severity: somethingToGoOn ? 'critical' : 'high',
          packageName: subject.packageName,
          message: `${quotedName} now resolves from a location this scan could not read as a URL, and nothing on either side vouches for the bytes it names.`,
          manifestPath: subject.manifestPath,
          // No value-bearing subject is folded into the signal, and the
          // unreadable value stays out of the details as well: an
          // unparseable string is exactly where a malformed credential
          // would survive the parsing that strips one everywhere else.
          details: { signal: comparisonSignal('resolution-unreadable'), kind: subject.kind },
        });
      }
      return raised;
    }
    // Host is checked first and takes priority over any accompanying
    // scheme change -- a host change is the more specific, more serious
    // fact regardless of which schemes are involved on either side.
    if (beforeRes.host !== afterRes.host) {
      raise(resolutionFinding(subject, quotedName, 'host-changed', beforeRes, afterRes));
      return raised;
    }
    if (beforeRes.protocol !== afterRes.protocol) {
      // A same-host scheme change is reported UNLESS it is the one
      // well-understood benign direction: a registry finishing a TLS
      // migration (http -> https) with nothing else different. Any
      // other direction -- https downgraded to http, or to any
      // non-https scheme such as git+https on the same host -- is a
      // distinct, more specific signal than a host change: the
      // resolution now travels over a channel with weaker or
      // different guarantees than the one that was already trusted.
      const benignUpgrade = beforeRes.protocol === 'http:' && afterRes.protocol === 'https:';
      if (!benignUpgrade) {
        raise(resolutionFinding(subject, quotedName, 'scheme-downgrade', beforeRes, afterRes));
      }
      return raised;
    }
    if (beforeRes.origin !== afterRes.origin) {
      // Same scheme, same host, different origin: only reachable for a
      // hostless resolution, where the path is the source. A
      // path-only difference on a real host is a version's tarball
      // moving and is not this rule's concern.
      //
      // An integrity hash present and identical on both sides settles the
      // question the path was standing in for: the bytes are the same
      // bytes, so the move is a rename or a directory reorg rather than a
      // new source. Only an absent, removed, or rewritten hash leaves the
      // path as the only evidence of what is being installed -- which is
      // when this rule has something to say.
      const bytesVouchedFor =
        before.integrity !== undefined &&
        after.integrity !== undefined &&
        before.integrity === after.integrity;
      if (!bytesVouchedFor) {
        raise(resolutionFinding(subject, quotedName, 'local-source-changed', beforeRes, afterRes));
      }
    }
    return raised;
  };

  const signalOf = (finding: Omit<Finding, 'fingerprint'>): string =>
    typeof finding.details?.signal === 'string' ? finding.details.signal : '';

  // Compares an after entry against every before entry it could be the
  // successor of, and keeps only the signals EVERY one of them produced.
  // A signal all the candidates agree on is a fact about the lockfile no
  // matter which of them this entry succeeds; a signal only some of them
  // produce would be a fact about the delta's guess, and is dropped. With
  // one candidate this is the plain comparison it always was.
  //
  // The drop and the announcement are deliberately one event, and that is
  // the whole point of this shape. Keeping them as two, in two files, would
  // mean the suppression happens here, while whether it is worth telling
  // anyone about is decided in delta.ts by a hand-written list of the
  // FACTS these comparisons read (origin, hash presence, hash equality,
  // version, URL, install-script flag), maintained alongside the rules
  // rather than derived from them. Such a list is only ever correct until
  // the next rule reads something it does not mention, and when it drifts
  // it drifts silently and in the attacker's favour: two candidates the
  // description calls identical, a verdict dropped for disagreeing, and no
  // diagnostic, because the description said there was nothing to disagree
  // about. That is exactly how a forged sha512 could hide beside a nested
  // duplicate still carrying its pre-migration sha1 -- one candidate reads
  // the rewrite as a forgery, the other as a routine sha1-to-sha512
  // rehash, and the scan would exit 0 with nothing to show.
  //
  // So nothing here predicts what the comparison will read. The comparison
  // is RUN once per candidate and the results are compared by
  // agreementAcrossCandidates, and any signal some candidate produced that
  // did not survive the intersection is announced by the same code that
  // dropped it. A rule reading a new fact cannot break this: the new fact
  // changes the results, and the results are what is being compared. Do not
  // reintroduce a key describing these rules from outside them, and do not
  // reimplement the intersection -- a local approximation gets a whole
  // cell of the truth table wrong, the same mistake install-script.ts's
  // own comment warns against.
  const certainFindings = (
    candidates: LockEntry[],
    base: Omit<ComparisonSubject, 'before' | 'candidateCount'>
  ): Omit<Finding, 'fingerprint'>[] => {
    const { agreed, dropped } = agreementAcrossCandidates(
      candidates,
      (before) => compare({ ...base, before, candidateCount: candidates.length }),
      signalOf
    );
    if (dropped.length > 0) {
      noteSuppressedByPairing(base.packageName, candidates.length, dropped.map(signalOf));
      // Diagnostics never change the exit code, and that invariant is not
      // being bent here. The problem it leaves is real though: a dropped
      // CRITICAL means some candidate said this entry was tampered with,
      // and a consumer reading only the exit code saw a clean scan. So the
      // drop is reported as what it actually is -- a finding that the
      // engine could not attribute -- at high, which blocks at the default
      // medium gate. One escalation per undecidable entry, however many
      // verdicts went undecided: they are one admission, not several.
      //
      // High rather than critical on purpose: a critical asserts the
      // tampering happened, and this cannot assert that. Drops carrying
      // nothing above high (install-script's suppressed acquisition) stay
      // diagnostic-only -- an unattributable high is not worth a blocking
      // finding of its own, and making it one would put a note on every
      // lockfile with a nested duplicate back in the gate.
      if (dropped.some((finding) => finding.severity === 'critical')) {
        agreed.push({
          ruleId: 'lockfile-tamper',
          severity: 'high',
          packageName: base.packageName,
          message:
            `${quotedNpmName(delta, base.packageName)} changed in a way that is a critical lockfile-tamper finding ` +
            `against some of the ${candidates.length} earlier entries recorded under this name and ` +
            'not against the others, and this scan cannot tell which of them it succeeds. Treat the ' +
            'entry as suspect and remove the duplicate entries so it can be judged.',
          manifestPath: base.manifestPath,
          details: {
            signal: AMBIGUOUS_CRITICAL_SIGNAL,
            kind: base.kind,
            // The candidates are counted, never named, and what could not be
            // decided is named by signal only -- the same rule that keeps one
            // candidate's origin or tarball path out of every other finding
            // this check raises.
            counterpartCandidates: candidates.length,
            undecidedSignals: dropped.map(signalOf),
          },
        });
      }
    }
    return agreed;
  };

  for (const change of delta.changes) {
    if (change.protocol === 'git' || change.protocol === 'url') {
      // If the raw specifier were echoed verbatim here, that would leak a
      // credential: a git/url specifier is exactly where one appears
      // (git+https://x-access-token:TOKEN@host/...). Only the host is
      // named, the same shape the resolvedUrl rule below already uses --
      // .host never carries userinfo the way the full specifier string
      // can. A shorthand like "github:owner/repo" has no host in its own
      // text at all, so the fallback omits the parenthetical rather than
      // falling back to the raw text.
      const host = hostOf(change.specifier);
      const named = host === null ? `a ${change.protocol} source` : `a ${change.protocol} source (${quoted('origin', host)})`;
      // A git source pinned to a full commit object id is a different fact
      // from one on a branch or a tag, and reporting both at one
      // unconditional critical hard-blocked the first commit of every
      // repository with a long-standing pinned git dependency. The
      // demotion for that is decided in sourceSwapReport, which requires
      // the absence of a comparison base as well as the pin -- read the
      // comment there before touching either input, because dropping the
      // comparison-base half turns the check's headline attack shape into
      // a non-blocking note.
      const pinned = isCommitPinnedChange(change);
      const shape = sourceSwapReport(
        'manifest',
        change.protocol,
        named,
        change.python === true ? quoted('python-source', change.registryName) : quotedNpmName(delta, change.registryName),
        pinned,
        delta.hasComparisonBase,
        ctx.trustBaseGiven === true
      );
      report({
        ruleId: NON_REGISTRY_SOURCE_RULE,
        severity: shape.severity,
        packageName: change.registryName,
        message: shape.message,
        manifestPath: change.manifestPath,
        details: {
          // Two git sources are two different facts, so the host the
          // dependency now comes from is part of the signal. A shorthand
          // with no host of its own keeps the bare signal rather than
          // borrowing the raw specifier, which is where credentials live.
          //
          // Neither the severity split nor the kind below may touch this
          // string: the fingerprint is a sha256 over exactly the rule id,
          // the package name, the manifest path and this signal, so a
          // change here would silently invalidate every stored baseline
          // holding one of these findings, entries recorded under the old
          // rule id included (baseline.ts, baselineAccepts, rebuilds those
          // from this same string).
          signal: `${change.protocol === 'git' ? 'git-source' : 'url-source'}${host === null ? '' : `:${host}`}`,
          protocol: change.protocol,
          // This walk reads a manifest specifier and nothing else (the
          // lockfile walk below raises the same two signals from a resolved
          // URL), so these are state signals: they say what a dependency
          // IS, never that anything happened between two revisions. With no
          // earlier revision behind the scan every dependency reads as
          // added, and spelling that as `added` told a first-time adopter
          // their years-old pinned dependency had just been introduced.
          // The same `present` install-script reports in that mode, for
          // the same reason. The comparison-derived signals below are
          // genuine events and keep their own kind.
          //
          // Annotated with ReportedKind so the third value is declared
          // rather than inferred from this expression: `details` is a
          // Record<string, unknown>, which would accept any string here.
          kind: (delta.hasComparisonBase ? change.kind : 'present') satisfies ReportedKind,
          host,
          // Whether the git ref is a full commit object id. The ref itself
          // is never carried: a specifier is where a credential lives.
          // git only -- a url source has no pin to record.
          ...(change.protocol === 'git' ? { commitPinned: pinned } : {}),
        },
      },
      // A Python dependency is in no npm or pnpm lockfile, so it names
      // none rather than the delta's primary one, which is unrelated to it.
      change.python === true ? null : undefined);
      const declared = declaredSourceIdentity(change.protocol, change.specifier);
      if (declared !== null) {
        const declKey = JSON.stringify([change.manifestPath, change.registryName]);
        const known = sourceReported.get(declKey) ?? new Set<string>();
        known.add(declared);
        sourceReported.set(declKey, known);
      }
    }

    const subject = comparableLockfile
      ? subjectOfChange(change, (change.lockfileFormat ?? delta.lockfileFormat) === 'pnpm')
      : null;
    if (subject !== null) {
      for (const finding of compare(subject)) {
        // The change knows which lockfile its entries were selected from;
        // with lockfiles in several directories that is not always the
        // delta's primary one.
        report(finding, change.lockfilePath ?? delta.lockfilePath);
      }
    }
  }

  // A registry tarball is the package its lockfile entry names. Judged on
  // the after entry alone, so it holds whether the version moved or not,
  // and for an added entry as much as a changed one.
  //
  // Every comparison rule above is blind to this by construction: an
  // ordinary bump moves the version, the URL and the hash together, so a
  // bump whose URL names ANOTHER package's tarball on the same trusted
  // registry ("ws" 8.22.0 to 8.22.1, resolved to flatmap-stream's tarball)
  // reads exactly like an ordinary bump, and lockEntrySource clears every
  // URL on a trusted registry host whatever its path names. npm ci installs
  // whatever "resolved" and "integrity" say, and a pull request writes
  // both. This is lockfile-lint's --validate-package-names.
  //
  // What the tarball may name (see docs/INVARIANTS.md):
  //   - packageName: the manifest's registry name when a manifest declares
  //     the key (alias targets included), else the lockfile key, which for
  //     pnpm already is the registry name;
  //   - for a changed entry, what any earlier candidate's tarball named,
  //     so an alias that was already reviewed survives a version bump;
  //   - for an ADDED entry no manifest declares, the entry's vouched
  //     lookupName: that is how npm records a transitive alias
  //     ("string-width-cjs" installed from string-width), and an added
  //     transitive entry's name is checked by nothing else either. A
  //     declared entry never gets this, because there the manifest has
  //     said what installs, and a changed entry gets it only when every
  //     earlier entry is unknown (delta.ts comparedOnlyWithUnknown, with a
  //     note), because otherwise its earlier tarball already says what it was.
  // A path on a trusted registry host that names no package is reported at
  // medium, never passed: a URL this rule cannot read is not one it
  // approved. pnpm entries with no tarball URL are the implied registry
  // tarball for their own key and have nothing to check.
  const registryBasePaths = registryBasePathsOf(ctx.npmrcRegistryPins, ctx.npmrcDefaultRegistry);
  const tarballIdentityFindings = (entryChange: LockEntryChange): Omit<Finding, 'fingerprint'>[] => {
    const { after } = entryChange;
    if (after.resolvedUrl === undefined) {
      return [];
    }
    const resolution = resolutionOf(after.resolvedUrl);
    if (resolution === null || resolutionKindOf(resolution) !== 'registry' || !registryHosts.has(resolution.host)) {
      return [];
    }
    const basePaths = registryBasePaths.get(resolution.host) ?? [];
    const kind = (delta.hasComparisonBase ? entryChange.kind : 'present') satisfies ReportedKind;
    const identity = registryTarballIdentity(after.resolvedUrl, basePaths);
    if (identity === null) {
      return [
        {
          ruleId: 'lockfile-tamper',
          severity: 'medium',
          packageName: entryChange.packageName,
          message:
            `${quotedNpmName(delta, entryChange.packageName)} resolves to a URL on the registry host ` +
            `${quoted('origin', resolution.host)} whose ` +
            'path does not have the shape of a registry tarball, so this scan cannot tell which package it ' +
            'installs. If the registry serves tarballs below a path, name that path in the project .npmrc.',
          manifestPath: entryChange.manifestPath,
          details: {
            signal: `unparseable-tarball:${resolution.host}`,
            kind,
            host: resolution.host,
            afterPath: pathLabel(after),
          },
        },
      ];
    }
    const expected = new Set<string>([entryChange.packageName]);
    for (const before of candidatesOfLockEntry(entryChange)) {
      const earlier = before.resolvedUrl === undefined ? null : registryTarballIdentity(before.resolvedUrl, basePaths);
      if (earlier !== null) {
        expected.add(earlier.name);
      }
    }
    const aliasTarget = acceptedTransitiveAliasTarget(entryChange);
    if (aliasTarget !== null) {
      if (entryChange.kind === 'changed' && !expected.has(aliasTarget) && identity.name === aliasTarget) {
        // Accepted only because the earlier entry was unknown
        // (comparedOnlyWithUnknown): say the comparison stood down.
        noteUnknownEarlier(
          entryChange,
          `its tarball names ${quoted('npm-name', aliasTarget)}, which an alias edge asks for, and was judged as an added alias`
        );
      }
      expected.add(aliasTarget);
    }
    if (!expected.has(identity.name)) {
      return [
        {
          ruleId: 'lockfile-tamper',
          severity: 'critical',
          packageName: entryChange.packageName,
          message:
            `${quotedNpmName(delta, entryChange.packageName)} resolves to the tarball of a different package, ` +
            `${quoted('npm-name', identity.name)}, on the registry host ${quoted('origin', resolution.host)}. An install would put that package's code under ` +
            `this name.`,
          manifestPath: entryChange.manifestPath,
          details: {
            // The tarball's package is the value-bearing subject: it is what
            // the reader was shown and accepts, and it cannot move under a
            // version bump. The path stays out of the signal.
            signal: `tarball-name-mismatch:${identity.name}`,
            kind,
            tarballPackage: identity.name,
            afterPath: pathLabel(after),
          },
        },
      ];
    }
    const entryVersion = after.version?.split('+')[0];
    if (
      entryVersion !== undefined &&
      identity.version !== undefined &&
      !entryVersion.includes(':') &&
      identity.version !== entryVersion
    ) {
      return [
        {
          ruleId: 'lockfile-tamper',
          severity: 'high',
          packageName: entryChange.packageName,
          message:
            `${quotedNpmName(delta, entryChange.packageName)} is recorded at version ${shown('version', entryVersion)} ` +
            `but resolves to the tarball of version ${shown('version', identity.version)} on the registry host ` +
            `${quoted('origin', resolution.host)}.`,
          manifestPath: entryChange.manifestPath,
          details: {
            signal: 'tarball-version-mismatch',
            kind,
            recordedVersion: entryVersion,
            tarballVersion: identity.version,
            afterPath: pathLabel(after),
          },
        },
      ];
    }
    return [];
  };

  // An npm entry with no usable "resolved" whose own "name" field differs from its
  // key installs the package that field names, by name and version (audit
  // 2026-10-28, B2). npm writes such a field for an alias, and records the
  // alias as an "npm:<name>@" edge in the dependent's (or the root's)
  // dependency map, or the manifest declares the alias. With neither, the
  // field is a substitution nothing asked for. The name checks judge the
  // named package either way (checks/candidates.ts); this says the swap
  // itself happened. An entry shipped inside its parent's tarball is never
  // fetched by name and is left out; a changed entry whose name field did
  // not move was already reviewed.
  const unvouchedNameFinding = (entryChange: LockEntryChange): Omit<Finding, 'fingerprint'> | null => {
    const { after } = entryChange;
    const field = after.nameField;
    if (
      (entryChange.lockfileFormat ?? delta.lockfileFormat) !== 'npm' ||
      // An empty "resolved" is no resolved to npm (review N-1: it
      // installed the name field), and one this scan cannot parse is not
      // a location it can hold the entry to either.
      (after.resolvedUrl !== undefined && after.resolvedUrl.trim() !== '' && resolutionOf(after.resolvedUrl) !== null) ||
      after.inBundle === true ||
      field === undefined ||
      field === entryChange.name ||
      field === entryChange.packageName ||
      (entryChange.aliasTargets ?? []).includes(field) ||
      candidatesOfLockEntry(entryChange).some((before) => before.nameField === field)
    ) {
      return null;
    }
    return {
      ruleId: 'lockfile-tamper',
      severity: 'medium',
      packageName: entryChange.packageName,
      message:
        `${quotedNpmName(delta, entryChange.packageName)} records "name": ${quoted('npm-name', field)} and no ` +
        `resolved location, so an install fetches ${quoted('npm-name', field)} and puts it under this name, and nothing in the lockfile or a manifest asks ` +
        'for that alias.',
      manifestPath: entryChange.manifestPath,
      details: {
        signal: `name-field-unvouched:${field}`,
        kind: (delta.hasComparisonBase ? entryChange.kind : 'present') satisfies ReportedKind,
        namedPackage: field,
        afterPath: pathLabel(after),
      },
    };
  };

  // Every entry the lockfile diff produced, whether or not any
  // manifest declares it, and however many entries share one name.
  if (comparableLockfile) {
    for (const entryChange of delta.lockEntryChanges) {
      for (const finding of tarballIdentityFindings(entryChange)) {
        report(finding, entryChange.lockfilePath);
      }
      const unvouched = unvouchedNameFinding(entryChange);
      if (unvouched !== null) {
        report(unvouched, entryChange.lockfilePath);
      }
      const candidates = candidatesOfLockEntry(entryChange);
      // A git entry whose every earlier candidate is a git source of another
      // repository installs code from a repository this revision introduced,
      // whatever host they share, so it gets the added entry's source check
      // too. The identity is the host and repository path without the
      // commit (canonicalRepo), so a commit bump of the same repository is
      // not a move.
      const afterSource = lockEntrySource(entryChange.after, registryHosts);
      const gitRepositoryMoved =
        afterSource !== null &&
        afterSource.protocol === 'git' &&
        afterSource.identity !== null &&
        candidates.length > 0 &&
        candidates.every((before) => {
          const earlier = lockEntrySource(before, registryHosts);
          return (
            earlier !== null && earlier.protocol === 'git' && earlier.identity !== null && earlier.identity !== afterSource.identity
          );
        });
      // A changed entry whose earlier entries are all unknown (no resolved,
      // no integrity, no flag) has no host to compare against either, so it
      // gets the added entry's source check as well as the comparisons.
      if (candidates.length === 0 || comparedOnlyWithUnknown(entryChange) || gitRepositoryMoved) {
        // An added entry has nothing to compare against, but where it
        // comes from is still a fact about it. A changed entry that moved
        // to a git or non-registry source is caught by the comparisons
        // below (host-changed and friends); an ADDED one, most often a
        // transitive dependency nobody declared, was reported by nothing.
        const source = afterSource;
        const declaredKey = JSON.stringify([entryChange.manifestPath, entryChange.packageName]);
        // Skipped only when the declaration's own reported source is THIS
        // source. Matching on the package name alone would let one declared
        // git dependency silence every other source resolved under that
        // name, such as a nested copy fetched from an attacker's host.
        const alreadyReported =
          source?.identity !== null &&
          source?.identity !== undefined &&
          (sourceReported.get(declaredKey)?.has(source.identity) ?? false);
        if (source !== null && !alreadyReported) {
          const pinned = source.pinned;
          const named = source.host === null ? `a ${source.protocol} source` : `a ${source.protocol} source (${quoted('origin', source.host)})`;
          const shape =
            source.protocol === 'git'
              ? sourceSwapReport(
                  'lockfile',
                  'git',
                  named,
                  quotedNpmName(delta, entryChange.packageName),
                  pinned,
                  delta.hasComparisonBase,
                  ctx.trustBaseGiven === true
                )
              : {
                  // A registry-shaped path on a host the project does not
                  // vouch for is graded down, because a private registry
                  // looks exactly like this; anything else is not.
                  severity: (source.shaped ? 'high' : 'critical') as Finding['severity'],
                  message:
                    `${quotedNpmName(delta, entryChange.packageName)} resolves from ${named}, a host that is not a registry ` +
                    'this project names, and nothing on this scan vouches for the bytes it serves. If ' +
                    'it is a private registry you use, declare its host in the project .npmrc (a ' +
                    '"registry=" line for the default registry, or an "@scope:registry=" line for a ' +
                    'scoped package) and it will be recognised.',
                };
          report(
            {
              ruleId: 'lockfile-tamper',
              severity: shape.severity,
              packageName: entryChange.packageName,
              message: shape.message,
              manifestPath: entryChange.manifestPath,
              details: {
                // The same signal strings the specifier walk uses, under this
                // walk's own rule id. The host is
                // the resolved URL's own, never the URL (a resolved URL is
                // where a credential can appear).
                signal: `${source.protocol === 'git' ? 'git-source' : 'url-source'}${source.host === null ? '' : `:${source.host}`}`,
                protocol: source.protocol,
                kind: (delta.hasComparisonBase ? entryChange.kind : 'present') satisfies ReportedKind,
                host: source.host,
                ...(source.protocol === 'git' ? { commitPinned: pinned } : {}),
              },
            },
            entryChange.lockfilePath
          );
        }
        if (candidates.length === 0) {
          continue;
        }
      }
      const certain = certainFindings(candidates, {
        packageName: entryChange.packageName,
        manifestPath: entryChange.manifestPath,
        kind: entryChange.kind,
        after: entryChange.after,
        pnpmEntries: (entryChange.lockfileFormat ?? delta.lockfileFormat) === 'pnpm',
      });
      for (const finding of certain) {
        // The entry knows which lockfile it came from; with several at one
        // root that is not always the delta's primary one.
        report(finding, entryChange.lockfilePath);
      }
    }
  }

  // Lockfile shapes npm would act on with no hasInstallScript flag in sight.
  // Neither is a comparison of resolutions, so neither sits behind the gate
  // above: an npm file beside a primary lockfile of another format is still
  // one an install may honour. Reported here rather than under install-script
  // because a command written into the lockfile is a fact about the lockfile,
  // not about a package, and allow does not cover lockfile-tamper.
  for (const { lockfilePath, entryPath, name, valueHash } of delta.lockfileScriptKeys ?? []) {
    report(
      {
        ruleId: 'lockfile-tamper',
        severity: 'critical',
        packageName: name,
        message:
          `${quoted('lockfile-key', entryPath)} in ${lockfilePath} carries its own "scripts" key. npm never writes that key and ` +
          'runs lifecycle scripts from it at install, so the commands come from whoever edited this ' +
          'lockfile, not from the package, and the entry\'s integrity hash does not cover them.',
        manifestPath: lockfilePath,
        details: {
          // Per path: two copies of one name are two edits. Per value, by
          // hash: a baseline accepts these commands, not whatever replaces them.
          signal: `lockfile-scripts-key:${entryPath}:${valueHash}`,
          kind: (delta.hasComparisonBase ? 'changed' : 'present') satisfies ReportedKind,
          lockfileEntry: entryPath,
        },
      },
      lockfilePath
    );
  }
  // A hasInstallScript value npm would not write: a forged field, critical as
  // the location shape below is. A truthy one is already read as flagged
  // (lockfiles/npm.ts installFlagSet), so the install-script rule judges it as
  // it would a true; this finding says the field itself was edited, whichever
  // way npm reads it.
  for (const { lockfilePath, entryPath, name, valueHash } of delta.lockfileInstallFlagShapes ?? []) {
    report(
      {
        ruleId: 'lockfile-tamper',
        severity: 'critical',
        packageName: name,
        message:
          `${quoted('lockfile-key', entryPath)} in ${lockfilePath} carries a "hasInstallScript" value that is not a boolean. npm ` +
          'only ever writes true there or leaves the field out, and reads the field by truthiness, so ' +
          'whoever edited this lockfile decided whether this entry is treated as running an install ' +
          'script. Regenerate the lockfile with npm.',
        manifestPath: lockfilePath,
        details: {
          signal: `lockfile-install-flag-shape:${entryPath}:${valueHash}`,
          kind: (delta.hasComparisonBase ? 'changed' : 'present') satisfies ReportedKind,
          lockfileEntry: entryPath,
        },
      },
      lockfilePath
    );
  }
  for (const { lockfilePath, entryPath, name, valueHash, fields } of delta.lockfileUnreadLocations ?? []) {
    report(
      {
        ruleId: 'lockfile-tamper',
        severity: 'critical',
        packageName: name,
        message:
          `${quoted('lockfile-key', entryPath)} in ${lockfilePath} states where it installs from in a form dep-guard cannot judge ` +
          `(${fields.map((field) => UNREAD_LOCATION_WORDS[field]).join('; ')}), so its source was not checked. ` +
          'Regenerate the lockfile with npm.',
        manifestPath: lockfilePath,
        details: {
          signal: `lockfile-location-shape:${entryPath}:${valueHash}`,
          kind: (delta.hasComparisonBase ? 'changed' : 'present') satisfies ReportedKind,
          lockfileEntry: entryPath,
          fields,
        },
      },
      lockfilePath
    );
  }
  for (const { lockfilePath, lockfileVersion } of delta.lockfileVersionMismatches ?? []) {
    report(
      {
        ruleId: 'lockfile-tamper',
        severity: 'high',
        packageName: lockfilePath,
        message:
          `${lockfilePath} has a "packages" map beside lockfileVersion ${shown('lockfile-version', lockfileVersion)}. npm writes that ` +
          'map only at version 2 or above, and below that it reads every package\'s own scripts at install, ' +
          'so any package here may run one whatever its hasInstallScript flag says. Regenerate the ' +
          'lockfile with npm.',
        manifestPath: lockfilePath,
        details: {
          signal: 'lockfile-version-mismatch',
          kind: (delta.hasComparisonBase ? 'changed' : 'present') satisfies ReportedKind,
          lockfileVersion,
        },
      },
      lockfilePath
    );
  }

  return findings;
};
