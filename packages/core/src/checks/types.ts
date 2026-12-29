import type { Corpus } from '../corpus.js';
import type { DependencyDelta } from '../delta.js';
import type { ParsedLockfile } from '../lockfiles/types.js';
import type { ParsedManifest } from '../manifest.js';
import type { PythonIndexRule } from '../python-sources.js';
import type { PythonLockfile } from '../python-types.js';
import type { LockfileInventoryEntry, ProjectClassification } from '../state.js';
import type { Diagnostic, FailOn, Finding } from '../types.js';

// One side of a scan in full: every manifest, every npm and pnpm lockfile
// (extras and further documents included), every Python lockfile, every
// file with a lockfile name whether read or not, and which manifests are
// projects.
export interface JudgedSide {
  manifests: readonly ParsedManifest[];
  lockfiles: readonly ParsedLockfile[];
  pythonLockfiles: readonly PythonLockfile[];
  lockfileInventory: readonly LockfileInventoryEntry[];
  projects?: ProjectClassification;
  // RepoState.manifestDigests of this side; absent reads as unknown.
  manifestDigests?: ReadonlyMap<string, string>;
}

// The resolved user configuration every check reads.
//
// config.ts owns the file format, the local overlay, and the validation
// that rejects unknown keys. It re-exports this interface rather than
// declaring a second copy, because the checks were written against these
// keys first and two declarations would drift.
export interface ResolvedConfig {
  failOn: FailOn;
  allow: string[]; // exact names or '@scope/*' patterns, silences any finding for that package
  internalScopes: string[]; // '@acme'
  internalPrefixes: string[]; // 'acme-'
  extraAliases: Record<string, string[]>;
  ignorePaths: string[];
  online: boolean; // turns on the registry-backed checks in packages/core/src/online/
  // The publish-age check's floor, in days (online/publish-age.ts). A
  // resolved version published less than this many days ago -- or with a
  // future-dated publish timestamp, at any floor including zero -- is a
  // finding. Lets a repository align dep-guard's "too new to trust"
  // judgment with its own Dependabot minimum-release-age cooldown (#58).
  minAgeDays: number;
  // Exact `name@version` strings the publish-age check skips, recording a
  // `publish-age-allowed` diagnostic naming the entry rather than dropping
  // it in silence. Deliberately name@version, not a bare name, and
  // deliberately an EXACT version, not a semver range (config.ts's
  // isValidNameAtVersionEntry rejects both a bare name and a range like
  // "^1.2.3" or "1.x" at load time): either one would keep silencing every
  // future version matching it, which is a much bigger door than the one
  // this list is for -- a reviewed exception for one specific fresh
  // release.
  minAgeAllow: string[];
  // The per-run online wall-clock budget, in milliseconds (issue #75).
  // Undefined means "not set here" -- config.ts never fills in a default,
  // because the right default depends on the run shape (a commit hook vs. a
  // --base/--trust-base pull-request run), a decision scan.ts's
  // resolveOnlineBudgetMs makes, not this file. Only matters alongside
  // `online: true` or the CLI's --online; see online/deadline.ts for the
  // two defaults and docs/INVARIANTS.md's "one wall clock" section for why
  // one budget covers every online step in a run rather than one per
  // request.
  onlineBudgetMs?: number;
  // "fail" (the default when absent) or "note": whether a --base or
  // --trust-base run exits 2 when a candidate name was left unchecked by
  // an online step (online/unchecked.ts). Optional so a hand-built config
  // in a test need not name it.
  onlineUnchecked?: 'fail' | 'note';
  // "PATH:BLOBID" entries, each acknowledging one exact set of bytes for
  // one root lockfile so the lockfile downgrade rule lets it through (see
  // delta.ts). Read from the comparison side's config only. Optional so a
  // hand-built config in a test need not name it; loadConfig always sets it.
  acknowledgedLockfiles?: string[];
  // Packages this repository refuses, by name, scope or exact version
  // (checks/deny.ts). Optional so a hand-built config in a test need not
  // name it; loadConfig always sets it, to [] when absent. Which side's
  // list a run applies is decided in scan.ts (docs/configuration.md).
  deny?: DenyEntry[];
  // "fail" (the default when absent) or "note": whether a pull-request run
  // with a non-empty deny list exits 2 when an install lockfile cannot be
  // read, or a project with declared dependencies has no read lockfile.
  denyUnreadLockfiles?: 'fail' | 'note';
  // "PATH:BLOBID" entries, each accepting one exact set of bytes of one
  // lockfile the deny list cannot read, so that lockfile alone is a note
  // rather than a could-not-run. Read from the comparison side only (the
  // trust base, else the --base ref, else HEAD for --staged), never from
  // the tree being judged. Optional so a hand-built config need not name it.
  denyUnreadAcknowledged?: string[];
}

// One deny entry as validated by config.ts. `name` is an exact npm name, an
// "@scope/*" wildcard, or "pypi:<name>". `versions`, npm only, lists exact
// versions; absent means every version. `reviewBy` asks for a review on that
// date and never lifts the ban.
export interface DenyEntry {
  name: string;
  reason: string;
  versions?: string[];
  reviewBy?: string;
}

// Everything a check may read, plus one thing it may write.
//
// `diagnostics` is a sink, not an input: a check that has to decline a
// dependency for a reason the user should hear about (a malformed npm:
// alias with no target, say) pushes a Diagnostic here rather than
// inventing a finding for a package it cannot name. The Check signature
// returns findings only, so the sink is how "I looked at this and could
// not judge it" reaches the run block. The orchestrator de-duplicates the
// sink, since two checks looking at the same malformed dependency report
// the same one fact.
export interface CheckContext {
  corpus: Corpus;
  config: ResolvedConfig;
  delta: DependencyDelta;
  npmrcRegistryPins: Map<string, string>;
  // The project .npmrc's unscoped default registry, or null/absent when it
  // has none. Optional (rather than required like npmrcRegistryPins above)
  // so the many existing check-unit-test CheckContext literals that never
  // touch publish-age's pnpm-integrity-only case do not all need updating
  // for a field only online/publish-age.ts's isNonPublicResolution reads;
  // every real caller (scan.ts's runChecks) sets it. See RepoState's own
  // field of the same name in state.ts for why this exists at all.
  npmrcDefaultRegistry?: string | null;
  // True when the project .npmrc on the side being judged differs from the
  // one on any comparison side (added, removed or changed). The install
  // reads the judged side's .npmrc, so the same resolved URL is no longer
  // evidence of the same bytes, and the tamper check stops forgiving an
  // upward rehash. Absent reads as false; scan.ts always sets it.
  npmrcChanged?: boolean;
  // True when the run named a trust base (--trust-base), with or without
  // --base. scan.ts sets it from the one fact it keeps for that, whether the
  // trusted controls were loaded. A --trust-base run with no --base leaves
  // delta.hasComparisonBase false, yet it is a pull-request run, so the
  // tamper check reads this to keep an unpinned manifest source critical
  // there (sourceSwapReport). Absent reads as false; scan.ts always sets it.
  trustBaseGiven?: boolean;
  // The Python index skip rule (python-sources.ts), built by scan.ts from
  // the run's control inputs: the trust base's index declarations on a
  // --trust-base run, the judged side's otherwise. Absent on a hand-built
  // context, which then skips no Python name.
  pythonIndex?: PythonIndexRule;
  // The whole judged side, for the one check that judges every entry rather
  // than what the change moved: the deny list (checks/deny.ts). Set by
  // scan.ts from the side under judgment; absent on a hand-built context,
  // and the deny check then reports nothing.
  judged?: JudgedSide;
  // Set on a --base or --trust-base run only: the trusted reference side's
  // manifests and Python lockfiles (the trust base, else the --base side),
  // or empty when that side has none. When the judged listing found a
  // setup.cfg or setup.py name, the names those files define on the same
  // ref are appended as names-only records (scan.ts). online/local-names.ts reads it to
  // tell a name the base already defines locally from one only the head
  // claims. Absent on a plain run, which has no side to trust over the tree.
  // npmLinksByDir is that side's confirmed npm workspace links, keyed by
  // lockfile directory (RepoState.workspaceLocalNamesByDir).
  localReference?: {
    manifests: readonly ParsedManifest[];
    pythonLockfiles: readonly PythonLockfile[];
    npmLinksByDir?: ReadonlyMap<string, ReadonlySet<string>>;
  };
  // Every package.json, pyproject.toml, setup.cfg and setup.py in the
  // repository's working-tree listing (tracked, or untracked and not
  // ignored), whatever the scan prefix and skip list,
  // parsed for names only
  // (git-source.ts, listLocalNameManifests). online/local-names.ts reads it
  // to WITHHOLD names; it never confirms a name and is never judged.
  localListing?: readonly ParsedManifest[];
  diagnostics: Diagnostic[];
  // A second write-only sink, alongside `diagnostics`. A check that drops a
  // would-be finding because an `allow` entry covers the package pushes the
  // package name here (via allowClears in allow.ts), so an allow entry --
  // the user's earlier decision, exactly like a baseline or ignorePaths
  // entry -- leaves a trace in the report instead of the finding simply
  // being absent. scan() de-duplicates these into a count of distinct names
  // cleared, printed even at zero like suppressed and ignored.
  allowed: string[];
}

// Fingerprints are computed centrally so that every rule hashes the same
// fields the same way; a check never sets one.
export type Check = (ctx: CheckContext) => Omit<Finding, 'fingerprint'>[];
