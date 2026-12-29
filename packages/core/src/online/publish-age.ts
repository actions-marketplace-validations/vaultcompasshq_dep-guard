// The minimum-publish-age check (issue #58): lets a repository align
// dep-guard's "too new to trust" judgment with its own Dependabot
// minimum-release-age cooldown, rather than only ever answering that
// question through registered-squat's hardcoded thirty-day/fifty-download
// window, which exists to catch a squatted NAME, not to express a general
// age-acceptance policy.
//
// What this inspects, and why it reads the lockfile diff rather than
// candidates.ts's newRegistryNames: candidates.ts answers "which manifest
// dependency names are new", which is the right question for existence and
// typosquat (name-based checks). This check answers a different one --
// "which RESOLVED VERSIONS are new" -- because a manifest range can stay
// unchanged while `npm update` moves the lockfile to a fresh release, and
// that fresh release is exactly the case a minimum-publish-age policy
// exists to catch. delta.ts's lockEntryChanges already answers this
// question on its own terms, independently of what any manifest declares:
// it is every lockfile entry ADDED or CHANGED relative to the before side
// in base mode, and -- because diffLockEntries treats every entry as
// "added" when there is no before lockfile to compare against -- every
// resolved entry in the lockfile in audit mode, with no special-casing
// needed here for either mode. It also already excludes every npm
// workspace-local entry (lockfiles/npm.ts never adds a `link: true` entry
// to its `entries` map), so no separate workspace filter is needed the way
// candidates.ts needs one.
//
// Reuses the shared registry client (registry-client.ts's fetchPackument,
// via scan.ts's cache wrapper) rather than a second HTTP path, exactly the
// way registered-squat and unknown-package do, and degrades to
// could-not-run-for-this-check on a registry error rather than a silent
// pass or a fabricated finding, per docs/INVARIANTS.md's online-degrade
// rule.

import type { CheckContext } from '../checks/types.js';
import { isInternalName } from '../checks/allow.js';
import { scopeOf } from '../checks/confusion.js';
import { boundedNpmErrorText, npmNameKind, quotedNpmName, quotedRelease } from '../quoting.js';
import { originOf } from '../resolution.js';
import type { Diagnostic, Finding } from '../types.js';
import type { OnlineDeadline } from './deadline.js';
import { ONLINE_DEADLINE_CODE, deadlineDiagnosticMessage } from './deadline.js';
import { npmLocalReason, withholdLocalName } from './local-names.js';
import { isNonPublicName, PUBLIC_REGISTRY_ORIGIN } from './registry-scope.js';
import { unreachable, type UncheckedSink } from './unchecked.js';

export interface PublishAgeDeps {
  // `versions` names exactly the resolved versions this call needs an
  // answer for, so a cached implementation (scan.ts's
  // cachedFetchPackumentVersionTimes) can tell a genuinely stale cache
  // entry -- one missing a version this call is asking about -- from one
  // that simply has nothing new to say, and refetch live only for the
  // former. See scan.ts's cache-fail-open note (issue found in review of
  // #58) for why this parameter exists at all.
  fetchPackument(
    name: string,
    versions: string[]
  ): Promise<{ versionTimes: Record<string, string> } | null>;
}

interface Candidate {
  // Identity: what this finding reports under, and what dedupes and
  // allow-list keys are built from. Always entryChange.packageName -- the
  // lockfile key or a manifest-declared alias target, never anything the
  // lockfile entry itself merely claims (see delta.ts and
  // lockfiles/types.ts's LockEntry.lookupName for why).
  name: string;
  // What is actually sent to the registry. Equal to `name` for the
  // overwhelming majority of entries; differs only when the entry carries a
  // lookupName the resolved URL vouched for (a transitive npm: alias --
  // issue #69). Never read by anything other than the fetchPackument call
  // below.
  lookupName: string;
  version: string;
  manifestPath: string;
}

// One candidate per (manifestPath, name, lookupName, version) quadruple.
// `lookupName` has to be part of this key, not just `name`: npm stores
// several entries under one lockfile key at different nesting paths
// (lockfiles/types.ts's entries-map comment -- a nested duplicate is
// ordinary, and every one of them shares the outer key's installed name),
// so two GENUINELY DIFFERENT entries can share (manifestPath, name,
// version) while resolving to two different real packages. Deduping on
// the three-part key alone silently dropped whichever one lost the `seen`
// race -- and a nested decoy sharing a real entry's key, version, and
// manifest path while vouching for an unrelated package's name (issue #69,
// round 3) turned that silent drop into a bypass: the real entry's own
// candidate never existed, so it was never asked about and never checked.
// With `lookupName` in the key, the real entry and the decoy are two
// candidates, each looked up under its own name.
function dedupeKey(candidate: Candidate): string {
  return JSON.stringify([candidate.manifestPath, candidate.name, candidate.lookupName, candidate.version]);
}

// True when a lockfile entry must never be sent to the public registry.
// Three grounds, checked in this exact order, because the order is what
// keeps a public pin from overriding a more specific fact:
//
// 1. A PRIVATE scope pin decides unconditionally, regardless of what the
//    resolvedUrl says (registry-scope.ts's isNonPublicName reads
//    ctx.npmrcRegistryPins by the PIN'S OWN ORIGIN, shared with
//    unknown-package and registered-squat). A name the project has
//    declared private by its own .npmrc must never reach the public
//    registry through this check regardless of what a possibly-mismatched
//    resolution says (confusion.ts's pin-mismatch rule is what judges that
//    mismatch itself; this check simply must not act on a name that
//    mismatch could apply to).
// 2. Otherwise -- no pin for this scope, or a pin that names the PUBLIC
//    registry -- a resolvedUrl, when present, decides by its own origin.
//    This is the regression an earlier version of this rule had (found in
//    independent review): a public pin used to skip the resolvedUrl check
//    entirely and defer straight to isNonPublicName, so a scope pinned to
//    the public registry sent a name to the wire even when its resolvedUrl
//    actually named a PRIVATE host -- the pin said nothing about where the
//    entry in hand actually came from, and a present resolvedUrl is always
//    the more specific fact.
// 3. Only with NO resolvedUrl at all does the pin (already established
//    absent or public here) or the project default registry decide, via
//    isNonPublicName -- pnpm's ordinary case: lockfiles/pnpm.ts only ever
//    sets resolvedUrl from a resolution's own `tarball` field, and an
//    ordinary registry install has none, so an undefined resolvedUrl says
//    nothing about origin on its own and the project .npmrc's unscoped
//    default registry is the only signal left to judge it. See the docs
//    note on isNonPublicResolution in README.md and docs/INVARIANTS.md for
//    what a repository relying on a USER-level ~/.npmrc or
//    npm_config_registry instead has to configure, since neither of those
//    reaches this function (or isNonPublicName) at all.
function isNonPublicResolution(ctx: CheckContext, name: string, resolvedUrl: string | undefined): boolean {
  const scope = scopeOf(name);
  const pin = scope !== null ? ctx.npmrcRegistryPins.get(scope) : undefined;
  if (pin !== undefined && originOf(pin) !== PUBLIC_REGISTRY_ORIGIN) {
    return true;
  }
  if (resolvedUrl !== undefined) {
    return originOf(resolvedUrl) !== PUBLIC_REGISTRY_ORIGIN;
  }
  return isNonPublicName(ctx, name);
}

function lockfileDir(lockfilePath: string): string {
  const slash = lockfilePath.lastIndexOf('/');
  return slash === -1 ? '' : lockfilePath.slice(0, slash);
}

function collectCandidates(ctx: CheckContext, diagnostics: Diagnostic[], unchecked: UncheckedSink): Candidate[] {
  const seen = new Set<string>();
  const candidates: Candidate[] = [];
  for (const entryChange of ctx.delta.lockEntryChanges) {
    const version = entryChange.after.version;
    if (version === undefined) {
      // No resolved version to ask the registry about at all -- a git or
      // url source, say, which the tamper check's git-source and url-source
      // signals already cover.
      continue;
    }
    const name = entryChange.packageName;
    // lockfiles/npm.ts never puts a workspace-local entry in `entries`, so
    // an entry under a name a read lockfile links is a registry install of
    // that name. It is withheld, never silently skipped, and only a link in
    // this entry's OWN lockfile directory counts (the per-directory rule
    // candidates.ts isWorkspaceLocal applies): the union of every
    // directory's links let a head-added link in one directory downgrade a
    // registry install in another. The entry is a registry install, so it
    // is never itself evidence: on a pull-request run the name is
    // confirmed only when the TRUSTED reference side already links it in
    // the same lockfile directory; a link only the head adds, beside a
    // registry-resolved entry of the same name, confirms nothing.
    const byDir = ctx.delta.workspaceLocalNamesByDir;
    const linkedHere =
      byDir === undefined
        ? ctx.delta.workspaceLocalNames.has(name)
        : byDir.get(lockfileDir(entryChange.lockfilePath))?.has(name) === true;
    if (linkedHere) {
      const referenceLinked =
        ctx.localReference?.npmLinksByDir?.get(lockfileDir(entryChange.lockfilePath))?.has(name) === true;
      withholdLocalName(
        ctx,
        name,
        'npm',
        'publish-age',
        npmLocalReason(ctx, name) ?? `linked as a workspace package by ${entryChange.lockfilePath}`,
        diagnostics,
        unchecked,
        { npmLink: referenceLinked }
      );
      continue;
    }
    if (isInternalName(name, ctx.config.internalScopes, ctx.config.internalPrefixes)) {
      // A private package name is not something this tool may put on the
      // wire to a public registry just to price a heuristic -- the same
      // reasoning registered-squat.ts spells out at length for its own
      // candidate filter.
      continue;
    }
    if (isNonPublicResolution(ctx, name, entryChange.after.resolvedUrl)) {
      // Internal scopes/prefixes are a name-shaped declaration a user has
      // to remember to configure; a private origin or an .npmrc scope pin
      // is the SAME fact stated by the lockfile and the project's own
      // registry configuration instead, and this check must not depend on
      // the user having also listed the name under internalScopes. Visible
      // rather than silent, the same reason the two "note" outcomes below
      // are diagnostics now: a reader can tell "this was never asked
      // about" from "nothing needed checking".
      diagnostics.push({
        code: 'publish-age-private-origin-skipped',
        message: `publish-age: ${quotedNpmName(ctx.delta, name)} did not resolve from the public npm registry (or its scope is pinned to another registry in .npmrc), so it was not sent to the registry for a publish-age check`,
      });
      continue;
    }
    // lookupName is a lookup hint ONLY -- see the Candidate field comment
    // above and lockfiles/types.ts's LockEntry.lookupName. Every skip
    // decision above this line judges `name` (identity), never this value,
    // on purpose: an entry whose declared name is internal or privately
    // pinned must not be sent to the wire under some OTHER name either.
    const lookupName = entryChange.after.lookupName ?? name;
    // A name the repository defines itself is never sent, under either
    // name, and is unchecked rather than cleared (online/local-names.ts).
    const localName = [name, lookupName].find((candidateName) => npmLocalReason(ctx, candidateName) !== null);
    if (localName !== undefined) {
      withholdLocalName(ctx, name, 'npm', 'publish-age', npmLocalReason(ctx, localName) ?? '', diagnostics, unchecked);
      continue;
    }
    const candidate: Candidate = { name, lookupName, version, manifestPath: entryChange.manifestPath };
    const key = dedupeKey(candidate);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    candidates.push(candidate);
  }
  return candidates;
}

function ageInDays(iso: string, now: () => number): number {
  const published = Date.parse(iso);
  if (Number.isNaN(published)) {
    // A malformed timestamp is something this check could not establish,
    // not evidence of anything -- Infinity means "never flags", the same
    // defensive choice registered-squat.ts's own ageInDays makes for the
    // same reason.
    return Infinity;
  }
  return (now() - published) / (1000 * 60 * 60 * 24);
}

function buildMessage(
  release: string,
  publishedAtIso: string,
  ageDays: number,
  minAgeDays: number
): string {
  if (ageDays < 0) {
    return (
      `${release} has a publish timestamp of ${publishedAtIso}, which is in the ` +
      `future; the configured minimum publish age is ${minAgeDays} day(s), so any future-dated ` +
      'publish is refused regardless of the floor.'
    );
  }
  return (
    `${release} was published ${publishedAtIso}, ${Math.floor(ageDays)} day(s) ago, ` +
    `which is below the configured minimum publish age of ${minAgeDays} day(s).`
  );
}

/**
 * The minimum-publish-age check. Runs only under --online (gated the same
 * way as the other three online checks, in scan.ts's enrichOnline), over
 * every added-or-changed resolved dependency in base mode and every
 * resolved dependency in audit mode (see the module comment above for why
 * ctx.delta.lockEntryChanges already answers both without branching on
 * ctx.delta.hasComparisonBase here).
 */
export async function findPublishAgeFindings(
  ctx: CheckContext,
  deps: PublishAgeDeps,
  diagnostics: Diagnostic[],
  deadline: OnlineDeadline,
  now: () => number = Date.now,
  unchecked: UncheckedSink = () => {}
): Promise<Omit<Finding, 'fingerprint'>[]> {
  const candidates = collectCandidates(ctx, diagnostics, unchecked);
  if (candidates.length === 0) {
    return [];
  }

  const allowSet = new Set(ctx.config.minAgeAllow);
  const minAgeDays = ctx.config.minAgeDays;

  // Grouped by LOOKUP TARGET (lookupName), not by identity and not by
  // (name, version): one packument carries every version's publish
  // timestamp, so a package appearing at several versions across a
  // monorepo's manifests -- or, after dedupeKey above, even just at
  // several manifestPaths for the SAME version -- is still one fetch. It
  // must be lookupName, not `name` (identity), because two candidates can
  // share one identity while resolving to two different real packages
  // (issue #69, round 3 -- see the dedupeKey comment above for the exact
  // shape). Grouping by lookupName makes "every candidate in this group
  // shares one lookup target" true by construction, rather than an
  // assumption `group[0]` used to stand in for the whole group.
  const byLookupName = new Map<string, Candidate[]>();
  for (const candidate of candidates) {
    const existing = byLookupName.get(candidate.lookupName);
    if (existing === undefined) {
      byLookupName.set(candidate.lookupName, [candidate]);
    } else {
      existing.push(candidate);
    }
  }

  const findings: Omit<Finding, 'fingerprint'>[] = [];
  let skippedByDeadline = 0;

  const groupNames = (group: readonly Candidate[]): string[] => [...new Set(group.map((candidate) => candidate.name))];

  for (const [lookupName, group] of byLookupName) {
    if (deadline.expired()) {
      skippedByDeadline += group.length;
      for (const name of groupNames(group)) {
        unchecked({ name, ecosystem: 'npm', step: 'publish-age', reason: 'budget' });
      }
      continue;
    }

    let packument: { versionTimes: Record<string, string> } | null;
    try {
      packument = await deps.fetchPackument(
        lookupName,
        group.map((candidate) => candidate.version)
      );
    } catch (err) {
      for (const name of groupNames(group)) {
        unchecked(unreachable(name, 'npm', 'publish-age', err));
      }
      diagnostics.push({
        code: 'online-check-unreachable',
        message:
          `publish-age: could not reach the npm registry for ${quotedNpmName(ctx.delta, lookupName)} ` +
          `(${boundedNpmErrorText(ctx.delta, (err as Error).message, [lookupName])}); ` +
          `${group.length} dependency(ies) were not checked`,
      });
      continue;
    }

    if (packument === null) {
      // The registry does not know this name at all. unknown-package's own
      // online resolution answers this for a name a MANIFEST declares (it
      // reads only newRegistryNames -- see checks/existence.ts), but this
      // check's own candidates come from the lockfile walk instead, which
      // is overwhelmingly transitive entries no manifest ever names. A
      // transitive dependency the registry no longer knows about would
      // therefore reach no online check at all if this stayed a silent
      // continue, so it is a diagnostic rather than a note: this check
      // still raises no finding of its own (unknown-package's rule id is
      // the right one for "this name looks wrong"), but the gap in
      // coverage has to be visible rather than indistinguishable from
      // "nothing needed checking".
      diagnostics.push({
        code: 'publish-age-package-unknown',
        message: `publish-age: the npm registry does not know package ${quotedNpmName(ctx.delta, lookupName)}; ${group.length} dependency(ies) resolved to it were not checked for publish age`,
      });
      continue;
    }

    for (const candidate of group) {
      const key = `${candidate.name}@${candidate.version}`;
      const release = quotedRelease(npmNameKind(ctx.delta, candidate.name), candidate.name, candidate.version);
      if (allowSet.has(key)) {
        // A reviewed exception for one specific release, not a standing
        // exemption for the name -- see ResolvedConfig.minAgeAllow. Visible
        // rather than silent, the same reason the offline `allow` list's
        // own clearances are recorded (checks/allow.ts's allowClears) -- a
        // suppressed decision the user made is reported, not indistinguishable
        // from a check that had nothing to say.
        diagnostics.push({
          code: 'publish-age-allowed',
          message: `publish-age: ${release} is in the configured minAgeAllow list and was not checked for publish age`,
        });
        continue;
      }

      const publishedAt = packument.versionTimes[candidate.version];
      if (publishedAt === undefined) {
        // The registry knows the NAME but this exact resolved version is
        // missing from its time map even after a live fetch that was asked
        // about exactly this version (deps.fetchPackument's `versions`
        // parameter -- see scan.ts's cachedFetchPackumentVersionTimes) -- a
        // malformed or unexpectedly shaped response, not evidence the
        // version is suspicious. Still no finding of its own (inventing one
        // from data this check could not actually read would be worse than
        // saying nothing), but a diagnostic rather than a silent continue,
        // for the same "gap in coverage must be visible" reason as the
        // unknown-package case above.
        diagnostics.push({
          code: 'publish-age-version-unknown',
          message: `publish-age: ${release} is missing from the registry's publish-time record for ${quotedNpmName(ctx.delta, candidate.lookupName)}; publish age could not be checked for this version`,
        });
        continue;
      }

      const days = ageInDays(publishedAt, now);
      if (!(days < minAgeDays)) {
        continue;
      }

      findings.push({
        ruleId: 'publish-age',
        severity: 'high',
        packageName: candidate.name,
        manifestPath: candidate.manifestPath,
        message: buildMessage(release, publishedAt, days, minAgeDays),
        details: {
          signal: 'publish-age',
          version: candidate.version,
          publishedAt,
          ageDays: Math.floor(days),
          minAgeDays,
          // Present only when a lookup actually happened under a DIFFERENT
          // name than this finding reports under (a transitive npm: alias,
          // issue #69) -- so a reader knows which registry package the age
          // came from without every ordinary, non-alias finding growing a
          // redundant field that just repeats packageName. Outside the
          // fingerprint (fingerprint.ts hashes only ruleId, packageName,
          // manifestPath and details.signal), so this can never move a
          // baseline.
          ...(candidate.lookupName !== candidate.name ? { lookupName: candidate.lookupName } : {}),
        },
      });
    }
  }

  if (skippedByDeadline > 0) {
    diagnostics.push({
      code: ONLINE_DEADLINE_CODE,
      message: deadlineDiagnosticMessage('publish-age', skippedByDeadline, deadline),
    });
  }

  return findings;
}
