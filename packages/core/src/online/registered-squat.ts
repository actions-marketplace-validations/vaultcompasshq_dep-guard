// Catches what the offline existence check structurally cannot: a
// hallucinated or attacker-registered name that has since been absorbed by
// a corpus refresh (a routine release-checklist item), after which the
// offline check goes silent on it forever, because it now genuinely exists
// in every corpus built from that point on. Runs over every added or
// changed registry dependency, independent of what the offline passes
// said, because a hallucinated name is not necessarily a near-typo of
// anything the resemblance-based typosquat check would catch.
//
// Deliberately conservative: no resemblance filter narrows the candidate
// set the way it does for typosquat-asymmetry, so this is structurally the
// same false-positive risk the existence check's own "Known risks" section
// already documents -- a legitimately brand-new package looks identical to
// a squat by age and downloads alone. Both conditions (near-zero downloads
// AND recent creation) are required, and severity is medium, not high or
// critical, to keep this reading as circumstantial evidence rather than a
// confirmed finding. See the design doc's "Known limitation" section.

import type { CheckContext } from '../checks/types.js';
import { newRegistryNames } from '../checks/candidates.js';
import { isInternalName } from '../checks/allow.js';
import { boundedNpmErrorText, quotedNpmName } from '../quoting.js';
import type { DownloadCountsResult } from './registry-client.js';
import type { Diagnostic, Finding } from '../types.js';
import type { OnlineDeadline } from './deadline.js';
import { ONLINE_DEADLINE_CODE, deadlineDiagnosticMessage } from './deadline.js';
import { npmLinkConfirmed, npmLocalReason, withholdLocalName } from './local-names.js';
import { isNonPublicName } from './registry-scope.js';
import { unreachable, type UncheckedSink } from './unchecked.js';

export const REGISTERED_SQUAT_DOWNLOAD_FLOOR = 50;
export const REGISTERED_SQUAT_MAX_AGE_DAYS = 30;

export interface RegisteredSquatDeps {
  fetchWeeklyDownloads(names: string[]): Promise<DownloadCountsResult>;
  fetchPackument(name: string): Promise<{ createdAt: string | null } | null>;
}

function ageInDays(isoDate: string, now: () => number): number {
  const created = Date.parse(isoDate);
  if (Number.isNaN(created)) {
    return Infinity;
  }
  return (now() - created) / (1000 * 60 * 60 * 24);
}

export async function findRegisteredSquats(
  ctx: CheckContext,
  deps: RegisteredSquatDeps,
  diagnostics: Diagnostic[],
  deadline: OnlineDeadline,
  now: () => number = Date.now,
  unchecked: UncheckedSink = () => {}
): Promise<Omit<Finding, 'fingerprint'>[]> {
  const notChecked = (name: string, reason: 'budget' | 'unreachable', err?: unknown): void =>
    unchecked(
      reason === 'budget'
        ? { name, ecosystem: 'npm', step: 'registered-squat', reason }
        : unreachable(name, 'npm', 'registered-squat', err)
    );
  // Internal names are filtered before anything is fetched, and the
  // filtering is what matters rather than the finding it would have
  // produced. An internal package is absent from the public registry by
  // design, so npm's answer about one is guaranteed to look exactly like a
  // freshly-registered squat -- no download history, and either no
  // packument or a young one -- which would file this medium finding
  // against every internal dependency in a repository that declares its
  // scopes. The offline existence check has honoured internalScopes since
  // it was written (checks/existence.ts) for the same reason; this check
  // shipped without it, so the two disagreed about what a scope entry
  // covers, which is precisely the drift isInternalName exists to prevent.
  //
  // The stronger reason is that the request itself is the problem: a
  // private package name is not something this tool may put on the wire to
  // a public service just to score a heuristic. That is why the filter is
  // here, ahead of the fetch, rather than a severity adjustment applied to
  // the finding afterwards.
  //
  // internalScopes/internalPrefixes is not the only source of truth about
  // which names are private, though (issue #70): a scope pinned to a
  // non-public registry in the project's own .npmrc, or a private project
  // default registry, is the same fact stated a different way, and
  // online/publish-age.ts already honoured it before this check did.
  // registry-scope.ts's isNonPublicName is the shared decision. Unlike the
  // internalScopes filter above -- which candidates.ts's newRegistryNames
  // never surfaces an internal name past in the first place -- this path is
  // genuinely reachable, so a skip here is a visible diagnostic naming the
  // package rather than a silent drop.
  // A name only a wholly new lockfile records (or any lockfile-only name on
  // a run with no comparison base) is judged by the offline name checks and
  // not sent here: a fresh lockfile adds hundreds of transitive names, and
  // putting them all on the wire would spend the online budget, which on a
  // pull-request run turns into online-names-unchecked. A lockfile-only
  // name a change adds to an existing lockfile is sent (NewName.freshLockfile).
  const candidates = newRegistryNames(ctx).filter(({ change, registryName, freshLockfile, source }) => {
    if (freshLockfile === true) {
      return false;
    }
    if (isInternalName(registryName, ctx.config.internalScopes, ctx.config.internalPrefixes)) {
      return false;
    }
    if (isNonPublicName(ctx, registryName)) {
      diagnostics.push({
        code: 'registered-squat-private-origin-skipped',
        message:
          `registered-squat: ${quotedNpmName(ctx.delta, registryName)} is declared private by the project's .npmrc ` +
          '(its scope is pinned to another registry, or the default registry is private), so it ' +
          'was not sent to the registry for a registered-squat check',
      });
      return false;
    }
    // Never sent, and unchecked rather than cleared (online/local-names.ts).
    const local = npmLocalReason(ctx, registryName);
    if (local !== null) {
      withholdLocalName(ctx, registryName, 'npm', 'registered-squat', local, diagnostics, unchecked, {
        npmLink: source !== 'lockfile' && npmLinkConfirmed(ctx, change.manifestPath, registryName),
      });
      return false;
    }
    return true;
  });
  if (candidates.length === 0) {
    return [];
  }

  if (deadline.expired()) {
    for (const { registryName } of candidates) {
      notChecked(registryName, 'budget');
    }
    diagnostics.push({
      code: ONLINE_DEADLINE_CODE,
      message: deadlineDiagnosticMessage('registered-squat', candidates.length, deadline),
    });
    return [];
  }

  let downloadsResult: DownloadCountsResult;
  try {
    downloadsResult = await deps.fetchWeeklyDownloads(candidates.map((c) => c.registryName));
  } catch (err) {
    for (const { registryName } of candidates) {
      notChecked(registryName, 'unreachable', err);
    }
    diagnostics.push({
      code: 'online-check-unreachable',
      message:
        `registered-squat: could not reach the npm downloads API ` +
        `(${boundedNpmErrorText(ctx.delta, (err as Error).message, candidates.map((c) => c.registryName))}); ${candidates.length} dependency(ies) were not checked`,
    });
    return [];
  }

  const findings: Omit<Finding, 'fingerprint'>[] = [];
  let skippedByDeadline = 0;

  for (const { change, registryName } of candidates) {
    // Three states, not two -- see DownloadCountsResult in
    // registry-client.ts. A real count is used as-is. A name in
    // `noRecord` means the downloads fetch confirmed it has no download
    // history for this exact name -- either a null entry in a bulk
    // response, or (a scoped name always, or an unscoped name whenever it
    // is alone in its 128-name batch of unscoped names) a single-name 404
    // that registry-client.ts's own sentinel probe confirmed was genuine
    // rather than a symptom of a broken downloadsApi. Either way this is
    // the archetypal registered-squat case (a freshly-registered attacker
    // name is precisely the name with no download history yet), so it is
    // treated as zero rather than skipped, letting this check fire on its
    // own defining example instead of going structurally silent on it. A
    // name in neither is unresolved -- as a matter of what this function
    // could establish it reaches here only if the upstream fetch had a
    // defensive, malformed-response-shaped gap, since a single-name 404
    // is resolved (into `noRecord`) or turned into a thrown, diagnosed
    // failure before it would ever otherwise land here -- and is skipped
    // exactly as it would have been before this fix -- an unresolved
    // absence is not evidence of anything, and must not mint a finding
    // regardless of which upstream implementation produced it. In the
    // actual production wiring (scan.ts's cachedFetchWeeklyDownloads),
    // `noRecord` always arrives here empty: the cache wrapper has already
    // folded any confirmed no-record answer into `counts` as a literal 0
    // before this function ever sees it, so this branch is exercised by
    // this file's own tests, not by a real scan.
    const fromCounts = downloadsResult.counts.get(registryName);
    let downloads: number;
    if (fromCounts !== undefined) {
      downloads = fromCounts;
    } else if (downloadsResult.noRecord.has(registryName)) {
      downloads = 0;
    } else {
      notChecked(registryName, 'unreachable');
      continue;
    }
    if (downloads >= REGISTERED_SQUAT_DOWNLOAD_FLOOR) {
      continue;
    }

    // Re-asked before every packument, not once at the top: this loop is
    // one request per surviving candidate and is the unbounded part of the
    // check, so a budget that was intact when the downloads batch went out
    // can legitimately be spent partway through it. Skipping adds nothing,
    // which is the same outcome a network failure produces here -- this
    // check only ever adds findings, so "stop early" can never take one
    // away.
    if (deadline.expired()) {
      skippedByDeadline += 1;
      notChecked(registryName, 'budget');
      continue;
    }

    let packument: { createdAt: string | null } | null;
    try {
      packument = await deps.fetchPackument(registryName);
    } catch (err) {
      notChecked(registryName, 'unreachable', err);
      diagnostics.push({
        code: 'online-check-unreachable',
        message:
          `registered-squat: could not reach the npm registry for ${quotedNpmName(ctx.delta, registryName)} ` +
          `(${boundedNpmErrorText(ctx.delta, (err as Error).message, [registryName])})`,
      });
      continue;
    }
    if (packument === null || packument.createdAt === null) {
      continue;
    }

    const days = ageInDays(packument.createdAt, now);
    if (days > REGISTERED_SQUAT_MAX_AGE_DAYS) {
      continue;
    }

    findings.push({
      ruleId: 'registered-squat',
      severity: 'medium',
      packageName: registryName,
      message:
        `${quotedNpmName(ctx.delta, registryName)} was published to npm ${Math.floor(days)} day(s) ago and has ` +
        `${downloads} download(s) in the last week. A hallucinated or attacker-registered ` +
        'name can pass every offline check once a corpus refresh has absorbed it; confirm ' +
        'this is the package you meant to install.',
      manifestPath: change.manifestPath,
      details: {
        signal: 'registered-squat',
        specifier: change.specifier,
        depType: change.depType,
        weeklyDownloads: downloads,
        createdDaysAgo: Math.floor(days),
      },
    });
  }

  if (skippedByDeadline > 0) {
    diagnostics.push({
      code: ONLINE_DEADLINE_CODE,
      message: deadlineDiagnosticMessage('registered-squat', skippedByDeadline, deadline),
    });
  }

  return findings;
}
