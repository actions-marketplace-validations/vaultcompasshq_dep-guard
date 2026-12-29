//
// The typosquat popularity-asymmetry escalation: typosquatCheck reports a
// non-alias-list resemblance match at 'low', or at 'medium' when it is one
// slipped keystroke from a top name (checks/typosquat.ts, slipMatch). This
// confirms the asymmetry the offline pass could not measure -- is the
// candidate itself actually unpopular, not merely less popular than an
// extremely popular target -- and escalates either to 'high' when
// confirmed. Never touches alias-list matches (already 'critical') or any
// other rule's findings.
//
// Severity is excluded from the fingerprint hash (docs/INVARIANTS.md), so
// this mutation never invalidates a baseline: an offline run and an online
// run of the same scan produce identical finding identities.
//
// The 2,000/week floor is a measured starting point (see the design doc),
// not a permanent constant -- refine it via the dogfood harness's --online
// mode.
//
// This is the fourth online check, and until an independent review after
// issues 66/67/70 it was the one left outside the shared npmrc-scoped rule
// (online/registry-scope.ts's isNonPublicName): it sent every low
// typosquat finding's packageName to the downloads API regardless of
// internalScopes/internalPrefixes or the project's own .npmrc, the exact
// leak shape unknown-package and registered-squat had before #70. It now
// filters the same way they do, before the fetch: an internal name is
// dropped silently (the same silent-by-design filter every other check
// applies -- an adopter's own configured list needs no diagnostic
// reminding them of it), and a name isNonPublicName excludes is dropped
// with its own `typosquat-asymmetry-private-origin-skipped` diagnostic
// naming it, the same visibility the other three checks' own npmrc-derived
// skips give.

import type { CheckContext } from '../checks/types.js';
import { isInternalName } from '../checks/allow.js';
import { resemblanceEnding } from '../checks/typosquat.js';
import { boundedNpmErrorText, quotedNpmName } from '../quoting.js';
import { npmLinkConfirmed, npmLocalReason, withholdLocalName } from './local-names.js';
import { isNonPublicName } from './registry-scope.js';
import type { DownloadCountsResult } from './registry-client.js';
import type { Diagnostic, Finding, Severity } from '../types.js';
import { unreachable, type UncheckedSink } from './unchecked.js';

export const ASYMMETRY_DOWNLOAD_FLOOR = 2_000;

// The severities typosquatCheck gives a resemblance offline, and so the
// ones this step may raise to 'high'. One definition, read by every filter
// here and by scan.ts's budget gate: when the top-name slip made 'medium' a
// resemblance severity (0.22.0), a filter still written as "=== 'low'"
// would have stopped escalating exactly the names most worth escalating.
// 'high' is this step's own result and 'critical' is the alias list.
export function isOfflineResemblanceSeverity(severity: Severity): boolean {
  return severity === 'low' || severity === 'medium';
}

export function isPythonFinding(finding: Omit<Finding, 'fingerprint'>): boolean {
  return finding.details?.ecosystem === 'pypi';
}

export interface AsymmetryDeps {
  fetchWeeklyDownloads(names: string[]): Promise<DownloadCountsResult>;
}

// The names this step would send, without its diagnostics: what scan.ts
// lists as unchecked when the budget is spent before the step starts (it
// has one bulk request and so one point at which it could stop).
export function asymmetryCandidateNames(findings: readonly Omit<Finding, 'fingerprint'>[], ctx: CheckContext): string[] {
  const names = new Set<string>();
  for (const finding of findings) {
    if (
      finding.ruleId === 'typosquat' &&
      isOfflineResemblanceSeverity(finding.severity) &&
      !isPythonFinding(finding) &&
      !isInternalName(finding.packageName, ctx.config.internalScopes, ctx.config.internalPrefixes) &&
      !isNonPublicName(ctx, finding.packageName) &&
      npmLocalReason(ctx, finding.packageName) === null
    ) {
      names.add(finding.packageName);
    }
  }
  return [...names];
}

// The low or medium npm typosquat findings whose name the repository defines itself,
// with why: never sent, so on a spent budget scan.ts reports them with the
// reason local-name rather than budget.
export function asymmetryLocalNames(
  findings: readonly Omit<Finding, 'fingerprint'>[],
  ctx: CheckContext
): Array<{ name: string; why: string; npmLink: boolean }> {
  const local = new Map<string, { why: string; npmLink: boolean }>();
  for (const finding of findings) {
    if (
      finding.ruleId !== 'typosquat' ||
      !isOfflineResemblanceSeverity(finding.severity) ||
      isPythonFinding(finding)
    ) {
      continue;
    }
    if (isInternalName(finding.packageName, ctx.config.internalScopes, ctx.config.internalPrefixes)) {
      continue;
    }
    if (isNonPublicName(ctx, finding.packageName)) {
      continue;
    }
    const why = npmLocalReason(ctx, finding.packageName);
    if (why === null) {
      continue;
    }
    // Confirmed only when every line naming it is.
    const npmLink = npmLinkConfirmed(ctx, finding.manifestPath, finding.packageName);
    const earlier = local.get(finding.packageName);
    local.set(finding.packageName, { why: earlier?.why ?? why, npmLink: (earlier?.npmLink ?? true) && npmLink });
  }
  return [...local].map(([name, entry]) => ({ name, ...entry }));
}

export async function applyTyposquatAsymmetry(
  findings: Omit<Finding, 'fingerprint'>[],
  ctx: CheckContext,
  deps: AsymmetryDeps,
  diagnostics: Diagnostic[],
  unchecked: UncheckedSink = () => {}
): Promise<void> {
  const candidates: Omit<Finding, 'fingerprint'>[] = [];
  for (const finding of findings) {
    if (finding.ruleId !== 'typosquat' || !isOfflineResemblanceSeverity(finding.severity)) {
      continue;
    }
    // A Python resemblance has no npm download count to read: sending its
    // name to the npm downloads API would put a Python name on the wire to
    // npm, which nothing may do (checks/candidates.ts), and the count would
    // be about an unrelated npm package anyway.
    if (isPythonFinding(finding)) {
      continue;
    }
    if (isInternalName(finding.packageName, ctx.config.internalScopes, ctx.config.internalPrefixes)) {
      continue;
    }
    if (isNonPublicName(ctx, finding.packageName)) {
      diagnostics.push({
        code: 'typosquat-asymmetry-private-origin-skipped',
        message:
          `typosquat popularity asymmetry: ${quotedNpmName(ctx.delta, finding.packageName)} is declared private by the ` +
          "project's .npmrc (its scope is pinned to another registry, or the default registry is " +
          'private), so it was not sent to the downloads API',
      });
      continue;
    }
    // Never sent, and unchecked rather than cleared (online/local-names.ts):
    // the finding keeps its offline severity.
    const local = npmLocalReason(ctx, finding.packageName);
    if (local !== null) {
      withholdLocalName(ctx, finding.packageName, 'npm', 'asymmetry', local, diagnostics, unchecked, {
        npmLink: npmLinkConfirmed(ctx, finding.manifestPath, finding.packageName),
      });
      continue;
    }
    candidates.push(finding);
  }
  if (candidates.length === 0) {
    return;
  }

  let downloadsResult: DownloadCountsResult;
  try {
    downloadsResult = await deps.fetchWeeklyDownloads(candidates.map((f) => f.packageName));
  } catch (err) {
    for (const finding of candidates) {
      unchecked(unreachable(finding.packageName, 'npm', 'asymmetry', err));
    }
    diagnostics.push({
      code: 'online-check-unreachable',
      message:
        `typosquat popularity asymmetry: could not reach the npm downloads API ` +
        `(${boundedNpmErrorText(ctx.delta, (err as Error).message, candidates.map((f) => f.packageName))}); ${candidates.length} finding(s) kept their offline severity`,
    });
    return;
  }

  for (const finding of candidates) {
    // Three states, not two -- see DownloadCountsResult in
    // registry-client.ts. A real count is used as-is. A name in
    // `noRecord` means the downloads fetch confirmed it has no download
    // history for this exact name -- either a null entry in a bulk
    // response, or a single-name 404 that registry-client.ts's own
    // sentinel probe confirmed was genuine rather than a symptom of a
    // broken downloadsApi -- a stronger unpopularity signal than a low
    // recorded count, so it is treated as zero rather than left at the
    // offline severity. A name in neither is unresolved -- as a matter of
    // what this function could establish it reaches here only if the
    // upstream fetch had a defensive, malformed-response-shaped gap,
    // since a single-name 404 is resolved (into `noRecord`) or turned
    // into a thrown, diagnosed failure before it would ever otherwise
    // land here -- and is left alone exactly as it would have been before
    // this fix -- an unresolved absence is not evidence the candidate is
    // unpopular, regardless of which upstream implementation produced it.
    // In the actual production wiring (scan.ts's
    // cachedFetchWeeklyDownloads), `noRecord` always arrives here empty:
    // the cache wrapper has already folded any confirmed no-record answer
    // into `counts` as a literal 0 before this function ever sees it, so
    // this branch is exercised by this file's own tests, not by a real
    // scan.
    const fromCounts = downloadsResult.counts.get(finding.packageName);
    let downloads: number;
    if (fromCounts !== undefined) {
      downloads = fromCounts;
    } else if (downloadsResult.noRecord.has(finding.packageName)) {
      downloads = 0;
    } else {
      // Unresolved: no answer for this name, so it was not checked.
      unchecked({ name: finding.packageName, ecosystem: 'npm', step: 'asymmetry', reason: 'unreachable' });
      continue;
    }
    // Issue 163: write the weekly count onto every priced finding, including
    // one at or above the floor. An established near-miss stays at the
    // severity the offline pass gave it; the count is what lets a reader
    // see why it was not escalated. Severity is never lowered.
    const details = (finding.details ?? {}) as Record<string, unknown>;
    finding.details = details;
    details.onlineWeeklyDownloads = downloads;
    const note =
      downloads === 0 && downloadsResult.noRecord.has(finding.packageName)
        ? ' The registry has no download record for this name.'
        : downloads >= ASYMMETRY_DOWNLOAD_FLOOR
          ? ` The registry reports ${downloads} weekly downloads for this name, at or above the ${ASYMMETRY_DOWNLOAD_FLOOR}/week floor, so it was not escalated.`
          : ` The registry reports ${downloads} weekly downloads for this name, below the ${ASYMMETRY_DOWNLOAD_FLOOR}/week floor, so it is reported at high.`;
    const raised = downloads < ASYMMETRY_DOWNLOAD_FLOOR;
    if (!finding.message.endsWith(note)) {
      finding.message = pricedMessage(finding.message, raised) + note;
    }
    if (raised) {
      finding.severity = 'high';
    }
  }
}

// The offline message with the ending it has beside a download count: the
// sentence about having no usage data is not said there, and a raised
// finding is no longer a resemblance only (issue 217). Only the ending is
// replaced, so the same words inside a name the message quotes stay.
function pricedMessage(message: string, raised: boolean): string {
  const unpriced = resemblanceEnding('unpriced');
  return message.endsWith(unpriced)
    ? message.slice(0, -unpriced.length) + resemblanceEnding(raised ? 'not-only' : 'priced-low')
    : message;
}
