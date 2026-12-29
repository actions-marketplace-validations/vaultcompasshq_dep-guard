// Candidate names an online step was meant to look up and did not get a
// definitive answer for (docs/design/2026-10-18-head-defined-projects-and-
// ignore-paths.md, section 8). Only "it exists" or a 404 is a checked name.
// Every other outcome a step can meet is one of three reasons:
//
//   - budget: the run's online budget was spent before the name came up;
//   - unreachable: an answer the npm or PyPI client counts as unreachable
//     (a network error, a timeout, a 5xx after the retry, a 429, any other
//     4xx except 404, and on PyPI only a 3xx or a 2xx naming another
//     project), with the HTTP status where one is known;
//   - online-disabled: online lookups were turned off on the command line
//     while the config that governs the run requires them;
//   - local-name: the repository defines the name itself (a package.json
//     "name", a Python project name from a pyproject.toml, a setup.cfg or a
//     setup.py, a uv path or workspace source, a name
//     from an index no trusted declaration covers), so it is never sent to
//     a public registry, and no exemption covered it either
//     (online/local-names.ts);
//   - local-name-unconfirmed: the same, on a --base or --trust-base run,
//     where only the head says the name is local: nothing the run trusts
//     (the reference side, a read lockfile that confirms the workspace link,
//     a lockfile entry that resolves to a local directory) confirms it.
//     onlineUnchecked "note" does not cover it, since otherwise a head-only
//     claim would turn a real online check into a note.
//
// On a --base or --trust-base run any such name is a could-not-run (exit
// 2) unless the governing config sets "onlineUnchecked": "note". On a plain
// or audit run the names are reported and nothing else changes.

import { shown, type QuotedKind } from '../quoting.js';

export type UncheckedReason = 'budget' | 'unreachable' | 'online-disabled' | 'local-name' | 'local-name-unconfirmed';

export type OnlineStep = 'unknown-package' | 'pypi-existence' | 'asymmetry' | 'registered-squat' | 'publish-age';

export interface UncheckedName {
  name: string;
  ecosystem: 'npm' | 'pypi';
  step: OnlineStep;
  reason: UncheckedReason;
  status?: number;
}

export type UncheckedSink = (entry: UncheckedName) => void;

export const ONLINE_NAMES_UNCHECKED = 'online-names-unchecked';
export const ONLINE_LOCAL_NAME_UNCONFIRMED = 'online-local-name-unconfirmed';

const MAX_LISTED = 10;

// How an npm name in the list is read (quoting.ts, npmNameKind). The caller
// that has the delta passes it, since a pnpm key can stand in for a name.
type NpmKind = (name: string) => QuotedKind;
const plainNpmName: NpmKind = () => 'npm-name';

// The HTTP status a client error carries, when it carries one.
export function errorStatus(err: unknown): number | undefined {
  const status = (err as { status?: unknown } | null)?.status;
  return typeof status === 'number' ? status : undefined;
}

export function unreachable(
  name: string,
  ecosystem: 'npm' | 'pypi',
  step: OnlineStep,
  err: unknown
): UncheckedName {
  const status = errorStatus(err);
  return { name, ecosystem, step, reason: 'unreachable', ...(status === undefined ? {} : { status }) };
}

function compare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

// One entry per name, ecosystem and step, sorted, so the list is the same
// on every run that met the same outcomes.
export function settleUnchecked(entries: readonly UncheckedName[]): UncheckedName[] {
  const byKey = new Map<string, UncheckedName>();
  for (const entry of entries) {
    const key = JSON.stringify([entry.ecosystem, entry.name, entry.step]);
    if (!byKey.has(key)) {
      byKey.set(key, entry);
    }
  }
  return [...byKey.values()].sort(
    (left, right) =>
      compare(left.name, right.name) ||
      compare(left.ecosystem, right.ecosystem) ||
      compare(left.step, right.step)
  );
}

function reasonText(entry: UncheckedName): string {
  if (entry.reason === 'budget') {
    return `online budget spent (${entry.step})`;
  }
  if (entry.reason === 'online-disabled') {
    return 'online lookups disabled on the command line while the base config requires them';
  }
  if (entry.reason === 'local-name') {
    return `defined in this repository, so not sent to a public registry (${entry.step})`;
  }
  if (entry.reason === 'local-name-unconfirmed') {
    return `defined in this repository, not sent to a public registry, and nothing the run trusts confirms it local (${entry.step})`;
  }
  return `registry unreachable${entry.status === undefined ? '' : `, HTTP ${entry.status}`} (${entry.step})`;
}

// The could-not-run line: the text report prints it after the findings,
// stderr carries it with its code, and the JSON carries it as
// run.couldNotRun.message. It counts distinct names (one name two steps
// left unchecked is one name), each with every step's reason; ten names at
// most, then a count. The per-step entries are run.online.unchecked.names.
function groupedList(entries: readonly UncheckedName[], npmKind: NpmKind): { count: number; list: string } {
  const byName = new Map<string, { entry: UncheckedName; reasons: string[] }>();
  for (const entry of entries) {
    const key = JSON.stringify([entry.ecosystem, entry.name]);
    const grouped = byName.get(key) ?? { entry, reasons: [] };
    grouped.reasons.push(reasonText(entry));
    byName.set(key, grouped);
  }
  const names = [...byName.values()];
  const listed = names.slice(0, MAX_LISTED).map(({ entry, reasons }) => {
    const kind = entry.ecosystem === 'pypi' ? 'python-name' : npmKind(entry.name);
    return `${shown(kind, entry.name)}: ${[...new Set(reasons)].join('; ')}`;
  });
  const rest = names.length - listed.length;
  return { count: names.length, list: rest > 0 ? `${listed.join(', ')}, and ${rest} more` : listed.join(', ') };
}

// The could-not-run line for names only the head says are local. Never
// downgraded by onlineUnchecked "note" (scan.ts, settleOnlineUnchecked).
export function unconfirmedLocalMessage(entries: readonly UncheckedName[], npmKind: NpmKind = plainNpmName): string {
  const { count, list } = groupedList(
    entries.filter((entry) => entry.reason === 'local-name-unconfirmed'),
    npmKind
  );
  return (
    `could not run: ${count} candidate name(s) were withheld from public registries because the repository ` +
    `defines them, and nothing the run trusts confirms them local for the check that needed them (${list}). ` +
    'A pull request cannot turn an online check off by claiming a name is local, and "onlineUnchecked": ' +
    '"note" does not cover this. For a real workspace package, commit the npm lockfile that links it in ' +
    'the same directory, or land the package, its [tool.uv.sources] entry or its package index declaration ' +
    'on the base branch first. If the name only collides with a package.json, pyproject.toml, setup.cfg or ' +
    'setup.py that is not a package you install (a test fixture, say), rename that file\'s package name, or keep it under a ' +
    'node_modules directory, the only path the repository-wide name listing skips'
  );
}

export function uncheckedMessage(entries: readonly UncheckedName[], npmKind: NpmKind = plainNpmName): string {
  const { count, list } = groupedList(entries, npmKind);
  // A local name is never sent, so neither a bigger budget nor a retry
  // changes it: say what does.
  const local = entries.some((entry) => entry.reason === 'local-name')
    ? '. A name this repository defines itself is never sent to a public registry: commit the npm ' +
      'lockfile that links a workspace package, confirm a Python one with a [tool.uv.sources] path or ' +
      'workspace source, or declare its index on the base branch'
    : '';
  return (
    `could not run: ${count} candidate name(s) were not checked online (${list}). ` +
    'A pull-request run does not pass a name it could not check: raise onlineBudgetMs, re-run once ' +
    `the registry answers, or set "onlineUnchecked": "note" on the base branch${local}`
  );
}
