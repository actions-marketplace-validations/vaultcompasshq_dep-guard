// Names the repository defines itself are never put on the wire to a public
// registry.
//
// The exemptions the name checks already have decide whether a name is
// EXEMPT, and they stay as strict as they were: an npm workspace sibling is
// exempt only when a read npm lockfile confirms the link (git-source.ts,
// confirmWorkspaceLocalNames), and a Python name only when a confirmed
// [tool.uv.sources] path or workspace source excludes it, or an index
// declaration the run trusts (the trust base's, on a pull request) skips
// it. A manifest can claim a dependency is local to dodge the
// unknown-package and squat checks, so a claim alone exempts nothing.
//
// Whether a name may be SENT is a different question, and the answer for a
// name the repository itself defines is no, whatever the exemptions said:
// a private monorepo's internal package names are confidential, and every
// online step's request names the package to npmjs.org or pypi.org. So a
// name this module recognises as local is withheld from every online step
// and reported unchecked online with the reason `local-name`
// (online/unchecked.ts). It is never treated as checked: a pull-request run
// does not pass it (exit 2 unless "onlineUnchecked": "note"), the offline
// findings about it stay exactly as the offline checks made them, and a
// diagnostic names it on every run.
//
// What counts as defined locally, read from the judged side only:
//
// - npm: the "name" of any package.json the run read, workspace member or
//   not. A workspace sibling with no lockfile is the case that leaked; a
//   package.json outside every workspace names a package of the repository
//   just as much.
// - Python: the project name of any pyproject.toml the run read; the
//   [metadata] name of any listed setup.cfg and the string literal any
//   listed setup.py passes as name= to setup() (python-setup-files.ts;
//   neither file is run, and a name that cannot be read from the text is
//   not guessed: git-source.ts raises local-name-file-unread); any name a
//   [tool.uv.sources] path, editable or workspace source names, confirmed
//   or not (a confirmed one never reaches the online step); the name of any
//   Python lockfile entry installed from a local directory or file; any name
//   mapped onto a named index that is not PyPI or that no file declares;
//   any name the judged side's own index declarations would skip (on a
//   --trust-base run only the trust base's declarations exempt, so a head
//   declaration withholds without exempting); and a lockfile name recorded
//   from an index other than PyPI that no trusted declaration covers.
//
// On a --base or --trust-base run a withheld name is also sorted by who
// says it is local. Confirmed: a read npm lockfile confirms the workspace
// link (RepoState.workspaceLocalNames), a Python lockfile entry resolves it
// to a local directory or file, or (for every step except npm
// registered-squat and publish-age, which need the lockfile) the reference
// side defines it locally by the same rules. That keeps the reason
// local-name. Anything else is a claim only the head makes, and gets the
// reason local-name-unconfirmed, which a pull-request run never passes:
// otherwise adding a package.json named after a malicious dependency, a uv
// path source or an index mapping would turn that dependency's online
// checks into a note under "onlineUnchecked": "note".
//
// A public package that happens to share a local name (a fixture
// package.json named after a real package, a vendored wheel) is withheld
// too. That costs an online answer for that name; sending it would cost a
// private name whenever the guess was wrong, and no file in the repository
// says which of the two a name is.

import path from 'node:path';
import type { PypiCandidate } from '../checks/candidates.js';
import type { CheckContext } from '../checks/types.js';
import type { ParsedManifest } from '../manifest.js';
import type { PythonLockfile } from '../python-types.js';
import { isPypiOrigin } from '../python-index.js';
import { judgedPythonControls, PythonIndexRule } from '../python-sources.js';
import { quoted, quotedNpmName, shown } from '../quoting.js';
import type { Diagnostic } from '../types.js';
import type { OnlineStep, UncheckedReason, UncheckedSink } from './unchecked.js';

export const ONLINE_LOCAL_NAME_NOT_SENT = 'online-local-name-not-sent';

interface LocalNames {
  // npm name -> the package.json that defines it (the first, by path).
  npm: Map<string, string>;
  // normalised Python name -> why it is local.
  pypi: Map<string, string>;
}

const cache = new WeakMap<object, LocalNames>();
const judgedIndexCache = new WeakMap<object, PythonIndexRule | null>();
const EMPTY: readonly ParsedManifest[] = [];

function lower(text: string): string {
  return text.toLowerCase();
}

function dirOf(filePath: string): string {
  const slash = filePath.lastIndexOf('/');
  return slash === -1 ? '' : filePath.slice(0, slash);
}

function baseOf(filePath: string): string {
  const slash = filePath.lastIndexOf('/');
  return slash === -1 ? filePath : filePath.slice(slash + 1);
}

function byPath(left: { path: string }, right: { path: string }): number {
  return left.path < right.path ? -1 : left.path > right.path ? 1 : 0;
}

function remember(map: Map<string, string>, name: string, why: string): void {
  if (!map.has(name)) {
    map.set(name, why);
  }
}

// The names some manifests (and, for the judged side, Python lockfiles)
// define locally. Manifest data only for the reference side: a lockfile
// entry confirms through pythonLockfileConfirms alone.
function namesFrom(manifests: readonly ParsedManifest[], pythonLockfiles: readonly PythonLockfile[]): LocalNames {
  const npm = new Map<string, string>();
  const pypi = new Map<string, string>();
  const sorted = [...manifests].sort(byPath);
  // Every named index any file declares, by lower-cased name, so a
  // per-name mapping can be resolved across a workspace.
  const namedOrigins = new Map<string, string[]>();
  for (const manifest of sorted) {
    for (const named of manifest.python?.index.named ?? []) {
      const key = lower(named.name);
      namedOrigins.set(key, [...(namedOrigins.get(key) ?? []), named.origin]);
    }
  }
  for (const manifest of sorted) {
    const info = manifest.python;
    if (info === undefined) {
      const name = manifest.name?.trim();
      if (name !== undefined && name.length > 0) {
        remember(npm, name, `the "name" of ${manifest.path}`);
      }
      continue;
    }
    if (info.projectName !== undefined) {
      remember(pypi, info.projectName, `the project name of ${manifest.path}`);
    }
    for (const entry of info.uvSources) {
      const local = entry.sources.find(
        (source) => source.kind === 'path' || source.kind === 'editable' || source.kind === 'workspace'
      );
      if (local !== undefined) {
        remember(pypi, entry.dep, `a [tool.uv.sources] ${local.kind} source in ${manifest.path}`);
      }
    }
    for (const mapping of info.index.perName) {
      const origins = namedOrigins.get(lower(mapping.index)) ?? [];
      if (origins.length === 0 || origins.some((origin) => !isPypiOrigin(origin))) {
        remember(pypi, mapping.dep, `mapped to a package index other than PyPI in ${manifest.path}`);
      }
    }
  }
  for (const lockfile of pythonLockfiles) {
    for (const entry of lockfile.entries) {
      if (entry.source.kind === 'excluded' && (entry.source.cls === 'path' || entry.source.cls === 'editable')) {
        remember(pypi, entry.name, `installed from a local directory or file by ${lockfile.path}`);
      }
    }
  }
  return { npm, pypi };
}

// What the judged side defines: the manifests the scan read, every
// package.json, pyproject.toml, setup.cfg and setup.py in the repository's
// working-tree listing (tracked, or untracked and not ignored) whatever
// the scan prefix and skip list
// (CheckContext.localListing; names only, never judged), and the judged
// Python lockfiles. Used to WITHHOLD
// only: nothing here confirms a name local.
function localNamesOf(ctx: CheckContext): LocalNames {
  const key: object = ctx.localListing ?? ctx.judged?.manifests ?? EMPTY;
  const cached = cache.get(key);
  if (cached !== undefined) {
    return cached;
  }
  const result = namesFrom(
    [...(ctx.judged?.manifests ?? []), ...(ctx.localListing ?? [])],
    ctx.judged?.pythonLockfiles ?? []
  );
  cache.set(key, result);
  return result;
}

// The judged side's own index rule, over the manifests the scan read.
function judgedIndexOf(ctx: CheckContext): PythonIndexRule | null {
  const manifests = ctx.judged?.manifests ?? EMPTY;
  if (judgedIndexCache.has(manifests)) {
    return judgedIndexCache.get(manifests) ?? null;
  }
  const sorted = [...manifests].sort(byPath);
  const rule = sorted.some((manifest) => manifest.python !== undefined)
    ? new PythonIndexRule(sorted, judgedPythonControls(sorted))
    : null;
  judgedIndexCache.set(manifests, rule);
  return rule;
}

// What the trusted reference side defines, from its manifests alone: the
// ones its state holds, and the setup.cfg and setup.py names scan.ts reads
// from the same ref (git-source.ts, listSetupFileNamesAtRef).
function referenceNamesOf(ctx: CheckContext): LocalNames | null {
  const reference = ctx.localReference;
  if (reference === undefined) {
    return null;
  }
  const cached = cache.get(reference.manifests);
  if (cached !== undefined) {
    return cached;
  }
  const result = namesFrom(reference.manifests, []);
  cache.set(reference.manifests, result);
  return result;
}

/** Why an npm name is defined in this repository, or null when it is not. */
export function npmLocalReason(ctx: CheckContext, name: string): string | null {
  return localNamesOf(ctx).npm.get(name) ?? null;
}

/**
 * Whether a read npm lockfile confirms `name` as a workspace link for the
 * manifest line at `manifestPath`, in the directory of that line's own
 * lockfile, the way checks/candidates.ts isWorkspaceLocal decides. A name
 * linked by a lockfile in another directory confirms nothing here. A name
 * only a lockfile entry records (manifestPath is then the lockfile) is a
 * registry install and is never confirmed.
 */
export function npmLinkConfirmed(ctx: CheckContext, manifestPath: string, name: string): boolean {
  const byDir = ctx.delta.workspaceLocalNamesByDir;
  for (const change of ctx.delta.changes) {
    if (change.manifestPath !== manifestPath || change.registryName.trim() !== name || change.lockfilePath === undefined) {
      continue;
    }
    if (byDir === undefined ? ctx.delta.workspaceLocalNames.has(name) : byDir.get(dirOf(change.lockfilePath))?.has(name) === true) {
      return true;
    }
  }
  return false;
}

/**
 * Why a Python candidate is defined in this repository, or null. Asked only
 * after the trusted index rule declined to skip it.
 */
export function pypiLocalReason(ctx: CheckContext, candidate: PypiCandidate): string | null {
  const known = localNamesOf(ctx).pypi.get(candidate.name);
  if (known !== undefined) {
    return known;
  }
  if (candidate.recordedOrigin !== null && !isPypiOrigin(candidate.recordedOrigin)) {
    return `recorded from ${shown('index-origin', candidate.recordedOrigin)} by ${candidate.lockfilePath ?? candidate.anchorPath}`;
  }
  const rule = judgedIndexOf(ctx);
  if (rule === null) {
    return null;
  }
  const skip = candidate.source === 'manifest' ? rule.skipFor(candidate.anchorPath, candidate.name) : null;
  if (skip !== null) {
    return `${skip.declaredIn} declares the package index ${shown('index-origin', skip.origin)} (${skip.option})`;
  }
  return null;
}

const TARGET: Record<'npm' | 'pypi', string> = { npm: 'the npm registry', pypi: 'PyPI' };

// The manifest a Python lockfile governs, by file name, in its directory.
const GOVERNED: Record<string, string> = {
  'uv.lock': 'pyproject.toml',
  'poetry.lock': 'pyproject.toml',
  'pdm.lock': 'pyproject.toml',
  'Pipfile.lock': 'Pipfile',
};

function insideRepository(lockfilePath: string, target: string): boolean {
  const base = dirOf(lockfilePath);
  const joined = path.posix.normalize(base === '' ? target : `${base}/${target}`);
  return !path.posix.isAbsolute(joined) && joined !== '..' && !joined.startsWith('../');
}

function localEntry(lockfile: PythonLockfile, name: string): string | null {
  for (const entry of lockfile.entries) {
    if (
      entry.name === name &&
      entry.source.kind === 'excluded' &&
      (entry.source.cls === 'path' || entry.source.cls === 'editable') &&
      entry.source.localTarget !== undefined
    ) {
      return entry.source.localTarget;
    }
  }
  return null;
}

/**
 * Whether a Python lockfile confirms a candidate local on a pull-request
 * run. All three must hold: the lockfile governs the candidate's anchor
 * (the same directory, and the anchor is the lockfile itself or the
 * manifest that lockfile's tool installs from: a requirements file is
 * installed by pip, which reads no lockfile); its entry for the name
 * resolves to a directory or file inside the repository; and the reference
 * side's copy of the same lockfile records the same local entry.
 */
function pythonLockfileConfirms(ctx: CheckContext, candidate: PypiCandidate): boolean {
  const reference = ctx.localReference;
  if (reference === undefined) {
    return false;
  }
  for (const lockfile of ctx.judged?.pythonLockfiles ?? []) {
    if (dirOf(lockfile.path) !== dirOf(candidate.anchorPath)) {
      continue;
    }
    const governs =
      candidate.anchorPath === lockfile.path || GOVERNED[baseOf(lockfile.path)] === baseOf(candidate.anchorPath);
    if (!governs) {
      continue;
    }
    const target = localEntry(lockfile, candidate.name);
    if (target === null || !insideRepository(lockfile.path, target)) {
      continue;
    }
    const trusted = reference.pythonLockfiles.find((entry) => entry.path === lockfile.path);
    if (trusted !== undefined && localEntry(trusted, candidate.name) === target) {
      return true;
    }
  }
  return false;
}

// What trusted data says about a withheld name, from the step that holds it.
export interface LocalConfirmation {
  // npm: a read lockfile confirms the workspace link for this line
  // (npmLinkConfirmed).
  npmLink?: boolean;
  // Python: every candidate the name is withheld for.
  pypiCandidates?: readonly PypiCandidate[];
}

/**
 * The reason a withheld name is recorded with: local-name on a plain run or
 * when trusted data confirms it local, local-name-unconfirmed when only the
 * head says so on a --base or --trust-base run. npm registered-squat and
 * publish-age accept the lockfile link alone.
 */
export function localNameReason(
  ctx: CheckContext,
  name: string,
  ecosystem: 'npm' | 'pypi',
  step: OnlineStep,
  confirmation: LocalConfirmation = {}
): UncheckedReason {
  const reference = referenceNamesOf(ctx);
  if (reference === null) {
    return 'local-name';
  }
  if (ecosystem === 'npm') {
    if (confirmation.npmLink === true) {
      return 'local-name';
    }
    if (step === 'registered-squat' || step === 'publish-age') {
      return 'local-name-unconfirmed';
    }
    return reference.npm.has(name) ? 'local-name' : 'local-name-unconfirmed';
  }
  if (reference.pypi.has(name)) {
    return 'local-name';
  }
  const candidates = confirmation.pypiCandidates ?? [];
  return candidates.length > 0 && candidates.every((candidate) => pythonLockfileConfirms(ctx, candidate))
    ? 'local-name'
    : 'local-name-unconfirmed';
}

/**
 * Records one withheld name: an unchecked entry with the reason local-name,
 * and one diagnostic naming it (once per name, step and reason).
 */
export function withholdLocalName(
  ctx: CheckContext,
  name: string,
  ecosystem: 'npm' | 'pypi',
  step: OnlineStep,
  why: string,
  diagnostics: Diagnostic[],
  unchecked: UncheckedSink,
  confirmation: LocalConfirmation = {}
): void {
  const reason = localNameReason(ctx, name, ecosystem, step, confirmation);
  unchecked({ name, ecosystem, step, reason });
  const trust =
    reason === 'local-name-unconfirmed'
      ? '; nothing the run trusts confirms it local for this check, so the run cannot pass'
      : '';
  const quotedName = ecosystem === 'pypi' ? quoted('python-name', name) : quotedNpmName(ctx.delta, name);
  const message =
    `${step}: ${quotedName} is defined in this repository (${why}), so it was not sent to ${TARGET[ecosystem]}; ` +
    `it was not checked online${trust}`;
  if (diagnostics.some((entry) => entry.code === ONLINE_LOCAL_NAME_NOT_SENT && entry.message === message)) {
    return;
  }
  diagnostics.push({ code: ONLINE_LOCAL_NAME_NOT_SENT, message });
}
