// Matching of a package name against the configured name lists, shared by
// every check so that no two checks disagree about what a config entry
// covers.
//
// An allowed package is silent almost everywhere: the user has said "I know
// about this one", and a gate that keeps reporting it under a different
// rule id teaches people to ignore the gate. Two forms are supported, and
// only two: an exact package name, and a whole scope written '@scope/*'.
// There is no general globbing -- a bare '*' or a 'foo*' prefix would let
// one careless line disable the tool, and a security gate should not have a
// quiet off switch. config.ts refuses the same shape in ignorePaths, one
// key over, for the same reason.
//
// The rules allow does NOT cover, beside the deny list, are the two about
// where the bytes come from: lockfile-tamper and non-registry-source
// (source-rules.ts, isSourceOfBytesFinding). Both are raised by
// checks/tamper.ts, which never reads this file.
// What an allow entry expresses is knowledge of a PACKAGE: that this name
// is one the project means to depend on. Where its bytes are fetched from
// is not a property of the package -- it is a property of the resolution,
// which an attacker rewrites without touching the name at all. Letting an
// allow entry carry over to that turns "I trust this dependency" into "I
// accept any future source for it", which is the exact attack the tamper
// rule exists to catch. Every other check reads this function.
//
// Patterns are compared as plain strings against a name that came out of a
// package.json key or an npm: alias target, so nothing here indexes an
// object with that name.

import { normalizePypiName } from '../python-names.js';
import type { CheckContext } from './types.js';

const SCOPE_SUFFIX = '/*';

/**
 * True when `name` is covered by one of the configured allow entries, and --
 * when it is -- records `name` in the context's `allowed` sink so the
 * clearance leaves a trace in the report.
 *
 * Every check that would otherwise emit a finding calls THIS at the drop
 * site rather than `isAllowed` directly, so the recording cannot drift out
 * of step with the dropping: a future check that silences a package via
 * allow records it for free by using this function. The behaviour is
 * otherwise identical to `isAllowed` -- the finding is still dropped -- so
 * which rules `allow` covers is unchanged; the only addition is the record.
 * Callers that need the pure predicate (a non-dropping test) still use
 * `isAllowed`.
 *
 * A name is recorded once per drop site; scan() de-duplicates across checks,
 * so a package cleared from several checks counts as one name cleared.
 */
export function allowClears(ctx: CheckContext, name: string): boolean {
  if (isAllowed(name, ctx.config.allow)) {
    ctx.allowed.push(name);
    return true;
  }
  return false;
}

// Python entries carry this prefix, in `allow` and in `internalPrefixes`.
// Existing lists were written and reviewed about npm names, and silently
// extending what a reviewed entry means to a second ecosystem would be a
// change of meaning nobody reviewed, so a bare entry stays npm-only and a
// Python name is matched only against a "pypi:" entry, both sides in their
// PEP 503 normalised form.
export const PYPI_ENTRY_PREFIX = 'pypi:';

/**
 * True when the normalised Python name `name` is covered by a "pypi:"
 * allow entry, and -- when it is -- records "pypi:<name>" in the
 * context's `allowed` sink, as allowClears does for an npm name.
 */
export function pypiAllowClears(ctx: CheckContext, name: string): boolean {
  if (isPypiAllowed(name, ctx.config.allow)) {
    ctx.allowed.push(`${PYPI_ENTRY_PREFIX}${name}`);
    return true;
  }
  return false;
}

/**
 * The same match as pypiAllowClears, recording nothing: for a caller that
 * asks whether an entry covers a name without clearing a finding.
 */
export function isPypiAllowed(name: string, allow: readonly string[]): boolean {
  for (const entry of allow) {
    if (!entry.startsWith(PYPI_ENTRY_PREFIX)) {
      continue;
    }
    const allowed = normalizePypiName(entry.slice(PYPI_ENTRY_PREFIX.length).trim());
    if (allowed.length > 0 && allowed === name) {
      return true;
    }
  }
  return false;
}

/**
 * True when the normalised Python name `name` carries one of the
 * configured "pypi:" internal prefixes ("pypi:acme-" covers "acme-utils",
 * and so "Acme_Utils"). A bare entry never matches a Python name.
 */
export function isPypiInternalName(name: string, internalPrefixes: readonly string[]): boolean {
  for (const entry of internalPrefixes) {
    if (!entry.startsWith(PYPI_ENTRY_PREFIX)) {
      continue;
    }
    const prefix = normalizePypiName(entry.slice(PYPI_ENTRY_PREFIX.length).trim());
    if (prefix.length > 0 && name.length > prefix.length && name.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * True when `name` is covered by one of the configured allow entries.
 */
export function isAllowed(name: string, allow: readonly string[]): boolean {
  if (name.length === 0) {
    return false;
  }
  for (const pattern of allow) {
    if (pattern === name) {
      return true;
    }
    if (!pattern.startsWith('@') || !pattern.endsWith(SCOPE_SUFFIX)) {
      continue;
    }
    // '@acme/*' covers '@acme/anything' and nothing else: the prefix
    // includes the slash, so '@acme-corp/x' is a different scope.
    const prefix = pattern.slice(0, pattern.length - 1);
    if (name.length > prefix.length && name.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * True when `name` belongs to one of the configured internal scopes or
 * carries one of the configured internal prefixes.
 *
 * Internal packages are absent from the public registry by design, so the
 * existence check has nothing useful to say about them; the
 * dependency-confusion check is the one that does. Both read this function
 * rather than each interpreting the config in its own way, because two
 * checks disagreeing about what '@acme' covers is how a package ends up
 * either double-reported or silently exempt from both.
 *
 * A scope entry is written '@acme' and covers '@acme/anything'. A trailing
 * '/' or '/*' is tolerated so that a user who writes the scope the way the
 * allow list wants it still gets what they meant. A prefix entry is a
 * literal leading string, 'acme-' covering 'acme-widgets'.
 */
export function isInternalName(
  name: string,
  internalScopes: readonly string[],
  internalPrefixes: readonly string[]
): boolean {
  if (name.length === 0) {
    return false;
  }

  for (const rawScope of internalScopes) {
    let scope = rawScope;
    if (scope.endsWith(SCOPE_SUFFIX)) {
      scope = scope.slice(0, scope.length - SCOPE_SUFFIX.length);
    } else if (scope.endsWith('/')) {
      scope = scope.slice(0, scope.length - 1);
    }
    if (scope.length === 0) {
      continue;
    }
    const prefix = `${scope}/`;
    if (name.length > prefix.length && name.startsWith(prefix)) {
      return true;
    }
  }

  for (const prefix of internalPrefixes) {
    // An empty prefix would match every package name and silence the
    // existence check wholesale, which is never what a user meant to
    // write.
    if (prefix.length > 0 && name.length > prefix.length && name.startsWith(prefix)) {
      return true;
    }
  }

  return false;
}
