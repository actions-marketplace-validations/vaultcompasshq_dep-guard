import type { DepChange, DependencyDelta } from '../delta.js';
import { versionRangeOf } from '../delta.js';
import type { DepType } from '../manifest.js';
import { quoted, quotedNpmName, shown } from '../quoting.js';
import type { Finding, Severity } from '../types.js';
import { allowClears } from './allow.js';
import type { Check } from './types.js';

// Version-range hygiene: a specifier that pins nothing at all. "*",
// "latest", and an empty string all mean "install whatever is newest at
// resolve time", which hands the actual version decision to whoever
// publishes next -- worth flagging even though nothing has been tampered
// with.
//
// Kept deliberately narrow for v1: only these three exact forms are
// flagged, not every wide range ("^1.0.0" stays silent). Checked on both
// an added AND a changed dependency for the same reason as the tamper
// check -- a specifier rewritten from a pinned range to a wildcard is a
// changed dependency, not an added one, and would otherwise go unseen.
//
// An alias IS a registry install of its target at a version range
// ("pkg": "npm:lodash@*" installs lodash at "*"), so it cannot be grouped
// with the truly wiring-only protocols (workspace/catalog/link/patch/file)
// as exempt by construction. Those five remain exempt -- none of them
// names a version range at all -- but an alias is judged on delta.ts's
// versionRangeOf, which strips the
// "npm:" wrapper and target name so "npm:lodash@*" is judged on its "*"
// rather than on the literal wrapper string, which would never match any
// flagged form. git/url specifiers are not version ranges either and stay
// exempt.

const FLAGGED_SPECIFIERS: ReadonlySet<string> = new Set(['*', 'latest', '']);

// peerDependencies are exempt, and this is a statement about what a peer
// range IS rather than a tolerance for noise. Nothing is installed from a
// peer range by the package declaring it: it is a compatibility statement
// addressed to whoever installs that package, and "*" there means "any
// version of this works with me", which is a claim about compatibility and
// not a decision to accept whatever gets published next. Paired with
// peerDependenciesMeta.optional it is how a library declares an optional
// integration, which is completely standard -- and because this rule
// reports at medium, and medium is the default threshold, flagging it
// blocked any such library on its very first run.
//
// The remaining three sections split on who carries the risk. npm resolves
// a package's runtime dependencies for everyone who installs it, so a
// wildcard in dependencies is inflicted on strangers; it does not install
// dependencies' dev dependencies, so a wildcard in devDependencies is
// inflicted only on whoever works in this repository. optionalDependencies
// ship to consumers exactly as runtime ones do, so they group with
// dependencies. Low keeps the dev case visible while leaving it under the
// default gate. Nothing here looks at whether the package is a library or
// an application: that is not knowable from a manifest, and guessing it
// would make the severity depend on a heuristic rather than on the section
// the author actually wrote.
const SEVERITY_BY_DEP_TYPE: Readonly<Record<DepType, Severity | null>> = {
  dependencies: 'medium',
  optionalDependencies: 'medium',
  devDependencies: 'low',
  peerDependencies: null,
};

// An unpinned range is flagged because you do not know what code you will
// get from it. That reasoning is about type-only packages, not about the
// @types scope specifically: a package whose declarations are erased at
// compile time ships no runtime code, so an unpinned range on one cannot
// hand an attacker code that executes. @types is the only scope this rule
// can currently recognize as type-only without registry metadata this
// check does not have -- every DefinitelyTyped package lives there, and
// nothing else does -- so it is what the check keys on, but the exemption
// is conceptually about the property, not the scope. A future rule
// widening detection to other type-only packages should read as extending
// this same reasoning, not as a second, unrelated rule. It does NOT
// already cover them: a type-only package published outside @types
// (type-fest, csstype, ts-toolbelt, utility-types) still reports at full
// severity today, exactly like any other runtime dependency, until
// something can tell "type-only" apart from "ordinary" for a name that
// carries no scope signal for it.
//
// Demoted rather than exempted: an auditor scanning the manifest should
// still see that the range is unpinned, and install-script still covers
// whatever residual risk a compromised @types package's install scripts
// would carry. Only dependencies and optionalDependencies move -- both
// scored medium, which blocks at the default gate -- because
// devDependencies is already low and peerDependencies is already exempt.
//
// The boundary check mirrors allow.ts's isAllowed scope-pattern guard: the
// prefix must be a strict prefix, not the whole name, so the literal
// (unregistrable, but not worth trusting to never appear) name '@types/'
// is not treated as matching itself.
const TYPE_ONLY_SCOPE_PREFIX = '@types/';
function isTypeOnlyPackage(registryName: string): boolean {
  return (
    registryName.length > TYPE_ONLY_SCOPE_PREFIX.length &&
    registryName.startsWith(TYPE_ONLY_SCOPE_PREFIX)
  );
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

// The extra sentence is added only when computeDelta's own specifierHeld
// test passed and the change is kind 'changed'. Comparing the two specifier
// strings would claim the spec held when only the text matches (a Python
// pin whose provenance moved) and would also claim it for a manifest that
// became a project, which is kind 'added' even when the text matches. The
// sentence names only the lockfile fact that differs. A version move is
// named on its own, from one version to the other, including when the
// integrity or the URL moved with it: that is the resolution a version
// bump is. When the version did not move, the sentence names the integrity,
// the resolved URL, the install-script flag turning on, or each of those
// that did. An integrity change is named for what it is. Different bytes
// is only two digests of one algorithm. The strength ladder matches
// tamper.ts: a stronger hash is an upward rehash of the same bytes, and a
// weaker one is a downgrade.
const HASH_STRENGTH: ReadonlyMap<string, number> = new Map([
  ['md5', 1],
  ['sha1', 2],
  ['sha256', 3],
  ['sha384', 4],
  ['sha512', 5],
]);

function recordedHash(value: string | undefined): string {
  return value?.trim() ?? '';
}

function hashStrength(value: string): number | null {
  let strongest: number | null = null;
  for (const token of value.split(/\s+/)) {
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

// The digests an integrity value records under its strongest algorithm. A
// value can hold more than one hash, and under one algorithm more than one
// digest, so this is a set.
function strongestDigests(value: string, strength: number): Set<string> {
  const digests = new Set<string>();
  for (const token of value.split(/\s+/)) {
    const separator = token.indexOf('-');
    if (separator <= 0) {
      continue;
    }
    if (HASH_STRENGTH.get(token.slice(0, separator).toLowerCase()) === strength) {
      digests.add(token.slice(separator + 1));
    }
  }
  return digests;
}

function integrityFact(before: string | undefined, after: string | undefined): string | null {
  const beforeHash = recordedHash(before);
  const afterHash = recordedHash(after);
  if (beforeHash === afterHash) {
    return null;
  }
  if (beforeHash === '') {
    return 'recorded a hash';
  }
  if (afterHash === '') {
    return 'dropped the recorded hash';
  }
  const beforeStrength = hashStrength(beforeHash);
  const afterStrength = hashStrength(afterHash);
  if (beforeStrength === null || afterStrength === null) {
    return 'resolved it to a different hash';
  }
  if (afterStrength > beforeStrength) {
    return 'rehashed it upward';
  }
  if (afterStrength < beforeStrength) {
    return 'resolved it to a weaker hash';
  }
  // Same strongest algorithm on both sides. The bytes are shown to differ
  // only when no digest of that algorithm is on both sides: a second, weaker
  // hash added or dropped, or the same hashes in another order, changes the
  // string and not the bytes.
  const afterDigests = strongestDigests(afterHash, afterStrength);
  for (const digest of strongestDigests(beforeHash, beforeStrength)) {
    if (afterDigests.has(digest)) {
      return 'recorded the hash differently';
    }
  }
  return 'resolved it to different bytes';
}

function resolutionClause(change: DepChange): string | null {
  const before = change.before;
  const after = change.after;
  if (before === undefined || after === undefined) {
    return null;
  }
  const file = change.lockfilePath ?? 'the lockfile';
  if (before.version !== after.version) {
    const from = before.version === undefined ? 'no recorded version' : shown('version', before.version);
    const to = after.version === undefined ? 'no recorded version' : shown('version', after.version);
    return `${file} resolved it from ${from} to ${to}`;
  }
  const integrity = integrityFact(before.integrity, after.integrity);
  const urlMoved = before.resolvedUrl !== after.resolvedUrl;
  const scriptOn = before.hasInstallScript !== true && after.hasInstallScript === true;
  let sentence: string | null = null;
  if (integrity === 'resolved it to different bytes' && urlMoved) {
    sentence = `${file} resolved it to different bytes and a different URL`;
  } else if (integrity !== null && urlMoved) {
    sentence = `${file} ${integrity} and resolved it to a different URL`;
  } else if (integrity !== null) {
    sentence = `${file} ${integrity}`;
  } else if (urlMoved) {
    sentence = `${file} resolved it to a different URL`;
  }
  if (sentence === null && !scriptOn) {
    return null;
  }
  if (sentence === null) {
    return `${file} turned the install-script flag on`;
  }
  if (scriptOn) {
    return `${sentence}, and turned the install-script flag on`;
  }
  return sentence;
}

function hygieneMessage(change: DepChange, delta: DependencyDelta): string {
  const specifier = change.specifier === '' ? '"(empty)"' : quoted('specifier', change.specifier);
  const base = `${quotedNpmName(delta, change.registryName)} is specified as ${specifier}, which pins no version at all.`;
  if (change.specifierHeld !== true || change.kind !== 'changed') {
    return base;
  }
  const clause = resolutionClause(change);
  if (clause === null) {
    return base;
  }
  return `${base} The spec in ${change.manifestPath} did not change; ${clause}.`;
}

function rangeToJudge(change: DepChange): string | null {
  if (change.protocol === 'registry') {
    return change.specifier;
  }
  if (change.protocol === 'alias') {
    return versionRangeOf(change);
  }
  return null;
}

export const hygieneCheck: Check = (ctx) => {
  const { delta } = ctx;
  const findings: Omit<Finding, 'fingerprint'>[] = [];
  // A registry name can reach this loop more than once: two aliases
  // retargeting the same package, or the same name declared in both
  // dependencies and devDependencies of one manifest. Each is a separate
  // DepChange, but the resulting findings would share every field the
  // fingerprint hashes (ruleId, packageName, manifestPath; version-hygiene
  // sets no details.signal), so without this guard they collapse onto one
  // fingerprint and baselining it silently suppresses the rest -- the same
  // hazard candidates.ts's newRegistryNames already guards against for the
  // two name checks.
  const seen = new Map<string, number>();

  for (const change of delta.changes) {
    const range = rangeToJudge(change);
    if (range === null || !FLAGGED_SPECIFIERS.has(range)) {
      continue;
    }
    const declaredSeverity = SEVERITY_BY_DEP_TYPE[change.depType];
    if (declaredSeverity === null) {
      continue;
    }
    if (allowClears(ctx, change.registryName)) {
      continue;
    }
    const severity = isTypeOnlyPackage(change.registryName) ? 'low' : declaredSeverity;

    const key = JSON.stringify([change.manifestPath, change.registryName]);
    const existing = seen.get(key);
    if (existing !== undefined) {
      // One name declared in two sections collapses to one finding, because
      // both would hash to the same fingerprint. Which section survives into
      // details.depType is decided by comparing the section's UNDEMOTED
      // declared severity, not the possibly-demoted reported one: a
      // type-only package collapses both dependencies and devDependencies to
      // the same reported 'low', and comparing the reported severity would
      // then leave the choice to whichever DepChange the delta happened to
      // enumerate first -- silently misreporting which section actually
      // carries the wildcard when it is in more than one.
      const kept = findings[existing];
      const keptDepType = (kept.details as Record<string, unknown>).depType as DepType;
      const keptDeclaredSeverity = SEVERITY_BY_DEP_TYPE[keptDepType] as Severity;
      if (SEVERITY_RANK[declaredSeverity] > SEVERITY_RANK[keptDeclaredSeverity]) {
        kept.severity = severity;
        kept.message = hygieneMessage(change, delta);
        const details = kept.details as Record<string, unknown>;
        details.depType = change.depType;
        details.specifier = change.specifier;
        details.kind = change.kind;
      }
      continue;
    }
    seen.set(key, findings.length);

    findings.push({
      ruleId: 'version-hygiene',
      severity,
      packageName: change.registryName,
      message: hygieneMessage(change, delta),
      manifestPath: change.manifestPath,
      // depType is here because the severity is decided by it, and without
      // it a reader cannot tell why one wildcard reported low and another
      // medium.
      details: { specifier: change.specifier, kind: change.kind, depType: change.depType },
    });
  }

  return findings;
};
