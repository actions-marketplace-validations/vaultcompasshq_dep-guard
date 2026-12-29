import type { Finding } from '../types.js';
import { allowClears, isInternalName } from './allow.js';
import { aliasedByClause, newRegistryNames } from './candidates.js';
import type { Check } from './types.js';
import { npmScopeKind, quotedNpmName, shown } from '../quoting.js';
import { privatePinnedScope } from '../online/registry-scope.js';

const PRIVATE_SCOPE_SKIPPED = 'unknown-package-private-scope-skipped';

// The hallucination signal: a dependency name that was not on the registry
// when the corpus was built.
//
// The corpus is a bloom filter, so a miss is definitive (no false
// negatives) while a hit may be a collision. That asymmetry is why this
// check only ever reports on a miss, and why the message dates the corpus:
// a package published after the build date is the honest false positive
// here, and the reader needs the date to recognise it.

export const existenceCheck: Check = (ctx) => {
  const findings: Omit<Finding, 'fingerprint'>[] = [];

  // Only new names reach the corpus at all, which is what keeps the check
  // proportional to the delta rather than to the dependency tree.
  for (const { change, registryName } of newRegistryNames(ctx)) {
    if (ctx.corpus.hasName(registryName)) {
      continue;
    }

    // A package the user declared internal is missing from the public
    // registry on purpose. "It may be hallucinated" is the wrong sentence
    // for it, and the dependency-confusion check owns the question that
    // actually matters there (is this name resolving off the pinned
    // internal registry), so reporting it here as well would be one
    // problem told twice, once wrongly.
    if (isInternalName(registryName, ctx.config.internalScopes, ctx.config.internalPrefixes)) {
      continue;
    }

    // A scope the project .npmrc pins to a non-public registry is resolved
    // there, so the public corpus has nothing to say about it, and the
    // online lookup skips it for the same reason. The pins are a control
    // input: on a --trust-base run they come from the trust base, so a pull
    // request cannot add a pin and use it in the same change.
    const privateScope = privatePinnedScope(ctx, registryName);
    if (privateScope !== null) {
      const scope = shown(npmScopeKind(ctx.delta, registryName), privateScope);
      if (!ctx.diagnostics.some((d) => d.code === PRIVATE_SCOPE_SKIPPED && d.message.startsWith(`${scope}:`))) {
        ctx.diagnostics.push({
          code: PRIVATE_SCOPE_SKIPPED,
          message:
            `${scope}: pinned to a non-public registry in the project .npmrc (on a --trust-base ` +
            'run, the .npmrc of the trust base), so names in this scope were not checked against the ' +
            'public package corpus',
        });
      }
      continue;
    }

    // The name would be reported as unknown from here. An allow entry
    // silences it -- recorded at THIS point, past the corpus and
    // internal-name gates above, so a clearance is counted only where a
    // finding would genuinely have been raised, never merely because an
    // allow-listed name was among the new dependencies.
    if (allowClears(ctx, registryName)) {
      continue;
    }

    const via = aliasedByClause(change);
    findings.push({
      ruleId: 'unknown-package',
      severity: 'high',
      packageName: registryName,
      message:
        `${quotedNpmName(ctx.delta, registryName)}${via} is not in the known-package corpus built ${ctx.corpus.builtAt}. ` +
        (change.bundled === true
          ? "Its lockfile entry is marked inBundle, so it ships inside its parent package's tarball rather " +
            'than being fetched by name: it may be a private or unpublished package the parent bundles. ' +
            'Check what the parent package ships.'
          : 'It may be hallucinated, or published after that date.'),
      manifestPath: change.manifestPath,
      details: {
        specifier: change.specifier,
        depType: change.depType,
        protocol: change.protocol,
        corpusBuiltAt: ctx.corpus.builtAt,
      },
    });
  }

  return findings;
};
