import type { Finding, RuleId } from './types.js';

// The two rules about where a dependency's bytes come from, and the one
// place that says which findings are theirs.
//
// lockfile-tamper is what a lockfile entry says. non-registry-source is a git
// or url source written in a manifest (a package.json specifier, or a Python
// requirement or source table). The second was split from the first (issue
// 216), so everything that protected those findings by comparing a rule id
// with 'lockfile-tamper' has to ask here instead: a literal left behind would
// have loosened the gate in silence.

export const NON_REGISTRY_SOURCE_RULE = 'non-registry-source' satisfies RuleId;

/** True for a git or url source a manifest declares. */
export function isManifestDeclaredSource(finding: Pick<Finding, 'ruleId'>): boolean {
  return finding.ruleId === NON_REGISTRY_SOURCE_RULE;
}

/**
 * True for a finding about where the bytes come from rather than about the
 * package. `allow` never covers one (checks/allow.ts), and `ignorePaths` never
 * drops one on a project the reference side installs (scan.ts,
 * applyPathFilters).
 */
export function isSourceOfBytesFinding(finding: Pick<Finding, 'ruleId'>): boolean {
  return finding.ruleId === 'lockfile-tamper' || isManifestDeclaredSource(finding);
}
