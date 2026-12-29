import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from '@jest/globals';

// docs/INVARIANTS.md carries a "Current diagnostic codes" list, and
// Diagnostic.code is typed string, so nothing compiled ever tied that list
// to the code: the 2026-12-08 audit found sixteen codes missing from it.
// This compares the two.
//
// The codes are not declared in one place. What every one of them does
// have in common is how it is attached: as the value of a `code:` property,
// either a string literal or a constant declared as one. So that is what
// is read here, across packages/*/src. A code that reached a diagnostic any
// other way (assembled from parts, or handed over as a bare argument) is
// invisible to this test; the list's own paragraph says so.

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const INVARIANTS = path.join(REPO_ROOT, 'docs', 'INVARIANTS.md');
const LIST_START = 'Current diagnostic codes:';

// Values a `code:` property is given that are not diagnostics, each with
// the reason. Anything added here must also be explained in the paragraph
// under the list in docs/INVARIANTS.md.
const NOT_DIAGNOSTICS = new Map([
  ['manifest-parse', 'a run.couldNotRun code, never pushed as a diagnostic'],
  ['audit-limits', 'the label of the folded line in the text report'],
]);

function sourceFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...sourceFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      found.push(full);
    }
  }
  return found;
}

function codesInSource() {
  const packagesDir = path.join(REPO_ROOT, 'packages');
  const texts = readdirSync(packagesDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .flatMap((entry) => sourceFiles(path.join(packagesDir, entry.name, 'src')))
    .map((file) => readFileSync(file, 'utf8'));
  const constants = new Map();
  for (const text of texts) {
    for (const match of text.matchAll(/\bconst ([A-Z][A-Z0-9_]*)\s*(?::\s*string\s*)?=\s*'([a-z0-9]+(?:-[a-z0-9]+)+)'/g)) {
      constants.set(match[1], match[2]);
    }
  }
  const codes = new Set();
  const unresolved = new Set();
  for (const text of texts) {
    for (const match of text.matchAll(/\bcode:\s*'([a-z0-9-]+)'/g)) {
      codes.add(match[1]);
    }
    for (const match of text.matchAll(/\bcode:\s*([A-Z][A-Z0-9_]*)\b/g)) {
      const value = constants.get(match[1]);
      if (value === undefined) {
        unresolved.add(match[1]);
      } else {
        codes.add(value);
      }
    }
  }
  return { codes, unresolved };
}

function codesInInvariants() {
  const text = readFileSync(INVARIANTS, 'utf8');
  const start = text.indexOf(LIST_START);
  if (start === -1) {
    throw new Error(`docs/INVARIANTS.md no longer has a "${LIST_START}" list`);
  }
  // The list is one paragraph: it ends at the first blank line.
  const end = text.indexOf('\n\n', start);
  return new Set([...text.slice(start, end).matchAll(/`([a-z0-9-]+)`/g)].map((match) => match[1]));
}

describe('the diagnostic code list in docs/INVARIANTS.md', () => {
  const { codes, unresolved } = codesInSource();
  const listed = codesInInvariants();

  it('finds the codes it is meant to compare', () => {
    // A guard on the extraction itself: if either pattern stopped matching,
    // the two comparisons below would pass over nothing.
    expect(codes.size).toBeGreaterThan(50);
    expect(listed.size).toBeGreaterThan(50);
    expect(codes.has('lockfile-missing')).toBe(true);
    expect(codes.has('manifest-unparsed')).toBe(true);
  });

  it('resolves every constant a code: property names', () => {
    expect([...unresolved].sort()).toEqual([]);
  });

  it('lists every code the source attaches', () => {
    const missing = [...codes].filter((code) => !listed.has(code) && !NOT_DIAGNOSTICS.has(code)).sort();
    expect(missing).toEqual([]);
  });

  it('lists no code the source does not attach', () => {
    expect([...listed].filter((code) => !codes.has(code)).sort()).toEqual([]);
  });

  it('keeps no stale exception', () => {
    const stale = [...NOT_DIAGNOSTICS.keys()].filter((code) => !codes.has(code) || listed.has(code)).sort();
    expect(stale).toEqual([]);
  });
});
