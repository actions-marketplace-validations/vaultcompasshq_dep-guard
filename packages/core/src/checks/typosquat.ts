import type { Corpus } from '../corpus.js';
import { isNpmPackageNameShape } from '../config.js';
import { bandedDistance } from '../levenshtein.js';
import { quotedNpmName } from '../quoting.js';
import type { Finding, Severity } from '../types.js';
import { allowClears } from './allow.js';
import { aliasedByClause, newRegistryNames } from './candidates.js';
import type { Check, CheckContext } from './types.js';

// Typosquat detection against the shipped popularity list.
//
// Raw edit distance alone is too noisy at distance 2, so the check is a
// fixed priority order and the first rule that hits is the one that
// reports:
//
//   1. the alias list (curated pairs plus the user's extraAliases) --
//      these are known confusions, not guesses, so they are critical;
//   2. membership in the popularity list itself -- a package that IS
//      popular is never a squat of another popular package, which is what
//      keeps 'vuex' from being reported as 'vue';
//   3. the top-name slip: one slipped keystroke away from a name near the
//      top of the list ('loadsh' for 'lodash'). The one resemblance that
//      reports medium; see slipMatch;
//   4. transform rules, which have better precision than distance:
//      separator swap, scope flattening, repeated character, adjacent
//      transposition, neighbouring key;
//   5. banded edit distance, tight for short names where one edit is a
//      large fraction of the name.
//
// Rules 4 and 5 differ in how they search. A transform generates the few
// candidate strings it implies and looks each up by rank, which is O(name
// length); distance has to walk the popularity list, which is why the
// Corpus exposes it. Everything is loop-based with no regular expressions:
// package names are attacker-controlled.

const SHORT_NAME_MAX_LENGTH = 6;

// A resemblance rule (every rule below the alias list, here and in the
// Python check) needs a target of at least this many characters. One edit
// is no evidence of anything when the whole name is two characters ("cn"
// against "co"), so such a target is noise, not a resemblance. The alias
// list is curated, not guessed, and is exempt.
// The length is that of the whole target name, scope included: a scoped
// target such as "@types/ms" clears the floor, and its short tail is handled
// by the same-scope tail comparison below.
export const MIN_RESEMBLANCE_TARGET_LENGTH = 3;

// The top-name slip (issue 176). Every resemblance below the alias list
// reports low, out of the default gate, because resemblance alone cannot
// tell a sibling from a squat. That left the textbook case passing: "loadsh"
// for "lodash" was low. One narrow class is raised to medium, which the
// default failOn blocks: a new name that is exactly one slipped keystroke
// from a name near the top of the popularity list. A slip is one of
//
//   - two adjacent characters swapped          ("loadsh"  for "lodash")
//   - one letter typed twice                   ("lodassh" for "lodash")
//
// and nothing else: a letter left out ("lodas"), a substituted letter, an
// inserted different letter ("preact" beside "react") and anything two edits
// away stay low, reported by the older rules exactly as they were.
//
// Why a missing letter is not raised, though a hand does that too: a name
// one letter short of a popular one is very often a real package of its
// own. A registry sweep of every generated slip of the top 500 names found
// 266 registered packages off the popularity list, 27 of them with two
// thousand or more downloads a week, nearly all of them omissions
// ("inherit" beside "inherits", "schedule" beside "scheduler", "accept"
// beside "accepts"). Blocking those is a false block, so omission waits
// until a list refresh can exempt them.
//
// A swap is a swap whatever the two characters are: a letter traded with
// the hyphen, digit or scope slash beside it ("reac-tdom", "pars5e",
// "@babelc/ore") is the same keystroke slip and is raised. No listed name
// is such a swap of a top-500 name.
//
// What bounds it, each measured rather than guessed (docs/INVARIANTS.md,
// "One slipped keystroke from a top name is medium"):
//
//   - The target sits in the first TOP_NAME_SLIP_MAX_RANK names of the
//     shipped list, which is ordered by measured weekly downloads. The
//     further down the list, the less a look-alike is worth to an attacker
//     and the more real packages sit one edit away.
//   - The target is at least MIN_TOP_NAME_SLIP_TARGET_LENGTH characters,
//     scope included. Short names are packed: among the listed names
//     themselves, real packages one slip from a four-character top name are
//     common ("uid" and "uuid", "opn" and "open", "npm" and "pnpm").
//   - A doubled character is a letter a-z. A doubled separator or digit
//     ("is--stream", "json55") is not raised.
//   - Never under the target's own scope: only the scope's owner can publish
//     there, so "@types/noed" is not somebody else's squat of "@types/node".
//     It stays what it was (low when unpublished, nothing when published).
//   - Never a name that is itself on the popularity list, and never past an
//     alias or an allow entry: matchName and typosquatCheck apply those
//     around this rule exactly as around every other. The list exemption is
//     load-bearing: "ttypescript" is a real, listed package one doubled
//     letter from "typescript", and is silent only because it is listed.
export const TOP_NAME_SLIP_MAX_RANK = 500;
export const MIN_TOP_NAME_SLIP_TARGET_LENGTH = 5;

// The two sentences a low resemblance message carries, npm and Python alike
// (issue 217): two names look alike, and offline nothing here says whether
// either is in use. Only the low message has them.
const RESEMBLANCE_ONLY_SENTENCE = 'This is a resemblance only. ';
const NO_USAGE_DATA_SENTENCE = 'dep-guard has no usage data for this name offline. ';
export const RESEMBLANCE_ONLY_NOTE = RESEMBLANCE_ONLY_SENTENCE + NO_USAGE_DATA_SENTENCE;

// How an npm resemblance message ends, for what is known of the name:
//   'unpriced'      low, with no download count (the offline message);
//   'priced-low'    left at low beside a download count, so the sentence
//                   about having no usage data is not said;
//   'not-only'      medium or higher: more than a resemblance.
// typosquatCheck writes the ending and online/asymmetry.ts changes it, both
// from here.
export type ResemblanceState = 'unpriced' | 'priced-low' | 'not-only';
const RESEMBLANCE_SENTENCES: Readonly<Record<ResemblanceState, string>> = {
  unpriced: RESEMBLANCE_ONLY_NOTE,
  'priced-low': RESEMBLANCE_ONLY_SENTENCE,
  'not-only': '',
};

export function resemblanceEnding(state: ResemblanceState): string {
  return `${RESEMBLANCE_SENTENCES[state]}Confirm the name is the package you meant to install.`;
}

export type TopNameSlip = 'transposition' | 'duplication';

type MatchRule =
  | 'alias-list'
  | 'separator-swap'
  | 'scope-flattening'
  | 'character-repetition'
  | 'character-transposition'
  | 'keyboard-adjacency'
  | 'edit-distance';

interface Match {
  rule: MatchRule;
  target: string;
  targetRank: number | null;
  distance?: number;
  // Set only by slipMatch, and the one thing that makes a match medium.
  slip?: TopNameSlip;
}

// Derived views of the popularity list, built once per check run.
interface TopIndex {
  // Lengths present in the list. Every transform rule either preserves the
  // name's length or shortens it by one, so a name whose length (or length
  // minus one) is absent here cannot match any of them -- which is what
  // keeps an absurdly long dependency name from generating thousands of
  // candidate strings for nothing.
  lengths: Set<number>;
  separatorForms: Map<string, string>;
  flattenedScopes: Map<string, string>;
}

// Approximate QWERTY adjacency: same row left and right, plus the three
// keys above and below at the same column. Real keyboards stagger their
// rows, so this over-reaches by about one key in each direction; for a
// detector that only ever proposes a same-length neighbour that has to
// land exactly on a popular package name, over-reaching costs nothing and
// missing a neighbour costs a detection.
const KEYBOARD_ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

function buildKeyboardNeighbours(): Map<string, string[]> {
  const neighbours = new Map<string, string[]>();
  for (let row = 0; row < KEYBOARD_ROWS.length; row += 1) {
    const keys = KEYBOARD_ROWS[row];
    for (let column = 0; column < keys.length; column += 1) {
      const near: string[] = [];
      for (let otherRow = row - 1; otherRow <= row + 1; otherRow += 1) {
        if (otherRow < 0 || otherRow >= KEYBOARD_ROWS.length) {
          continue;
        }
        const otherKeys = KEYBOARD_ROWS[otherRow];
        for (let otherColumn = column - 1; otherColumn <= column + 1; otherColumn += 1) {
          if (otherColumn < 0 || otherColumn >= otherKeys.length) {
            continue;
          }
          if (otherRow === row && otherColumn === column) {
            continue;
          }
          near.push(otherKeys[otherColumn]);
        }
      }
      neighbours.set(keys[column], near);
    }
  }
  return neighbours;
}

// Exported for checks/python-typosquat.ts, which applies the same
// neighbouring-key rule to Python names.
export const KEYBOARD_NEIGHBOURS = buildKeyboardNeighbours();

// '-' and '_' are the two separators npm names use interchangeably.
// Written as split/join rather than a replace with a pattern so no regular
// expression touches a package name.
function normalizeSeparators(name: string): string {
  return name.split('_').join('-');
}

// '@babel/core' and 'babel-core' are the same words with different
// punctuation; flattening puts them in one form. Returns null for a name
// that is not scoped.
function flattenScope(name: string): string | null {
  if (!name.startsWith('@')) {
    return null;
  }
  const slash = name.indexOf('/');
  if (slash <= 1 || slash === name.length - 1) {
    return null;
  }
  return `${name.slice(1, slash)}-${name.slice(slash + 1)}`;
}

// A scoped name split at its first slash, e.g. "@types/ms" -> { scope:
// "@types", tail: "ms" }. Returns null for a name that is not scoped --
// the same shape flattenScope already parses, kept as a second function
// rather than reused because flattenScope answers a different question
// (the hyphen-joined flattened form) and has its own null cases baked in.
function splitScope(name: string): { scope: string; tail: string } | null {
  if (!name.startsWith('@')) {
    return null;
  }
  const slash = name.indexOf('/');
  if (slash <= 1 || slash === name.length - 1) {
    return null;
  }
  return { scope: name.slice(0, slash), tail: name.slice(slash + 1) };
}

// When `name` and `target` are both scoped under the IDENTICAL scope, the
// scope contributes nothing to how different the two names are -- nobody
// mistypes "@types/" itself, and every edit that matters sits in the part
// after the slash. Comparing (and sizing the short-target floor against)
// the full string then scores a short tail as though it were the whole,
// longer name: "@types/co" against "@types/ms" is really "co" against
// "ms", and at distance 2 that means any two-character tail matches any
// other. Returns null for an unscoped name or a pair under different
// scopes, which are compared exactly as they were before this existed --
// a scope mismatch is itself part of what makes the two names different,
// so it stays inside the comparison rather than being stripped from it.
function sameScopeTails(name: string, target: string): { nameTail: string; targetTail: string } | null {
  const nameScope = splitScope(name);
  const targetScope = splitScope(target);
  if (nameScope === null || targetScope === null || nameScope.scope !== targetScope.scope) {
    return null;
  }
  return { nameTail: nameScope.tail, targetTail: targetScope.tail };
}

function belowResemblanceFloor(target: string): boolean {
  return target.length < MIN_RESEMBLANCE_TARGET_LENGTH;
}

function buildTopIndex(corpus: Corpus): TopIndex {
  const lengths = new Set<number>();
  const separatorForms = new Map<string, string>();
  const flattenedScopes = new Map<string, string>();

  // Rank order, so the first writer of any key is the most popular name
  // that maps to it.
  for (const top of corpus.topNames) {
    lengths.add(top.length);

    const separatorForm = normalizeSeparators(top);
    if (!separatorForms.has(separatorForm)) {
      separatorForms.set(separatorForm, top);
    }

    const flattened = flattenScope(top);
    if (flattened !== null && !flattenedScopes.has(flattened)) {
      flattenedScopes.set(flattened, top);
    }
  }

  return { lengths, separatorForms, flattenedScopes };
}

function probe(name: string, candidate: string, rule: MatchRule, corpus: Corpus): Match | null {
  if (candidate === name || belowResemblanceFloor(candidate)) {
    return null;
  }
  const targetRank = corpus.topRank(candidate);
  if (targetRank === null) {
    return null;
  }
  return { rule, target: candidate, targetRank };
}

function isLowercaseLetter(unit: number): boolean {
  return unit >= 97 && unit <= 122; // a-z
}

// Which single slip turns `target` into `name`, or null when none does.
// Two shapes, told apart by length alone, each one linear scan with no
// candidate strings built: the first position where the two disagree is
// where the slip has to be, and the rest has to line up behind it. A name
// one shorter than the target (an omission) is never a slip here.
// Exported for the tests of the shapes themselves.
export function topNameSlip(name: string, target: string): TopNameSlip | null {
  const gap = name.length - target.length;
  if (gap < 0 || gap > 1 || name === target) {
    return null;
  }
  let at = 0;
  while (at < target.length && name.charCodeAt(at) === target.charCodeAt(at)) {
    at += 1;
  }

  if (gap === 0) {
    // Same length: the two characters at the first disagreement are swapped
    // and everything after them is identical.
    if (
      at + 1 < name.length &&
      name.charCodeAt(at) === target.charCodeAt(at + 1) &&
      name.charCodeAt(at + 1) === target.charCodeAt(at) &&
      name.slice(at + 2) === target.slice(at + 2)
    ) {
      return 'transposition';
    }
    return null;
  }

  // One longer: name[at] is extra, and it is a slip only when it repeats the
  // character before it. Any other extra character is an insertion.
  if (
    at > 0 &&
    name.charCodeAt(at) === name.charCodeAt(at - 1) &&
    isLowercaseLetter(name.charCodeAt(at)) &&
    name.slice(at + 1) === target.slice(at)
  ) {
    return 'duplication';
  }
  return null;
}

// The top-name slip, searched by walking the head of the list, which is
// short. Rank order, so the most popular target wins. The match keeps the rule name the same edit has always been reported
// under, so `details.matchedBy` does not gain a value; `details.slip` is
// what says it was raised.
function slipMatch(name: string, corpus: Corpus): Match | null {
  const top = corpus.topNames;
  const limit = top.length < TOP_NAME_SLIP_MAX_RANK ? top.length : TOP_NAME_SLIP_MAX_RANK;
  for (let index = 0; index < limit; index += 1) {
    const target = top[index];
    if (target.length < MIN_TOP_NAME_SLIP_TARGET_LENGTH) {
      continue;
    }
    const gap = name.length - target.length;
    if (gap < 0 || gap > 1) {
      continue;
    }
    const slip = topNameSlip(name, target);
    if (slip === null || sameScopeTails(name, target) !== null) {
      continue;
    }
    const targetRank = index + 1;
    return slip === 'transposition'
      ? { rule: 'character-transposition', target, targetRank, slip }
      : { rule: 'character-repetition', target, targetRank, slip };
  }
  return null;
}

function aliasMatch(name: string, ctx: CheckContext): Match | null {
  const targets: string[] = [];
  const seen = new Set<string>();

  const push = (target: string): void => {
    if (typeof target !== 'string' || target.length === 0 || seen.has(target)) {
      return;
    }
    seen.add(target);
    targets.push(target);
  };

  for (const target of ctx.corpus.aliasTargets(name)) {
    push(target);
  }

  // hasOwn keeps a dependency literally named 'constructor' or '__proto__'
  // from picking up an inherited Object.prototype member, and Array.isArray
  // keeps a hand-edited config from feeding a non-list through (config.ts's
  // loader validates the shape, but this check must not depend on that to
  // stay memory-safe).
  const configured = ctx.config.extraAliases;
  if (Object.hasOwn(configured, name)) {
    const extra = configured[name];
    if (Array.isArray(extra)) {
      for (const target of extra) {
        push(target);
      }
    }
  }

  if (targets.length === 0) {
    return null;
  }
  return {
    rule: 'alias-list',
    target: targets[0],
    targetRank: ctx.corpus.topRank(targets[0]),
  };
}

function separatorMatch(name: string, corpus: Corpus, index: TopIndex): Match | null {
  if (!index.lengths.has(name.length)) {
    return null;
  }
  const target = index.separatorForms.get(normalizeSeparators(name));
  if (target === undefined) {
    return null;
  }
  return probe(name, target, 'separator-swap', corpus);
}

function scopeMatch(name: string, corpus: Corpus, index: TopIndex): Match | null {
  // '@react/dom' flattens onto the unscoped 'react-dom'.
  const flattened = flattenScope(name);
  if (flattened !== null && index.lengths.has(flattened.length)) {
    const match = probe(name, flattened, 'scope-flattening', corpus);
    if (match !== null) {
      return match;
    }
  }
  // 'babel-core' is the flattened form of the scoped '@babel/core'.
  const scoped = index.flattenedScopes.get(name);
  if (scoped !== undefined) {
    return probe(name, scoped, 'scope-flattening', corpus);
  }
  return null;
}

function collapseRuns(name: string): string {
  let collapsed = '';
  for (let index = 0; index < name.length; index += 1) {
    if (index === 0 || name.charCodeAt(index) !== name.charCodeAt(index - 1)) {
      collapsed += name[index];
    }
  }
  return collapsed;
}

// 'reeact' and 'lodashh' doubled a character; both the fully collapsed form
// and each single-run reduction are tried, so a name with one legitimate
// double letter plus one typed one still lands.
function repetitionMatch(name: string, corpus: Corpus, index: TopIndex): Match | null {
  const collapsed = collapseRuns(name);
  if (collapsed.length === name.length) {
    return null; // no repeated characters at all
  }
  if (index.lengths.has(collapsed.length)) {
    const match = probe(name, collapsed, 'character-repetition', corpus);
    if (match !== null) {
      return match;
    }
  }
  if (!index.lengths.has(name.length - 1)) {
    return null;
  }
  for (let position = 1; position < name.length; position += 1) {
    if (name.charCodeAt(position) !== name.charCodeAt(position - 1)) {
      continue;
    }
    const candidate = name.slice(0, position) + name.slice(position + 1);
    const match = probe(name, candidate, 'character-repetition', corpus);
    if (match !== null) {
      return match;
    }
  }
  return null;
}

// 'lodahs' for 'lodash'. Plain Levenshtein charges 2 for a transposition,
// so on a short name the distance band would miss it entirely; this is the
// rule that catches the single most common typo shape.
function transpositionMatch(name: string, corpus: Corpus, index: TopIndex): Match | null {
  if (!index.lengths.has(name.length)) {
    return null;
  }
  for (let position = 1; position < name.length; position += 1) {
    if (name.charCodeAt(position) === name.charCodeAt(position - 1)) {
      continue;
    }
    const candidate =
      name.slice(0, position - 1) + name[position] + name[position - 1] + name.slice(position + 1);
    const match = probe(name, candidate, 'character-transposition', corpus);
    if (match !== null) {
      return match;
    }
  }
  return null;
}

// 'reqct' for 'react': one character replaced by a key next to it.
function keyboardMatch(name: string, corpus: Corpus, index: TopIndex): Match | null {
  if (!index.lengths.has(name.length)) {
    return null;
  }
  for (let position = 0; position < name.length; position += 1) {
    const near = KEYBOARD_NEIGHBOURS.get(name[position]);
    if (near === undefined) {
      continue;
    }
    const head = name.slice(0, position);
    const tail = name.slice(position + 1);
    for (const key of near) {
      const match = probe(name, `${head}${key}${tail}`, 'keyboard-adjacency', corpus);
      if (match !== null) {
        return match;
      }
    }
  }
  return null;
}

// One edit is a much bigger deal in a six-character name than in a
// sixteen-character one, so short names get the tighter band. When name
// and a candidate target share an identical scope, that sizing (and the
// distance itself) runs on the part after the slash instead of the whole
// string -- see sameScopeTails -- since the scope cannot be what makes
// them differ. A tail is always shorter than the name it came from, so
// its band can only ever be as tight or tighter than the full-string one,
// which is what keeps bestDistance's initial sentinel (sized off the
// full-string band) a safe upper bound across every candidate.
function distanceMatch(name: string, corpus: Corpus): Match | null {
  const maxK: 1 | 2 = name.length <= SHORT_NAME_MAX_LENGTH ? 1 : 2;
  let best: Match | null = null;
  let bestDistance = maxK + 1;

  const top = corpus.topNames;
  for (let index = 0; index < top.length; index += 1) {
    const target = top[index];
    if (belowResemblanceFloor(target)) {
      continue;
    }
    const shared = sameScopeTails(name, target);
    const compareName = shared === null ? name : shared.nameTail;
    const compareTarget = shared === null ? target : shared.targetTail;
    const compareMaxK: 1 | 2 =
      shared === null ? maxK : compareName.length <= SHORT_NAME_MAX_LENGTH ? 1 : 2;
    const gap = compareTarget.length - compareName.length;
    if (gap > compareMaxK || -gap > compareMaxK) {
      continue;
    }
    const distance = bandedDistance(compareName, compareTarget, compareMaxK);
    if (distance === null || distance === 0) {
      continue;
    }
    // The list is in rank order, so a strict improvement is the only
    // reason to move: ties keep the more popular target.
    if (distance < bestDistance) {
      bestDistance = distance;
      best = { rule: 'edit-distance', target, targetRank: index + 1, distance };
      if (distance === 1) {
        break; // nothing closer is possible, and rank order already won
      }
    }
  }

  return best;
}

function matchName(name: string, ctx: CheckContext, index: TopIndex): Match | null {
  const alias = aliasMatch(name, ctx);
  if (alias !== null) {
    return alias;
  }

  // A popular package is never a squat of another popular package.
  if (ctx.corpus.topRank(name) !== null) {
    return null;
  }

  // A published name under the same npm scope as the name it resembles
  // ("@unocss/preset-wind4" beside "@unocss/preset-wind3") was published by
  // that scope's owner: nobody else can publish under a scope, so it is a
  // sibling, not a squat (audit 2026-10-28, N-c, from vitest's lockfile).
  // Only a name the corpus knows: an unpublished same-scope name is still
  // the hallucination the existence check reports, and its resemblance is
  // still worth saying. Each rule is tried in turn, so a sibling skipped
  // here can still match an unscoped target through a later rule.
  const known = ctx.corpus.hasName(name);
  //
  // The slip is tried first: it is the only rule that changes a severity,
  // so a name it covers must not be reported by a later rule against some
  // other target and stay low. It never returns a same-scope pair, so the
  // sibling skip below cannot apply to it.
  const rules: Array<() => Match | null> = [
    () => slipMatch(name, ctx.corpus),
    () => separatorMatch(name, ctx.corpus, index),
    () => scopeMatch(name, ctx.corpus, index),
    () => repetitionMatch(name, ctx.corpus, index),
    () => transpositionMatch(name, ctx.corpus, index),
    () => keyboardMatch(name, ctx.corpus, index),
    () => distanceMatch(name, ctx.corpus),
  ];
  for (const rule of rules) {
    const match = rule();
    if (match !== null && !(known && sameScopeTails(name, match.target) !== null)) {
      return match;
    }
  }
  return null;
}

// Confidence, not proximity, decides severity. The alias list is 48 pairs
// curated from documented registry incidents -- each one a known confusion,
// not a guess -- so it keeps the blocking severity a squat deserves.
//
// Every other rule here, distance and transform alike, is resemblance: it
// says two names look alike, not that either has ever been confused with
// the other in practice. The dogfood harness measured what that is worth
// against nine well maintained public repositories -- three findings, all
// of them false positives (a fork resembling what it forks, a deliberate
// sibling pair, a maintained fork of a popular package), zero true
// positives. That precision is not acceptable at a severity that blocks an
// install, so every non-alias match reports low: visible to an auditor, out
// of the default gate. See the README for how this is expected to change
// once popularity asymmetry data lets a resemblance rule tell "unpopular"
// from "merely absent from the list" (0.2.0).
//
// The one exception is the top-name slip (0.22.0, issue 176; see the
// constants at the top of this file): medium, which the default failOn
// blocks. It was measured the same way before it was allowed to block, and
// the number is in docs/INVARIANTS.md.
function severityFor(match: Match): Severity {
  if (match.rule === 'alias-list') {
    return 'critical';
  }
  return match.slip === undefined ? 'low' : 'medium';
}

// npm packages-map keys nest as node_modules/<parent>/node_modules/<name>.
// The parent is the folder immediately above the last nested node_modules,
// which keeps a scoped parent ("@babel/core") intact. A top-level install
// ("node_modules/raect") has no parent. pnpm entries carry no lockPath.
//
// The path is a key of the lockfile's packages map, so whoever wrote the
// lockfile wrote the parent: a key can hold a sentence, quotes or control
// characters. A parent is returned only when it is shaped like an npm
// package name (config.ts, the rule the deny list reads a name with), so
// nothing else from the key reaches a finding. A parent that is not is
// dropped; the finding it would have been named on is still reported.
function parentFromNpmLockPath(lockPath: string): string | null {
  const nested = '/node_modules/';
  const at = lockPath.lastIndexOf(nested);
  if (at <= 0) {
    return null;
  }
  const parentPath = lockPath.slice(0, at);
  const marker = 'node_modules/';
  const parentAt = parentPath.lastIndexOf(marker);
  if (parentAt === -1) {
    return null;
  }
  const parent = parentPath.slice(parentAt + marker.length);
  return isNpmPackageNameShape(parent) ? parent : null;
}

// How many parents a finding names. A lockfile can nest one name under
// thousands of parents; the finding names the first three in name order
// and counts the rest.
const MAX_NAMED_LOCKFILE_PARENTS = 3;

function entryInstallsName(entry: { name: string; packageName: string; after: { nameField?: string } }, registryName: string): boolean {
  return entry.packageName === registryName || entry.name === registryName || entry.after.nameField === registryName;
}

function lockfileArrival(
  ctx: CheckContext,
  registryName: string,
  lockfilePath: string
): { declared: boolean; parents: string[]; parentCount: number } {
  const seen = new Set<string>();
  let declared = false;
  for (const entry of ctx.delta.lockEntryChanges) {
    if (entry.lockfilePath !== lockfilePath) {
      continue;
    }
    if (!entryInstallsName(entry, registryName)) {
      continue;
    }
    if (entry.declared === true) {
      declared = true;
    }
    // A version bump at a path the comparison side already had is not a
    // new install, so it is not where this name arrived.
    if (entry.atPathBefore !== undefined && entry.atPathBefore !== null) {
      continue;
    }
    const lockPath = entry.after.lockPath;
    if (lockPath === undefined) {
      continue;
    }
    const parent = parentFromNpmLockPath(lockPath);
    if (parent !== null) {
      seen.add(parent);
    }
  }
  // Name order, by code unit, so the three that are named do not depend on
  // the order the lockfile lists its entries in.
  const sorted = [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { declared, parents: sorted.slice(0, MAX_NAMED_LOCKFILE_PARENTS), parentCount: sorted.length };
}

function describe(rule: MatchRule): string {
  switch (rule) {
    case 'alias-list':
      return 'is a known point of confusion with';
    case 'separator-swap':
      return 'differs only in its separators from';
    case 'scope-flattening':
      return 'differs only in its scoping from';
    case 'character-repetition':
      return 'is a repeated-character variant of';
    case 'character-transposition':
      return 'transposes two characters of';
    case 'keyboard-adjacency':
      return 'differs by one neighbouring keyboard key from';
    case 'edit-distance':
      return 'is a near-miss of';
  }
}

export const typosquatCheck: Check = (ctx) => {
  const candidates = newRegistryNames(ctx);
  if (candidates.length === 0) {
    return [];
  }

  const index = buildTopIndex(ctx.corpus);
  const findings: Omit<Finding, 'fingerprint'>[] = [];

  for (const { change, registryName, source } of candidates) {
    const match = matchName(registryName, ctx, index);
    if (match === null) {
      continue;
    }

    // A resemblance was found, so this name would be reported. An allow
    // entry silences it -- recorded here, past matchName, so a clearance is
    // counted only where a finding would genuinely have been raised (a
    // popular or unrelated allow-listed name returns no match above and is
    // never recorded).
    if (allowClears(ctx, registryName)) {
      continue;
    }

    const rankNote = match.targetRank === null ? '' : ` (rank ${match.targetRank})`;
    const via = aliasedByClause(change);
    const details: Record<string, unknown> = {
      matchedBy: match.rule,
      target: match.target,
      targetRank: match.targetRank,
      specifier: change.specifier,
      depType: change.depType,
    };
    if (match.distance !== undefined) {
      details.distance = match.distance;
    }
    if (match.slip !== undefined) {
      details.slip = match.slip;
    }
    const raised =
      match.slip === undefined
        ? ''
        : `That is one slipped keystroke from one of the ${TOP_NAME_SLIP_MAX_RANK} most downloaded ` +
          'names, so it is reported at medium. ';

    // Issue 163: a name that arrived only through the lockfile is weaker
    // evidence than one a person typed into a manifest. The resemblance
    // severity stays as it is; the finding says how the name arrived, and
    // names the parent when the npm packages-map path records one.
    let arrived = '';
    if (source === 'lockfile') {
      const arrival = lockfileArrival(ctx, registryName, change.manifestPath);
      // A name a manifest declares is not lockfile-only, even when the
      // candidate reached this check through the lockfile because the
      // manifest line itself did not change.
      if (!arrival.declared) {
        details.arrivedVia = 'lockfile';
        if (arrival.parents.length > 0) {
          details.lockfileParents = arrival.parents;
        }
        if (arrival.parents.length > 0) {
          const named = arrival.parents.map((parent) => `"${parent}"`);
          const unnamed = arrival.parentCount - arrival.parents.length;
          if (unnamed > 0) {
            named.push(`${unnamed} more`);
          }
          arrived = `It arrived only through the lockfile, under ${named.join(' and ')}. `;
        } else {
          arrived = 'It arrived only through the lockfile. ';
        }
      }
    }

    const severity = severityFor(match);
    findings.push({
      ruleId: 'typosquat',
      severity,
      packageName: registryName,
      message:
        `${quotedNpmName(ctx.delta, registryName)}${via} ${describe(match.rule)} "${match.target}"${rankNote}. ` +
        raised +
        arrived +
        resemblanceEnding(severity === 'low' ? 'unpriced' : 'not-only'),
      manifestPath: change.manifestPath,
      details,
    });
  }

  return findings;
};
