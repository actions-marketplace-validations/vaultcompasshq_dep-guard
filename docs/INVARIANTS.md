# dep-guard invariants

These are the cross-cutting rules the engine depends on. They are here
because every one of them was already true somewhere in the code and
written down nowhere both sides of a boundary could see it. This engine's
worst bugs have had the same shape, again and again: two pieces of code
each honouring a local invariant, neither aware of the other's. A
cohesion audit reads this file rather than re-deriving the list from
memory, and every new architectural decision appends to it.

Read this before changing the delta, the fingerprint, the path handling, or
anything that decides an exit code.

Derive, do not describe. This engine's defects keep landing in the same
place: a hand-maintained list of facts, kept alongside logic that lives in
another file, which has to stay in step with that logic and does not. `comparabilityKey`'s account of what the comparison rules read;
two diagnostics' copies of the tamper signal list; the pin-mismatch rule's
absence from the list of which walk feeds which rule; the claim below about
which values may enter a fingerprint. Every one of them was correct when it
was written and silently wrong afterwards, and every one failed in the
direction that lets an attacker through, because a stale description says
"nothing to see here" and a missing entry never announces itself. So when a
decision depends on what some other code does, compute it by running that
code and reading the result, or generate it from that code. If a parallel
list is genuinely unavoidable, make it the thing the logic is written
against, so an omission is a compile error rather than a silence.

This file records INTENT, and intent is not coverage. Every claim here
about what the engine already handles has to be checked against the code
before it is relied on: prose in this document has been wrong before, and
each time, the bug sat exactly where the prose waved a hand. A cohesion
audit that reads
this file as a statement of fact will confirm the gaps rather than find
them. Read it for what the engine is trying to do, then go and see.

## The fingerprint is a promise about facts, not about categories

A finding's fingerprint is a sha256 over exactly four things, in this
order: the rule id, the canonical package name, the manifest path, and
`details.signal`. Nothing else may enter it. Severity, the message, the
version, the corpus build date, and every other `details` key are excluded
on purpose, because all of them move under a review, a version bump, or a
corpus refresh without the underlying finding being a different fact, and a
fingerprint that shifted with them would silently invalidate every stored
baseline.

The signal is where the specificity lives, and it carries two distinct
duties. First, it separates findings one rule can raise about one
dependency at once: a tampered entry can lose its integrity hash, move
host, and downgrade its scheme simultaneously, and baselining one of those
must not silence the other two. Second, it must identify the *fact* and
not merely its category. Baselining a
benign migration to an internal registry used to accept every later repoint
of that package to any host, because both findings hashed the same
`host-changed`. So where a signal has a value-bearing subject, that value
belongs inside the signal string: `host-changed:https://artifactory.example`,
`pin-mismatch:registry.npmjs.org`. The four-component hash stays exactly as
specified; the fourth component just says something.

The test for whether a value may be folded into a signal is the stability
contract, not taste: it may go in only if it cannot move under a corpus
refresh or a version bump. A resolved host cannot, so it goes in.
Typosquat's matched target, matched rule, and target rank all can -- they
come from the shipped corpus -- so they stay out, and typosquat's slightly
coarse baselining is a deliberate consequence, not an oversight.

`local-source-changed` is the signal that rule caught out, and it is worth
naming because it looked like it obeyed the rule while breaking it. Its
subject is an origin, and an origin was already established as stable --
but a HOSTLESS origin is the path (see the tamper section below), and a
vendored tarball's path moves on every bump of it. Folding it in minted a
fresh fingerprint per bump that no baseline could ever absorb, which is
precisely what the stability contract exists to prevent. That signal is
therefore bare: `local-source-changed`, with both origins in `details`,
where nothing hashes them. The lesson generalises -- the question is never
"is this a value-bearing subject", it is "can this value move under a
version bump", and for a path the answer is always yes.

Renaming or splitting a rule id moves every fingerprint that hashed it. From
1.0 on that waits for a major version. Between 0.x minors
docs/release/stability-policy.md allows it when the release notes name it,
and it was done once: a git or url source a manifest declares moved from
`lockfile-tamper` to `non-registry-source`, with a second baseline lookup so
that no recorded entry was lost (see "A source a manifest declares has a rule
of its own" at the end of this file).

## The delta has two walks, and neither is derivable from the other

`computeDelta` produces two independent lists, and the distinction is a
security property rather than an implementation detail.

`changes` is the manifest walk: which declared dependencies were added or
changed. It carries the specifier, the dependency section, the protocol,
and the manifest path, and it is what the name-based rules (existence,
typosquat, confusion's internal-name rule) and the specifier-based rules
(hygiene, and `non-registry-source`, which `checks/tamper.ts` raises) need.

`lockEntryChanges` is the lockfile walk: which resolved entries differ from
the before lockfile, entry by entry, whether or not a manifest declares
them, and however many entries share one name. This is what the
resolution-based rules need -- tamper's integrity, host, scheme, tarball
and local source signals, install-script's flag acquisition, AND
confusion's pin-mismatch rule -- because in a real lockfile the
overwhelming majority of entries are transitive and no manifest names
them, and because one name can carry several entries, of which a single
"which version does this specifier resolve to" answer selects exactly one.

pin-mismatch was missing from that list for a while, in this file and in
the code both. It asks whether a RESOLUTION came from the host its scope
was pinned to, which is a resolution question wearing a name-shaped rule
id, and reading it off the manifest walk alone left it blind to exactly
the case it exists for: a transitive package under a scope pinned to a
private registry, quietly resolving from the public one. It reads both
walks now. Its sibling, the internal-name rule, stays on the manifest walk
and belongs there: it judges a name somebody declared, not a resolution.

Rules that judge a resolution must consume the second list. Rules that
judge a name or a specifier must consume the first. A rule that consumes
the first when it means the second is blind to transitive entries and to
any entry a decoy can hide behind, which is exactly how a repointed
transitive tarball and a same-version decoy both used to scan clean. A fact
reached by both walks is deduplicated on (manifest path, package name,
signal) for tamper and confusion, so a tampered direct dependency is
still one finding. Tamper's key also holds the lockfile path and the rule id:
a manifest's git source and another repository's on the same host carry one
signal string, and a lockfile finding folded into the manifest's would be
accepted by the manifest's baseline entry. One source seen by both walks is
still one finding, because the lockfile walk skips a source the manifest walk
reported (`sourceReported` in `checks/tamper.ts`). In tamper a collision keeps the WORSE finding, never the first: higher severity, then
the one not credited as a commit pin, so a pinned declaration above a
branch declaration of the same dependency cannot hide it (`worseThan` in
`checks/tamper.ts`; tests under `two declarations of one git dependency
report the worse of the two`, dogfood-2026-10-18.test.ts). install-script.ts dedupes on (manifest path, package
name) alone, without the signal -- deliberately, not an inconsistency.
The rule can raise four signals in total across its branches: 'added',
'flag-acquired', 'present' (raised instead of 'added'/'flag-acquired'
whenever hasComparisonBase is false, on either the npm or the pnpm
branch), and 'only-built-added' (the pnpm onlyBuiltDependencies branch's
own signal, pushed straight into `findings` rather than through this
dedupe at all). Only 'added' and 'flag-acquired' can ever co-occur under
one (manifest path, package name) key, though: hasComparisonBase is a
single value fixed for the whole scan, so within one run this dedupe's key
space sees either 'present' on every entry it covers or 'added'/
'flag-acquired' on every entry, never a mix of 'present' with either of
the other two -- and 'only-built-added' lives on the pnpm branch, which
this dedupe (guarding the npm branch's two loops) never runs for at all.
'added' and 'flag-acquired' are mutually exclusive outcomes of the same
acquisition question, never two simultaneous facts about the same
dependency the way tamper's signals can be, so there is nothing a third
component of the key would ever need to keep apart.

`kind` is `added` or `changed`, and never `removed`: dropping a dependency
cannot introduce any of the risks this tool looks for. Which checks gate on
`kind` is deliberate and worth stating, because getting it wrong is silent
in both directions. Existence and typosquat consider added dependencies and
aliases at any kind, since a retargeted alias has never been judged before.
Confusion's internal-name rule does the same; its pin-mismatch rule ignores
`kind` entirely, because a resolution that stopped matching its pin is
exactly as serious when no manifest line moved. Install-script treats
`added` and `flag-acquired` as different signals but reports both, and
never reports a bump that leaves an already-true flag true. Tamper ignores
`kind` for every signal: the git-source swap in particular almost always
arrives as a changed specifier, never as a new dependency.

## packageName is identity, never sourced from data the lockfile author controls unverified

`LockEntryChange.packageName` (`diffLockEntries` in delta.ts) is dep-guard's
identity for a lockfile entry: the name a finding reports under, the key
every `allow` entry and pin match against, the key `report()`'s
tamper/confusion/install-script dedupe collapses on, and one of the four
fixed inputs to the fingerprint (`fingerprint.ts`, the "fingerprint is a
promise about facts" section above). It has exactly two sources, most
specific first, and there has never been a third:

1. `declared?.registryName` -- a manifest declares this lockfile key and
   names its own registry target (`manifest.ts`'s alias parsing,
   `attributeLockNames` in delta.ts). The only source with a `ManifestDep`
   behind it.
2. `name` -- the lockfile key itself, unchanged.

Nothing else may ever enter this line, and the reason is stronger than the
usual "keep it simple": an npm packages entry's own `name` field is written
by whoever committed the lockfile -- on a pull request, the author of it --
and npm round-trips it verbatim whatever it says, with no verification at
install time. A fix for issue #69 briefly read that field into `packageName`
for a purely transitive alias no manifest declares (there being no
`ManifestDep` for step 1 to use), reasoning that a real name recovered from
the entry was better than the alias key. An independent review proved the
opposite directly against this engine: a nested
`node_modules/host/node_modules/@corp/secret` entry, with `@corp` pinned to
a private registry and `hasInstallScript: true`, produces a
`dependency-confusion` finding (from `pinMismatch` in `checks/confusion.ts`,
run over `entryChange.packageName`) and an `install-script` finding (from
`checks/install-script.ts`'s lockfile-walk loop, same field). Adding
`"name": "left-pad"` to that same entry -- nothing else -- produced ZERO
findings: `pinMismatch`'s scope lookup and `allowClears`'s `allow: ["left-pad"]`
match both ran against `"left-pad"` instead of `"@corp/secret"`, because
both checks read `entryChange.packageName` and that had become the forged
name. The same trick lands an already-tampered entry on an already-baselined
fingerprint, silently. `packageName` is therefore sourced ONLY from step 1
or step 2 above, full stop -- see `checks/confusion.ts`'s lockfile-walk loop
(the `pinMismatch`/`allowClears` calls over `entryChange.packageName`) and
`checks/install-script.ts`'s lockfile-walk loop (`allowClears`/`report`
over the same field) for the two consumers whose behaviour this identity
guarantee exists to keep byte-for-byte predictable from the lockfile key and
the manifest alone.

## lookupName is a lookup hint, carried on the entry, read by exactly one consumer

A purely transitive `npm:` alias still needs an answer to a real question --
which registry package `publish-age` should actually ask about -- and
`LockEntry.lookupName` (`lockfiles/types.ts`) is where that answer lives,
kept entirely separate from identity so the review finding above can never
recur through it. `lockfiles/npm.ts`'s `entryFromPackageValue` is the only
producer; `online/publish-age.ts`'s `collectCandidates` and
`findPublishAgeFindings` are the only consumers, and each reads it for a
different purpose: `collectCandidates` reads `entryChange.after.lookupName
?? name` once, to build each `Candidate.lookupName`; `findPublishAgeFindings`
reads `candidate.lookupName` again, once to GROUP candidates for the fetch
(the `Map<string, Candidate[]>` it builds keyed by `lookupName`, not by
identity -- see the grouping-fix section below for why that distinction is
load-bearing) and once more as the literal `fetchPackument` argument for
each group. Nowhere else in the check, and nowhere in any other check. Grep
for `lookupName` across `packages/core/src` before adding a second reader;
the day one appears it needs the same scrutiny this section documents, not
an assumed green light because the field already exists.

`lookupName` is populated only when the entry's own `resolvedUrl` VOUCHES
for the `name` field -- a registry tarball URL whose path encodes exactly
that name (`resolution.ts`'s `registryTarballPackageName`, reused by
`lockfiles/npm.ts` the same way `checks/tamper.ts`'s own URL-pathname
parsing is reused rather than duplicated a third time). npm's tarball path
shape is fixed: `/<name>/-/<basename>-<version>.tgz` unscoped,
`/@scope/<name>/-/<basename>-<version>.tgz` scoped, so the name is exactly
the path segment before the literal `/-/` marker. A `name` field present
without that vouching -- no `resolvedUrl` at all, a `resolvedUrl` that is
not a registry resolution (`resolutionKindOf` returning `git`, `file`, or
`url` -- and npm's arborist does stamp a `name` field onto a transitive
git, remote-tarball, or `file:` entry too, whenever the installed folder
differs from the target's own `package.json` name, so this is not a
theoretical case), or a `resolvedUrl` whose path names something else
entirely -- is never trusted: `lookupName` stays `undefined` and
`lockfiles/npm.ts` raises `npm-lockfile-unverifiable-name` instead, naming
the entry and the untrusted value. Every guess in this engine owes a
diagnostic (see "Pairing two lockfiles is a chain of guesses" below); an
unverifiable name is exactly that kind of guess, and staying silent about
it would be indistinguishable from a name this parser never doubted at all.

pnpm never needed THIS mechanism (that is the whole claim; it did need
special handling elsewhere -- see "A lockfile that says less is not a
lockfile that says nothing" below) and never sets `lookupName`: its
`packages` map is keyed by registry identity already (`lockfiles/pnpm.ts`'s
`parsePackageKey` splits the packages-map key itself, `name@version`),
because a pnpm alias mapping lives entirely in the DEPENDENT's own
`dependencies` block, never on the target's own packages-map entry. Yarn
and bun never populate `entries` at all for either format
(`git-source.ts`'s `manifestOnlyLockfile`, see "Lockfile support" in
README.md), so there is no entry to carry a `lookupName` in the first
place, and no alias-specific diagnostic was added on top of the existing
`lockfile-format-manifest-only` one: inventing one would claim to know
something specific about an entry this parser never looked at.

None of this may change `packageName` for ANY entry, alias or not -- the
whole point of keeping `lookupName` a separate, narrowly-read field.
`publish-age`'s own finding still reports under `packageName` (the
lockfile key) and carries the looked-up real name in `details.lookupName`
only when it differs from `packageName`, so a reader can tell which
registry package an age finding's answer actually came from without the
finding's identity ever moving. `details` is outside the fingerprint
(`fingerprint.ts` hashes only `ruleId`, `packageName`, `manifestPath`, and
`details.signal`), so this can never move a baseline either way. The
existing fingerprint, tamper, confusion, and install-script tests --
unmodified by this fix -- are what prove `packageName` moved by zero bytes
for every entry that carries no `lookupName` at all, which is every entry
in every one of dep-guard's own fixtures; the review's own reproduction,
ported into `delta.test.ts`, proves it for the one shape that used to
break: a forged, unvouched `name` field on an already-suspicious nested
entry.

## The registry fetch groups by lookup target, and grouping by identity was a second, separate hole

A third review pass found that the fix above was still incomplete, in the
grouping rather than the vouching: `collectCandidates` builds one
`Candidate` per lockfile entry, correctly carrying both `name` (identity)
and `lookupName` (the vouched-or-fallback lookup target) -- but
`findPublishAgeFindings` used to group those candidates for the registry
fetch by `name`, on the reasoning that every candidate sharing one identity
shares one lookup target. That reasoning does not hold: npm stores several
entries under one lockfile key at different nesting paths (a nested
duplicate, the routine reason `entries: Map<string, LockEntry[]>` is a list
in the first place -- see the entries-map comment in `lockfiles/types.ts`),
and every one of them shares the outer key's installed name regardless of
what each individually resolves to. So a genuinely transitive alias and a
DECOY sharing its exact lockfile key can carry two different vouched
`lookupName`s while reporting under the same `packageName`, and grouping
by `name` put them in one group, whose fetch used only the first
candidate's `lookupName` (`group[0].lookupName`) for the entire group.

The dedupe made this a bypass rather than a merely-wrong fetch.
`dedupeKey` used to be `(manifestPath, name, version)`, with no
`lookupName` component, so a decoy sharing a real entry's key, version, and
manifest path -- and vouching for an unrelated package's name -- collided
with the real entry's own candidate in the `seen` set and silently dropped
whichever one lost the race. The reviewer's reproduction: a genuine, fresh
`evil@1.0.0` at `node_modules/evil` normally gets looked up and flagged; add
`node_modules/a/node_modules/evil` with `"name": "lodash"` and a
`resolvedUrl` that genuinely vouches for it (lodash's own real tarball URL,
so `lockfiles/npm.ts`'s vouching check from the section above has nothing
to object to), and the registry was asked only about `lodash` -- old,
unflagged -- with no finding and no diagnostic for `evil` at all. `evil`'s
own candidate never existed to be skipped; the dedupe erased it before the
grouping step ever ran.

The fix touches both mechanisms in `online/publish-age.ts`, and each closes
a different half of the hole: `dedupeKey` now includes `lookupName`
(`(manifestPath, name, lookupName, version)`), so the real entry and the
decoy are two candidates, never one; and `findPublishAgeFindings` groups
its `Map<string, Candidate[]>` by `candidate.lookupName`, not `candidate.name`,
so "every candidate in this group shares one lookup target" is true by
construction and there is no `group[0]` standing in for candidates it may
not represent. Fixing only the dedupe would still merge the two candidates'
fetches under one arbitrary name; fixing only the grouping would still lose
the real candidate to the dedupe before grouping ever saw it.

This also settles the genuinely benign version of the same shape, which the
fix has to get right without a diagnostic: two ordinary entries sharing one
lockfile key -- an ordinary nested duplicate, not an attack -- each
carrying a DIFFERENT vouched `lookupName` at a different version. Grouping
by `lookupName` asks the registry about each one under its own name and
checks each version against the right package's time map; the old
identity-grouped code would have asked about only one of the two real
packages, for both versions, and reported the wrong package's version list
missing the other's version (`publish-age-version-unknown`) rather than
finding the right answer.

A genuinely transitive alias entry and an unrelated, unaliased copy of the
SAME real package -- two different lockfile keys, one of them carrying a
vouched `lookupName` for that real package, the other being that real
package's own ordinary entry -- still share one `publish-age` registry
lookup by design, and this is the one place two different identities are
meant to land in the same group: they resolve to the same lookup target, so
one fetch answers both. They remain two distinct `LockEntryChange`s, two
distinct `packageName`s, and two distinct fingerprints throughout; sharing
a fetch is purely a network-call optimization and never merges what the two
entries are.

## Pairing two lockfiles is a chain of guesses, and each guess owes a diagnostic

`selectEntry` picks which of a name's entries a specifier resolves to, and
has always said so when it could not tell. `pickCounterpart` answers the
other half of the same question -- which earlier entry a changed one
should be compared against -- and for a long time said nothing at all: it
fell through to whichever entry the lockfile happened to list first and
then let the checks assert a change against it. Two entries under one name
are ordinary (a mirrored older copy nested under another package, a second
version for a different peer set), so that positional pick turned routine
bumps into criticals whose message was backwards and which vanished if the
two lockfile keys were swapped.

Both selectors are therefore guesses under the same rule. A counterpart is
narrowed from the strongest evidence down: a matching version, then an
identical resolved URL, then a shared origin, then a matching
install-script flag, and each step only applies when it leaves a candidate
standing. The version rung is the one exception to "only applies when it
leaves a candidate standing": it is the only rung that runs unconditionally
(whenever the after entry has a version at all) rather than being gated on
more than one candidate still being in play, so it is the one rung that can
decide a pairing entirely on its own, with nothing else in the ladder ever
getting a look at the remaining candidates. That matters beyond ordering --
see "The narrowing ladder is the list that is still a description" below
for the attacker-constructible edge this creates when a before side holds
one hashed entry at one version and one hashless entry at another. A
pairing that survives all of that with more than one candidate is a guess,
and a guess may not manufacture a fact.

What a guess costs, though, is narrower than it looks, and getting that
wrong made the suppression attacker-constructible. Suppressing every
comparison signal for a guessed pairing was a defensible-sounding rule with
a hole in it: any name carrying two before entries -- which nested
duplicates make ubiquitous in a real lockfile -- could be repointed to any
host in one move by giving the evil entry a version no candidate shares.
Every narrowing step then fails, every signal goes quiet, and the scan
exits 0 with a note. The mistake was treating the VERDICT as the guess. It
usually is not: an entry resolving from a host none of the candidates ever
resolved from has moved whichever one it succeeds. What the guess really
costs is the before-value a message would print.

So the rule is: compare against every surviving candidate, and report a
signal every one of them produces, worded in terms of what is certain --
"not where any of the N earlier entries resolved from", never one
candidate's origin, and `details.counterpartCandidates` in place of ANY
before-side value. That means `details.beforeOrigin`, and it means
`tarball-repointed`'s `details.beforePath` too, which carried the first
candidate's tarball path for a while: no credential is in a pathname, but a
value read off one candidate is a fact about which candidate the delta
guessed at, and printing it as though the lockfile said so is the same
defect wearing a smaller consequence. Suppress only a signal that some candidates produce
and others do not, because that one really would be a fact about which
candidate was picked. Install-script follows the same rule: an acquisition
when no candidate ran scripts, silence when one of them did.

`delta-ambiguous-lock-entry` has three producers, and they mean different
things under the same code. `selectEntry` (delta.ts) raises it directly,
in `computeDelta`, on a pure SELECTION guess -- a dependency's specifier
matches more than one lock entry under its name and the code cannot tell
which one it resolves to -- with no comparison involved at all. That guess
is not reported unconditionally: computeDelta drops it when the specifier
held and the selected before/after entries do not differ (delta.ts:1594-1605),
unless `ambiguity.material === true` -- a merely version-level ambiguity
under a package nobody touched is noise, but one that could have decided
whether a tampered entry or a clean one was compared has to survive the
skip (the whole point of `pickCounterpart` below is a second, separate
guess about which BEFORE entry to compare against, and the two are not the
same event). The second producer, `checks/tamper.ts`'s `certainFindings`,
follows the suppression rather than the guess: it is raised only when a
comparison actually dropped something, and not otherwise -- which is what
makes IT mean something on its own terms. Firing that one on every guess
made it simultaneously the only honesty channel covering this hole and the
noisiest note in the set, since a nested duplicate of any bumped package
produces an undecidable pairing on nearly every routine refresh. The third
producer is `checks/install-script.ts`: it declares the same code
(`AMBIGUOUS_LOCK_ENTRY_CODE`, install-script.ts:34) and raises it from
`noteSuppressedByPairing` (install-script.ts:213), reached from
`agreementAcrossCandidates` dropping a verdict (install-script.ts:345) --
the install-script rule's own suppressed-acquisition case, following the
same follow-the-suppression rule as tamper's producer rather than the pure
selection guess above.

How that is decided is the part worth stating carefully, because the first
answer to it was wrong in the way this file is most concerned with. The
delta used to predict it: `comparabilityKey` listed the FACTS the
comparison rules read -- origin, hash presence, hash equality, version,
URL, install-script flag -- and two candidates sharing that key were
declared indistinguishable, so no note was raised. The list was not a copy
of the rules, only a description of them, and a description drifts the
moment a rule reads something it does not mention. Its failure mode is
silent and one-directional. A partially migrated lockfile holding a package
at `sha512-clean` beside a nested duplicate at the same version and the same
URL still carrying `sha1-old` gave both candidates the same key -- same
origin, same version, same URL, both "not the new hash" -- while the
algorithm ladder read a rewritten `sha512` as a forgery against one and as a
routine `sha1`-to-`sha512` rehash against the other. The critical was
dropped for disagreement, the key saw nothing to disagree about, and the
scan exited 0 with no findings and no diagnostics: attacker-benefiting
silence inside the mechanism built to end it.

So the decision is DERIVED, not described. The delta hands over every
surviving candidate (`beforeCandidates`) and says nothing about what a
comparison will make of them. Each check runs its real comparison once per
candidate, intersects the RESULTS, and raises `delta-ambiguous-lock-entry`
itself for anything the intersection dropped -- `certainFindings` in
`checks/tamper.ts`, and the acquisition suppression in
`checks/install-script.ts`. The drop and the announcement are one event, so
they cannot drift apart, and a rule that starts reading a new fact needs no
bookkeeping anywhere: the new fact changes the results, and the results are
what is compared. The invariant is therefore structural rather than
maintained -- a finding any candidate produces is either reported, when they
all agree, or announced as ambiguous. Neither silence nor a note about a
guess that cost nothing is reachable.

Do not reintroduce a key that describes these rules from outside them.
This engine's defects keep landing in a hand-maintained parallel list that
has to stay in step with logic living somewhere else, and this was
another one. If a derived key is ever wanted for speed, it has to be
generated from the comparison functions, not written alongside them.

The intersection has ONE implementation, in `checks/agreement.ts`, and both
checks that need it call it. That is not tidiness either. install-script
carried a hand-written approximation of it for a while --
`candidates.some(flagged)` plus a candidate count -- and the approximation
got a cell of the truth table wrong that the real intersection gets right
for free: when EVERY candidate already ran install scripts they all reach
the same verdict, so nothing is dropped and the scan can say plainly that
running one is not new. `some()` fires on "at least one", which is also true
when they all agree, so a bump of a scripted package beside a flagged nested
duplicate -- routine, and common -- announced an ambiguity with a false
message on every refresh. An imitation of a derived mechanism is a described
mechanism wearing the right words.

## What a dropped verdict costs, and what it must not cost

A dropped verdict is announced twice over, and the two channels do different
jobs. `delta-ambiguous-lock-entry` explains; it never touches the exit code,
because diagnostics never do. That left a real hole: a consumer reading only
the exit code saw a clean scan while some candidate had produced a CRITICAL.
So a drop whose set contains a critical ALSO produces a finding --
`lockfile-tamper`, signal `ambiguous-critical`, severity high, which blocks
at the default medium gate -- worded to say the engine could not determine
which earlier entry applies and the entry should be treated as suspect.

High rather than critical is the honest severity: a critical asserts the
tampering happened, and this cannot assert that. One escalation per
(manifest path, package name), however many verdicts went undecided across
however many lock entry changes under that name, because they are one
admission -- not one per undecidable entry, which is a level too fine:
`certainFindings` runs once per changed lock entry and could in principle
push more than one `ambiguous-critical` escalation for one package at one
manifest path, but `report()`'s own dedupe (manifest path, package name,
signal) collapses them, since the signal this escalation carries is the
constant `AMBIGUOUS_CRITICAL_SIGNAL` every time. The direction is the safe
one: a reader could in principle undercount how many entries went
undecided from a single admission, never overcount how many are suspect.
Drops carrying nothing above high stay diagnostic-only --
install-script's suppressed acquisition is the case, and making an
unattributable high block would put a note on every lockfile with a nested
duplicate back into the gate. The blocking decision stays in findings, where
it belongs; the diagnostic keeps its standing promise not to reach the exit
code.

## The narrowing ladder is the list that is still a description

`pickCounterpart`'s ladder -- version, then resolved URL, then origin, then
the install-script flag -- is the remaining described-not-derived list in
the engine. It decides which candidates
survive to be compared at all, and it is a hand-written account of what
distinguishes two entries rather than anything derived from the comparison
rules. It has not gone wrong yet. It is written down here because the
mechanism above only holds for the candidates the ladder hands it.

The bound below is recorded so the next maintainer re-tests it rather
than rediscovers it: a pairing the ladder narrows to a
SINGLE candidate is not a guess, so it announces nothing and escalates
nothing. That is reachable on purpose. It also means a before side holding
one hashed entry at one version and one hashless entry at another lets an
attacker's entry be steered to the hashless candidate -- match its version
and the first rung decides the pairing -- so `integrity-removed` never
arises, nothing is dropped, and there is nothing to announce.

That behaviour is deliberate and buys an attacker nothing they could not
get by editing the steered-to entry directly, which is why it is not
treated as a finding. It is nonetheless a real edge of the guarantee, and it
is load-bearing on the ladder staying as it is. ANY future change to the
comparison rules, or to the ladder itself, has to re-check this case
explicitly. Do not assume the derive-and-intersect mechanism above covers
it: that mechanism protects the comparison of surviving candidates, and this
is about which candidates survive.

The older half of this trade still stands where it applies: a critical
nobody can reproduce by reading the lockfile is how a gate loses its
reader.

Both selectors judge "same origin" through `resolution.ts`, which is also
what the tamper rules judge a move by. That is not tidiness: a second copy
of "same origin" would let the delta pair two entries the check then calls
different.

An added entry -- no before side at all -- is a third case, and it is not
judged. There is nothing to compare, so the comparison signals do not run,
and the entry is not held to an absolute standard either; an absolute rule
that would judge a new entry on its own merits is deferred. What is owed is
the admission, and in the delta modes it used to be missing entirely: a
fresh install scanned exactly like a scan that had evaluated every entry.
One aggregate `delta-new-lock-entries` diagnostic per scan names the count.
One, not one per entry -- a fresh install adds hundreds, and a per-entry
note would bury the diagnostics that name something specific. Audit mode
does not raise it, because `audit-no-tamper-comparison` already says the
same thing about the whole lockfile.

## A scan with no comparison base may report facts, never events

With no earlier revision behind the scan -- audit mode, or a staged scan of
a repository with no commit yet -- every dependency reads as added and
every install-script flag reads as newly acquired. Both are true of the
scan and false of the repository, and a check that spells them as events
files a blocking finding per flagged package on the first sweep of a real
repository, which is the sweep a new adopter runs first and abandons
fastest.

The delta carries `hasComparisonBase` so a check can tell the two
situations apart. install-script is the rule this bites: with a comparison
base it keeps its acquisition semantics, its `added` and `flag-acquired`
signals, and its blocking high. Without one, the same fact is reported as a
fact -- signal `present`, severity low, wording that says the package runs
an install script and that this scan cannot tell whether that is new. Low
sits under the default medium gate on purpose: knowing which dependencies
execute code at install time is most of why someone audits, so the finding
stays, and it stays out of the exit code. Any future rule that wants to say
"this is new" must consult the same flag rather than reading `kind`, which
in these modes says `added` about everything.

This is a rule about every reporting path, not about one of them, and it
holds however small the affected list is. pnpm's `onlyBuiltDependencies`
findings are the sibling case: `onlyBuiltDifference` reads the entire
allowlist as added when there is no before state, so `only-built-added` at
high said "newly added" about a list nobody had touched. It reports
`present` at low in that mode too, on the same wording pattern, and keeps
its acquisition signal and severity in the delta modes. That allowlist is
short enough that the false sentence could never have wrecked a sweep the
way the per-entry flag did; it was fixed anyway, because two paths
answering the same question differently is precisely the drift this file
exists to catch.

## What the tamper signals cover, and what the manifest walk cannot reach

The comparison-derived tamper signals are `integrity-removed`,
`integrity-changed`, `integrity-downgraded`, `tarball-repointed`,
`tarball-repointed-unverified`, `host-changed`, `scheme-downgrade`,
`local-source-changed`, and `resolution-unreadable`, and they are declared
once, in `tamper-signals.ts`.

A diagnostic that describes coverage lost across the board -- audit mode's
`audit-no-tamper-comparison`, the delta's `delta-new-lock-entries` -- names
them all, because naming a subset under-reports the engine's own blind spot,
which is the failure mode the whole diagnostic exists to prevent. This file
used to state that as a fact about every such diagnostic, and it was false:
both of those messages carried their own copy of the list, both copies were
written when there were six signals, and neither learned about
`tarball-repointed` or `resolution-unreadable` when those were added to the
check. Both messages are now built from the one declaration, and every
comparison-derived `details.signal` -- the nine named just above -- is
produced through a helper typed against that declaration, so one of THOSE
absent from the list does not compile and cannot go unnamed. The other
signals in `checks/tamper.ts` are raw strings rather than values from that
typed helper, because they are not comparison-derived signals at all:
`AMBIGUOUS_CRITICAL_SIGNAL` (`ambiguous-critical`), which names the
dropped-verdict escalation described in "What a dropped verdict costs"
above; `git-source` and `url-source`, built from a protocol and a host by
both walks; the tarball and name checks on one entry (`unparseable-tarball`,
`tarball-name-mismatch`, `tarball-version-mismatch`, `name-field-unvouched`);
and the lockfile shape facts (`lockfile-scripts-key`,
`lockfile-install-flag-shape`, `lockfile-location-shape`,
`lockfile-version-mismatch`). An earlier version of this paragraph said there
were two. They are outside the "coverage lost across the board" guarantee
this paragraph is about, because none is a comparison signal that could go
missing from a `tamper-signals.ts` update. The full list, with each signal's
rule id and severities, is the table in the `describe` block `tamperCheck:
every signal, its rule id and its severity` in
`packages/core/tests/check-tamper.test.ts`; its last test reads the raw
strings out of the check and fails when the table lacks one.

A diagnostic about ONE entry says which comparisons did not run for that
entry, which is a different and narrower sentence:
`tamper-resolution-unreadable` names the host, scheme and local-source
comparisons because those are the three that were skipped, while the
integrity branches still ran for it. Naming all nine there would be the
same misreport in the other direction.

`integrity-changed` closes what was a known gap: a hash removed was
critical, a hash rewritten in place was silent, and forging is strictly
worse than stripping. Registry tarballs are immutable, so one version
fetched from one URL has one hash forever; a different one is tampering or
a corrupt lockfile. It requires the version to be unchanged, which is what
keeps an ordinary bump out of it (version, URL and hash all move together
there), and it sits in an else-if with `integrity-removed` so a deleted
hash is reported once.

It used to require the resolved URL to be unchanged as well, and this file
defended that with the claim that a repoint "is already the more specific
`host-changed`". That claim was false, and the composition it hid is the
worst bug this engine has had. A repoint is only host-changed when the
ORIGIN changes. Within one origin -- lodash's resolution rewritten to
`https://registry.npmjs.org/evil/-/evil-1.0.0.tgz`, carrying evil's own
genuine hash, version untouched -- the integrity branch declined it for the
moved URL and the resolution comparison below dismissed it as a version's
tarball moving, so npm installed the attacker's bytes from the trusted host
and the scan emitted nothing at all. Not a finding, not a diagnostic.

`tarball-repointed` is that case: the version held, the origin held, the
URL and the hash moved together. One version has one tarball and one hash,
so this is a different artifact under the same name, and it is critical.
The algorithm ladder below deliberately does not run for it -- the ladder
forgives a rehash of the SAME bytes at the same URL, which this is not. The
one shape it must stay silent for is the ordinary bump, and the VERSION is
what tells them apart: when the version moved too, the URL and hash were
expected to move with it. An identical hash across the move also settles
it, in the other direction: same bytes, so the path change is a detail.

`tarball-repointed-unverified` is the hashless sibling of that case, and it
existed as a blind spot for the same compositional reason `tarball-repointed`
did. `tarball-repointed` requires an integrity hash on BOTH sides: a
differing hash is what proves the bytes changed. But the before side does
not always have one -- npm writes hashless entries for some resolutions, and
a partially hand-edited lockfile has them -- and when it does not, every
integrity branch is skipped (they all test `before.integrity !==
undefined`), while a same-origin path move clears host-changed,
scheme-downgrade and local-source-changed alike, exactly as it did before
`tarball-repointed` was added. So a held-version repoint to another tarball
on a host the project already trusts, on an entry that never carried a hash,
scanned clean. It fires now: same version, same origin, PATHNAME moved, both
sides a REGISTRY resolution, and no before integrity to have caught it. It is
reported at high, not critical, and the difference is the point -- there is
no differing hash asserting the bytes changed, only a path that moved under a
held version with no hash that could have verified it, so the severity does
not overclaim a certainty the evidence does not carry, the same honesty the
`ambiguous-critical` escalation keeps. High still blocks at the default
medium gate, because a same-version repoint on a trusted host is a genuine
supply-chain signal.

Two clauses of that gate are not obvious and both were wrong in the first
draft, so they are recorded here rather than left in the code.

The move is judged on the PATHNAME, never on the raw resolved URL string. A
raw-string comparison fires on things that are not a tarball move at all: a
rotated credential in the userinfo (`ci:OLD@` to `ci:NEW@` on a private
registry), a proxy's `?token=` query parameter cycling, a changed fragment.
All three leave the tarball exactly where it was, and each would have
produced a BLOCKING finding whose own reported `beforePath` and `afterPath`
were byte-identical -- precisely the self-contradicting output the
`host-changed` rule already refuses to produce for a scheme-only change.
Gating on the same `pathLabel` whose output the finding reports makes "the
two paths differ" true by construction. None of the three earns a diagnostic
either: the comparison ran and reached a verdict (nothing moved), so there is
no lost coverage to announce.

It is REGISTRY-only on both sides, and that clause is load-bearing rather
than tidy. A git-sourced resolution is hashless BY DESIGN, so a commit bump
under a held version satisfies every other precondition here. npm writes a
git dependency as `git+ssh://...#<sha>`, where the sha rides in the fragment
and the pathname never moves -- the pathname gate alone already excludes it.
pnpm writes a github dependency as a codeload tarball,
`https://codeload.github.com/o/r/tar.gz/<sha>`, where the sha rides in the
PATH, so the pathname genuinely moves and only this clause stops it. Without
it, every github-dependency commit bump would file a blocking high, on top of
the `git-source` finding the manifest walk already raises for the same
dependency, and it would quietly reverse `sourceSwapReport`'s deliberate
demotion of a pinned git source. A git source's integrity is git's own, and
judging it is `git-source`'s job. `resolutionKindOf` in `resolution.ts` is
where that classification lives -- the resolution-side counterpart of
manifest.ts's `Protocol`, kept there for the same reason `resolutionOf` is:
the lockfile walk has no manifest line to read a protocol off.

Its http(s)-forge host set holds exactly one entry, `codeload.github.com`,
and the two directions of error are NOT symmetric -- which is the part an
earlier version of this file got wrong. A host MISSING from the set
classifies as `registry`, and the worst that costs is a false positive on a
commit bump. A host wrongly IN the set classifies as `git`, which silently
removes a real registry from this signal's scope: that is lost coverage, and
it is silent. So an over-broad entry is the expensive mistake, and this file
previously blessed three of them. Bare `github.com`, `gitlab.com` and
`bitbucket.org` were listed and bought no coverage for either supported
lockfile format -- pnpm's github shape is codeload, and npm writes a `git+`
scheme for all of them, which the scheme set already catches -- while
`gitlab.com` actively cost some, because
`https://gitlab.com/api/v4/projects/<id>/packages/npm/<pkg>/-/...` is
GitLab's real npm package REGISTRY, so a hashless held-version repoint from
one project id to another produced no finding at all. The rule is to match
the archive SHAPE npm and pnpm actually write, never the domain of whoever
owns the forge; a forge domain looks like an obvious thing to add and the
reasoning that makes it wrong is not, which is why the mistake is recorded
here rather than quietly deleted.

The audit-mode exclusion is STRUCTURAL, not a guard, and the distinction
matters to anyone auditing this rule. Nothing here consults
`hasComparisonBase`. The branch lives inside `compare()`, which only ever runs
for a pair that HAS a before entry: `subjectOfChange` returns null without
one, and `candidatesOfLockEntry` returns an empty list. With no earlier
revision there is no before entry, so there is no move to compare and the
branch is unreachable, rather than reachable-and-suppressed. Any future
refactor that gives `compare()` a synthetic before side would reopen this,
and would need the flag consulted explicitly.

Its value-bearing subject is the origin (a host cannot move under a version
bump, so it obeys the fingerprint stability contract), and it is a distinct
signal string rather than a wider `tarball-repointed`, because a baseline
accepting one should not silently accept the other -- one is a hash-proven
different artifact and the other is an unverifiable move, two different
facts.

`resolution-unreadable` is the fail-closed case. A resolved URL the engine
cannot parse used to end the comparison with a bare return, and npm
genuinely writes such values (a bare relative path like
`vendor/payload.tgz`), so repointing an entry at one of them with the hash
rewritten to match was silent too. That broke two rules this file states
outright -- every guess owes a diagnostic, and a URL or hash the engine
cannot read must never be treated as one it approved. The package is now
named in a `tamper-resolution-unreadable` diagnostic whichever way it ends,
because the host, scheme and local-source comparisons genuinely did not run
for it; and when the resolution moved to or from something unreadable with
nothing vouching for the bytes, it is a critical. An identical hash on both
sides vouches for them, the same settlement `local-source-changed` makes.
The unreadable value itself never reaches the message or the details: a
string that failed URL parsing is exactly where a malformed credential
would survive the parsing that strips one everywhere else.

An integrity value is not an opaque string, though, and comparing two of
them without reading the algorithm prefix conflates three different events.
So a rewritten hash goes through a ladder, and the ladder -- not the branch
that reaches it -- decides which signal it is, or whether it is one:

- Same algorithm, different digest: `integrity-changed`, critical. This is
  the case with no innocent explanation.
- A stronger algorithm than before (sha1 to sha512, sha1 to sha384): a
  benign rehash, which is what migrating a lockfile off an older npm does
  to every entry it touches. No finding. Without this, a routine migration
  files a critical per dependency.
- A weaker algorithm than before (sha512 to sha1): `integrity-downgraded`,
  critical. This is the "removed or downgraded" half of the spec's rule
  said out loud -- an attacker who cannot forge a sha512 digest can try to
  get the lockfile to accept a weaker one instead.
- An algorithm either side does not recognize: reported as
  `integrity-changed`. Unknown is not weak and it is not benign; the
  comparison fails closed, because a hash the engine cannot read must never
  be treated as a hash it approved.

The strengths are an explicit ordered list, never a string comparison:
"sha1" sorts after "sha384" and before "sha512" lexically, which is two
wrong answers out of two. A value carrying several space-separated hashes
is worth its strongest one.

`local-source-changed` is the hostless counterpart of `host-changed`:
every `file:` URL has an empty host, so scheme-and-host comparison alone
left a vendored tarball swapped for a planted one completely silent, and
for such a resolution the path is the only thing that says which bytes.
That makes it fire on path moves, and two of those are ordinary work --
renaming a vendored tarball, moving the vendor directory -- so it now
requires that the integrity hash be absent, removed, or rewritten. An
identical hash on both sides proves the bytes did not move, which makes the
path change a reorg.

Its relationship to the `file:` protocol exemption is the part worth
writing down, because the two look like they contradict each other. The
manifest walk exempts `file:` (with workspace, catalog, link, and patch)
as internal wiring, so a dependency DECLARED as `file:../x.tgz` never
reaches this or any other registry-oriented rule. The exemption is about
declared specifiers; `local-source-changed` is about resolutions, and an
ordinary registry specifier can resolve to a hostless URL -- which is
exactly the swap being looked for. So the rule lives entirely on the
resolution side, and the lockfile walk is what carries it: for a
file-resolved entry the manifest walk either exempted the dependency or
never declared it in the first place.

Two more signals, `git-source` and `url-source`, are raised by both walks
under two rule ids: `non-registry-source` when a manifest specifier declares
the source, `lockfile-tamper` when a lockfile entry's resolved URL is one
(`lockEntrySource` in `checks/tamper.ts`). The manifest half is the mirror
image of the comparison signals and must be kept out of every lockfile gate:
it reads a specifier and needs no lockfile. The whole check nonetheless sat behind
a "npm or pnpm only" early return, so a specifier rewritten to
`git+https://evil/...` reported nothing in a yarn, a bun, or a
lockfile-less repository -- against what the audit-mode diagnostic says in
as many words ("only the specifier-based git-source and url-source signals
ran") and what the yarn and bun loaders promise users ("lockfile-backed
checks fall back to manifest evidence"). The format gate belongs where the
resolution comparison begins, and nowhere above it.

Those two signals are STATE signals, whichever walk read them, and both
halves of that word are load-bearing. They say what a dependency IS, never
that anything happened between two revisions, which has two consequences
the code now spells out where it used to get both wrong.

The first is severity, and the exact scope of the softening is the whole
point, because getting it one predicate too wide reopens the check's
headline attack.

A git source pinned to a full commit object id -- 40 hex characters for
sha1, 64 for the sha256 object format git is migrating to -- names bytes
that cannot change. One on a branch, a tag, an abbreviated SHA, or no ref
at all names bytes whoever controls the repository can replace under a
dependent with nothing in the manifest moving. Reporting both at one
unconditional critical hard-blocked the first commit of any repository
with a long-standing pinned git dependency, which is a legitimate
configuration, and the finding fires whether or not anything changed, so
there was no revision to get past it on.

The demotion that fixes that belongs to the STATE case alone: `low`
requires a full commit object id AND the absence of a comparison base.
A pin says the bytes cannot change FROM HERE. It says nothing about
whether moving to them was the change under review, and an attacker's
fork pinned to a commit is still an attacker's fork -- the pin makes it
more attractive, not less, because it looks deliberate and reviewed. A
first version of this fix read the pin off the specifier alone, and so
reported `"^4.17.21"` rewritten to `github:attacker/lodash#<40 hex>` at
low with exit 0: the precise shape this check's own header names as the
attack it exists for, converted into a note. With a comparison base every
branch here blocks, `added` as well as `changed`, because with a base
`added` means genuinely newly added and deserves the look; without one,
everything reads as added falsely, which is the situation the demotion
covers and the only one.

The mutable case is `critical` with a comparison base whichever walk read
it, and `critical` without one when a LOCKFILE entry says it. A mutable
source a MANIFEST declares, seen with no comparison base and no trust base,
is `high`: the
dependency really does install whatever that ref points at today, but there
is no evidence that anything moved, and `high` still blocks at the default
medium threshold. A run that names a trust base keeps it `critical`, with
or without a comparison base. It no longer blocks a full scan under
`failOn: critical`,
and that is the one severity issue 216 lowered (`sourceSwapReport` in
`checks/tamper.ts`, its `readFrom` parameter). The pin
is git-only: a url source names a tarball at a URL whose bytes can be
swapped however hex-shaped its fragment looks.

That makes three messages, not two, and the third is not decoration. A
pinned source in delta mode carries a blocking severity, so it must not
carry reassuring wording: a critical whose text says the commit "cannot
change under you" is the same self-contradiction the host-changed rule
avoids by naming full origins, and a reader told that the severity and the
text disagree believes the text. The low variant says instead that the
scan has no earlier revision and therefore cannot tell whether the pin is
new.

The second is `kind`. With no comparison base every dependency reads as
`added`, and a state signal spelling that as `added` told a first-time
adopter their years-old pinned dependency had just been introduced. These
two signals report `kind: 'present'` when `hasComparisonBase` is false, the
same word install-script uses in that mode; the comparison-derived signals
are genuine events and keep their own kind. This is the "may report facts,
never events" rule applied to the rule it bit second.

`present` is the state-signal value of `details.kind`, and it is the third
member of a set that is `added | changed` everywhere else in the engine.
`ReportedKind` in `checks/tamper.ts` declares it, and the expression that
produces it is annotated against that type, because `details` is a
`Record<string, unknown>` that would accept any string at all and a value
this contract-bearing should not rest on one un-checked template.
`ComparisonSubject.kind` stays `added | changed`: the comparison signals
describe events and must never acquire the third value.

None of that may touch `details.signal`. The severity, the message, the new
`commitPinned` detail and `kind` are all outside the fingerprint by design,
so a baseline recorded against one of these findings survives every one of
these changes. A test pins the literal sha256 that dep-guard 0.2.2 produced
for a real pinned git dependency, which the baseline's second lookup still
accepts since the rule id moved, because folding the pin into the signal
string is exactly the tempting refactor that would silently invalidate
every such baseline.

## A lockfile that says less is not a lockfile that says nothing

An independent audit found four ways a tampered or dangerous dependency
change scanned clean, and each was the same mistake: reading less than the
package manager would honour, and treating the gap as a pass. The rules
below are what closes them. The tests are in
`packages/core/tests/silent-passes.test.ts`, named per rule.

**The packages map decides what is parsed, never `lockfileVersion`.**
`lockfiles/npm.ts`'s `parseNpmLockfile` reads a `packages` map whenever the
key is present, whatever the version field holds -- a string `"3"`, the
number 1, `null`, or no field at all. Each of those installs the map's
entries under npm (checked with `npm ls --package-lock-only`, the resolved
value it prints is the tampered one), so each used to be a way to tamper an
entry and scan clean with only an `npm-lockfile-v1` diagnostic. That
diagnostic is now raised only for a lockfile with NO `packages` key (a real
v1 lockfile), so it is not "the only case where a missing map is a
diagnostic" so much as the only case where a missing map is not an error:
a `packages` key that is present and not an object, and a declared version
of 2 or more with no map (a number, or a string of digits, which is read as
that number), both still throw `lockfile-parse` (tests `a string
lockfileVersion of digits is read as that number, so "3" or "2" with no
packages map is a parse error` and `a string lockfileVersion "1", or one
that is not digits, still gives the v1 diagnostic`). The declared version
with no map is refused on the side being judged only. On a comparison side
(HEAD under `--staged`, the `--base` ref, the trust base) that file is an
unread lockfile there, with no entries and no coverage, named in
`lockfile-unread-comparison-side`; the judged side's lockfile is then
compared against nothing, its entries count as new, and the pull request
that regenerates the file passes when it is clean. In that pull request the
checks that compare a lockfile entry with its earlier resolution have no
earlier resolution to compare against for that file, so the note is printed
and the lockfile in that pull request should be reviewed by a person (the
`N17:` group, among
them `a pull request that regenerates a base npm lockfile with no packages
map passes, with a note`, `an npm lockfile with no packages map on the head
side is still refused`, `an unreadable base npm lockfile does not hide a head
entry resolved from another host` and `an unreadable base npm lockfile is
not coverage the head may drop, and no acknowledgement of it clears a
refusal`). A base side that
parsed a packages map against a head side that did not is a
`lockfile-downgrade` error, exit 2, never a diagnostic; that and every other
way the lockfile set can lose what this tool reads is the lockfile
downgrade rule, described in its own section below. Pinned by the tests named
`a tampered node_modules/lodash is caught when lockfileVersion is the string
"3"`, `... is the number 1`, `... is null`, `... is deleted`, and `a base
with a packages map whose head loses it (v1 shape) is not a clean pass`; the
real-v1 control is `a real v1 lockfile on both sides keeps only the v1
diagnostic`. The version still decides what the install-script flags mean, and
a mismatch is a finding of its own: see "Install scripts are not only a flag".

**A pnpm entry with no tarball URL has an implied one.** pnpm records a
registry resolution as `{integrity}` alone and writes `tarball` only when
the URL is not the registry's standard one. So "no URL" is not "nowhere to
compare from": `checks/tamper.ts`'s `impliedRegistryEntry` gives such an
entry the tarball its registry serves for name@version (the scope pin, else
the project default registry, else the public one -- read from the base
ref only under `--trust-base`; under plain `--base` the head's `.npmrc` is
used, exactly as `.dep-guard.json` is, so a head that edits its own
`.npmrc` moves this input), and
`compare` runs on the result. Before this, `{integrity: A}` becoming
`{integrity: B, tarball: <anywhere>}` at one version returned early on
"one side has no URL" and scanned clean. Only an entry with an integrity
hash and no URL is given one; a git or directory entry has neither and is
not invented a registry origin. Separately, and for npm as well, a rewritten
hash at a held version where exactly one side names a location is
`integrity-changed` outright (a new `else if` in `compare`), because there is
no location to hold constant. The algorithm ladder may relabel there and
never forgive: a move to a weaker algorithm is `integrity-downgraded`, every
other rewrite, an upward one included, stays `integrity-changed` (tests
`sha512 to sha1 while resolved is dropped is integrity-downgraded` and `sha1
to sha512 while resolved is dropped is still integrity-changed and
critical`). The ladder's forgiveness of an upward rehash at the same URL
assumes the same URL means the same bytes, which holds only while the
`.npmrc` the install reads is the one the comparison side had: when the
judged side's `.npmrc` differs from any comparison side (`--base` or HEAD by
bytes, the trust base by its own comparison), nothing is forgiven and the
rewrite is `integrity-changed` (`CheckContext.npmrcChanged`; tests `an upward
rehash at the same URL is reported as integrity-changed when .npmrc changed
in this change`, `N9: npm: a head .npmrc plus a sha1 to sha512 rehash at the
same URL is integrity-changed`, `pnpm: a head .npmrc plus a sha1 to sha512
rehash is integrity-changed`, controls `control: an upward rehash at the
same URL with .npmrc unchanged is not a finding` and `control: the same
rehash with .npmrc unchanged is not a finding`). Pinned by `integrity rewritten and a tarball
URL on another host added at the same version`, `integrity rewritten and
repointed to another package tarball on the same registry`, `a tarball URL
on another host added with the integrity unchanged`, `the project default
registry is what the implied URL is derived from`, `an npm entry that drops
"resolved" while rewriting integrity at the same version is
integrity-changed`, and the controls `a tarball URL equal to the implied
registry tarball is not a finding`, `control: an integrity-only rewrite
still gives integrity-changed` and `control: removing the integrity hash
still gives integrity-removed`. What is NOT covered: a registry configured
somewhere the scan cannot see (a user-level `~/.npmrc`, an environment
variable). pnpm's behaviour on the tampered `tarball` was checked by running
`pnpm install --frozen-lockfile` against such a lockfile, which requested the
tarball URL from the foreign host.

**Every npm and pnpm lockfile at the root is checked, and shrinkwrap counts.**
`git-source.ts`'s detection used to be first-present-wins over
`package-lock.json`, `pnpm-lock.yaml`, and the unparsed formats, and never
looked at `npm-shrinkwrap.json`, which npm prefers over `package-lock.json`
(checked: with both present, `npm ls --package-lock-only` prints the
shrinkwrap's resolved value). A clean file beside a tampered one therefore
scanned clean. `loadLockfiles` now reads `npm-shrinkwrap.json` first, then
`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `bun.lockb`;
the first one this tool READS (npm with a packages map, or pnpm) is the
primary lockfile (the one the run summary names and the manifest walk
selects from), falling back to the first present when none is read (test
`the primary lockfile is the first one this tool reads`), and every other
npm or pnpm one rides in `RepoState.extraLockfiles`, which
`computeDelta` diffs against the before-side file with the same path (else
the same format) and appends to `lockEntryChanges`, each change tagged with
its own `lockfilePath` and `lockfileFormat`. A `multiple-lockfiles`
diagnostic names them. `LOCKFILE_FILE_NAMES` is derived from the same list, so
the empty-scan probe in `scan.ts` recognises a shrinkwrap. Deliberately not
done: choosing one lockfile from the `packageManager` field, because a
developer machine and CI may not agree and checking all of them needs no
such guess. yarn and bun beside npm or pnpm are not added as extras, since
they have no entries to diff; their presence is recorded in the lockfile
inventory instead, where the downgrade rule and the
`lockfile-unread-sibling` diagnostic read it. Pinned by `a clean package-lock.json
decoy beside a tampered pnpm-lock.yaml`, `a tampered npm-shrinkwrap.json
beside a clean package-lock.json`, `a tampered npm-shrinkwrap.json newly
added beside the package-lock.json the base already had`, `npm-shrinkwrap.json
alone is read as the npm lockfile`, `a repo whose only surviving file is an
npm-shrinkwrap.json is could-not-run, not dependency-free` and `a single
lockfile raises no multiple-lockfiles diagnostic`.

**Every git spelling npm accepts is git, and an added lockfile entry is
judged on its own source.** `manifest.ts`'s `classifySpecifier` read only
`git+`, `github:` and `git:` as git; `attacker/lodash` (bare shorthand, npm's
github shorthand), `gitlab:`, `bitbucket:`, `gist:`, `sourcehut:`, `ssh://`
and scp-style `git@github.com:o/r` all classified as registry, so the
git-source signal never ran. The rules are npm-package-arg's and
hosted-git-info's, and the expected values in the tests are npm's own
answers from its bundled `npm-package-arg`, not this scanner's opinion --
including the cases npm does NOT read as git (a local path, `o/r/`, `a/b/c`,
and scp-style on a host npm does not know, which it reads as a directory).
Second, `checks/tamper.ts`'s lockfile walk used to skip an ADDED entry
outright ("nothing to compare it against"), so a transitive dependency
newly resolved from a git or non-registry URL raised nothing.
`lockEntrySource` now classifies the resolved URL of an added entry alone:
git scheme or a forge source archive is git; any other scheme is a url
source; an http(s) URL is judged by HOST first: a host outside the registry
set (the public registries plus every `.npmrc` pin or default registry --
the pins come from the base only under `--trust-base`) is a url source
whatever its path looks like, because the path is the part an attacker
chooses. Path shape only grades severity: a registry-shaped path
(`/name/-/file.tgz`, or the GitHub Packages `/download/@scope/name/ver/sha`)
on an unknown host is `high`, anything else `critical`, and the message says
to declare a legitimate private registry in the project `.npmrc`
(`.dep-guard.json` has no key for this and none was added). Tests `B2:
an evil host with a registry-shaped path blocks under --base, at high,
naming the .npmrc remedy`, `... unshaped path is critical`, `under
--trust-base a head .npmrc that vouches for the evil host does not clear
it`, `a host pinned in the project .npmrc raises nothing`, and `GitHub
Packages with the host pinned raises nothing, and without the pin it is a
finding`. A dependency the specifier walk already reported is not reported
again under a second spelling of the signal, but only when the added
entry's canonical source (`declaredSourceIdentity` against `lockEntrySource`'s
identity: same repo for git, same host and path for a url) equals the
declared one; matching on the package name alone let one declared git
dependency hide a nested copy fetched from an attacker's host (tests `B1:
delta mode reports the nested evil url source...` and `audit mode reports the
nested evil url source at critical`). The dedupe key for findings now
includes the lockfile path, so the same signal in two lockfiles names both
(`N6`). Known limitation: that key is the check's own dedupe, NOT the
fingerprint. `fingerprint.ts` hashes only ruleId, packageName, manifestPath
and `details.signal`, so the same signal in two lockfiles is two findings
with one fingerprint, and one baseline entry suppresses both. Adding
`lockfilePath` to the hash would change every existing fingerprint and
break adopters' baselines, so it was deliberately not done. A lockfile
present only on the head side is compared against the
base's primary lockfile when no same-path or same-format file exists (`N2`).
`lockfiles/pnpm.ts` now
records a pnpm `{type: git, repo, commit}` resolution as
`git+<repo>#<commit>`; before, it recorded nothing and a pnpm git entry
could not be told from a bare one. Pinned by the `D4` tests: `"attacker/lodash"
is git` and one test per form in that describe block, `a manifest that swaps
a registry range for "attacker/lodash" scans as a blocking git source`,
`npm: a new transitive entry resolved from a git URL`, `npm: a new transitive
entry resolved from a non-registry tarball URL`, `npm: a declared git
dependency is reported once, by its specifier, not again by its lock entry`,
`pnpm: a new entry whose resolution is a non-registry tarball`, `pnpm: a new
entry whose resolution is a git commit`, and the controls `npm: a new entry
from an ordinary registry tarball raises nothing`, `npm: a new entry from the
project registry host with no /-/ tarball path raises nothing` and `pnpm: a
new entry with an integrity-only registry resolution raises nothing`.

## The lockfile set may not lose coverage or gain unread bytes (0.10.1)

**The inventory.** Each side of a scan lists every file whose name is a
known lockfile name, at any depth, read or not, with the git blob id of its
bytes (`RepoState.lockfileInventory`, built in `git-source.ts`). A git side
takes ids from `ls-tree -r` or `ls-files -s`; the working tree from `git
hash-object`, which applies the same clean filters git applies when storing.
Identity is never a hash of decoded text: reads are utf8 strings, and two
different binary lockfiles can decode to the same one (test `a bun.lockb
that changes in one invalid utf8 byte beside a covering lockfile is
refused`). A lockfile name that is a symlink (mode 120000 on a git side, a
link on the working tree, never followed) or that exists but is a directory
is listed with a null id, and a null id never compares equal and can never
be acknowledged: a link's text stays the same while what it points at
changes (tests `a head yarn.lock that is a directory beside a covering
lockfile is refused`, `a head yarn.lock that is a symlink cycle beside a
covering lockfile is refused`, `a symlinked root lockfile whose target
changes is refused on the working tree`, `a symlinked root lockfile is
refused on a staged scan, from its git mode` and `an acknowledgement can
never match a symlinked lockfile`). On the working tree, files below the
root are the tracked ones.

**A symlinked input is never parsed.** On every side, a root lockfile this
tool parses (`npm-shrinkwrap.json`, `package-lock.json`, `pnpm-lock.yaml`),
the root `package.json`, or a workspace member's `package.json` that is a
symlink is not read (`git-source.ts`, `screenSymlinkedInputs`). A git side
decides from the entry's mode (120000) in its listing, never from the link
text; the working tree decides with `lstat` and never follows the link.

On the side being judged (the index under `--staged`, the working tree
otherwise) the scan is could-not-run, exit 2 (`symlinked-input`), with a
message naming the path and saying to replace the link with a regular file.
On a comparison side (HEAD under `--staged`, the `--base` ref, the trust
base) the path is treated as absent there and the
`symlinked-input-comparison-side` diagnostic names it and the side. It
contributes no entries and no coverage on that side, so the judged side's
regular file is compared against nothing and every entry in it is judged
as new; it cannot make a judged change look unchanged, and it is not a
lockfile an acknowledgement or the deletion form can name. The pull request
that replaces such a link with a regular file therefore passes when the new
file is clean. In that pull request the checks that compare a lockfile entry
with its earlier resolution have no earlier resolution to compare against for
that file, so the note is printed and the lockfile in that pull request
should be reviewed by a person.

Tests: `a symlinked pnpm-lock.yaml whose link text is a valid lockfile is
refused on a staged scan`, `a symlinked pnpm-lock.yaml on the head side of
a pull request is refused`, `a symlinked root package.json on the head side
of a pull request is refused`, `a symlinked pnpm-lock.yaml in the working
tree is refused without following it`, `a symlinked package-lock.json is
refused on a staged scan`, `a symlinked root package.json is refused on a
staged scan`, `a symlinked workspace member package.json is refused on a
staged scan`, `a root manifest that is a symlink out of the root is
refused, never read`, `a pull request that replaces a symlinked
pnpm-lock.yaml on the base with a clean regular file passes`, `a symlinked
pnpm-lock.yaml on the base does not hide a head lockfile entry resolved
from another host`, `a symlinked pnpm-lock.yaml on the trust base alone is noted,
not refused`, `a symlinked pnpm-lock.yaml at HEAD replaced by a regular
file in the index passes a staged scan`, `a pull request that replaces a
symlinked root package.json on the base with a regular file passes` and `a
symlinked root package.json on the base never hides a dependency the head
adds`. A symlinked `yarn.lock` or bun lockfile is only recorded as present
and keeps the inventory rule above.

**The rule** (`delta.ts`, `refuseLockfileDowngrade`). A lockfile is READ when
this tool parses its entries (npm with a packages map, or pnpm); a side has
COVERAGE when a read lockfile on it has an entry. When the comparison side
has coverage, the judged side may not carry a root lockfile this tool does
not read whose blob differs from the same path there (a new path, and a path
that was read there, both count), and may not lose coverage while any
manifest declares a dependency a lockfile would record: every non-exempt
dependency in any section, peerDependencies included, except names of
workspace packages discovered as manifests. That exemption reads
`ParsedManifest.name`, never the lockfile's `"link": true` entries, which the
lockfile author writes (test `a package-lock.json gutted by marking lodash
"link": true is refused`). Independently of coverage, an npm lockfile read on
the comparison side may not become an unread npm lockfile under either npm
name. In a multi-document pnpm lockfile, every document shaped like a pnpm
lockfile is read (see "A pnpm lockfile is a YAML stream" below); the bytes
outside the documents that are read are unread bytes of that file, compared
in order with the same path, directives and separators included (tests `a
document not shaped like a pnpm lockfile, newly added, is refused`, `... that
is duplicated is refused`, `one of several documents not shaped like a pnpm
lockfile, removed, is refused`, `the only document not shaped like a pnpm
lockfile, removed, is refused`, `a YAML directive added before a document not
shaped like a pnpm lockfile is refused`, control `control: an unchanged
document not shaped like a pnpm lockfile keeps the multi-document note`).
Such a refusal is acknowledged by the plain lockfile path and its blob (test
`a changed pnpm document this tool does not read prints exactly one entry,
for the plain lockfile path and its head blob`). Every violation is one error,
`lockfile-downgrade`, exit 2, never a finding, with one message that names
which half fired and the paths. Tests: the `N7:` group in
`silent-passes.test.ts`, among them `a clean package-lock.json kept and a new
yarn.lock added is refused`, `a package-lock.json gutted to zero entries
while package.json declares lodash is refused`, `a v1 package-lock.json added
beside a parsed pnpm-lock.yaml is refused`, `a yarn.lock beside a covering
package-lock.json that changes is refused`, `the only lockfile deleted while
dependencies are still declared is refused, and the message says so`, and
the controls `control: pnpm replaced by an npm v3 lockfile with entries
resolves`, `control: every dependency removed and the lockfile emptied
resolves`, `control: bun.lockb replaced by bun.lock with no readable lockfile
on the base resolves`, `control: one of two covering lockfiles deleted
resolves`, `control: a lockfile left with only workspace links while only
workspace packages are declared resolves` and `control: a pnpm lockfileVersion
5.4 lockfile migrated to v9 resolves`. An unread root lockfile beside a
read one on a run this rule does not refuse (it is unchanged, its change was
acknowledged, or the run has no comparison side) is named in
`lockfile-unread-sibling` (`control: an unchanged legacy yarn.lock beside
package-lock.json resolves with lockfile-unread-sibling`).

**Every comparison side.** With `--base` and `--trust-base` this rule is
evaluated against the `--base` side and against the trust base, and fails if
either fails. (The entry-level checks compare against the `--base` side.)
When the trust base is the same tree as the `--base` side, that side is
reused rather than read again. With `--trust-base` alone
the trust base is the comparison side for the lockfile set while findings
stay an audit. With `--staged` it compares the index with HEAD only, even
under `--trust-base`, because every commit on a migration branch would
otherwise be refused. Tests: `N11:` `--trust-base alone: npm replaced by yarn
is refused against the trust base`, `--base X --trust-base Y where X already
has the yarn.lock and Y does not is refused`, `control: --staged with
--trust-base compares the index against HEAD only`, and at the CLI `--base
with --trust-base exits 2 with lockfile-downgrade on stderr` and
`--trust-base alone compares the lockfile set against the trust base and
exits 2`.

**The acknowledgement is for exact bytes, from the comparison side only.**
`acknowledgedLockfiles` entries (`PATH:BLOBID`, PATH a root lockfile name,
BLOBID a full lowercase blob id, split on the last colon, anything else
`config-invalid`) clear the rule for exactly the named bytes: a changed unread
file by its blob on the judged side; lost coverage when every root lockfile
on the judged side is named; and, when the judged side has no root lockfile,
a removal only when every covering lockfile of the comparison side is named
with its blob there. Entries come from the trust base's config when there is
one, else from the `--base` ref's, else from HEAD's for `--staged`; the
judged side's config never clears its own refusal. Without a trust base that
config is read only after the rule has refused. An acknowledgement clears
this rule and nothing else, changes no fingerprint, and every use is named in
`lockfile-downgrade-acknowledged`. The refusal prints the entries to add and
the one place they are read on that kind of run (tests `on a staged scan the
refusal says to commit the entry first, because it is read from HEAD` and
`on a --base run without a trust base the refusal names the --base ref`).
An acknowledged lockfile this tool reads keeps every entry check (test `an
acknowledged lockfile this tool reads still has its entries checked`).
Tests: the `N13:` group, among them `an entry added only on the head does not
clear`, `an entry for a different blob id does not clear`, `an entry for the
right blob clears a changed unread lockfile beside a covering one`, `the
deletion form clears only when every covering base lockfile is named with its
base blob id`, `a partial deletion set does not clear`, `without a trust
base, an entry only in the working tree does not clear`, `on a staged scan an
entry only in the index does not clear`, `an acknowledgement does not
suppress a finding in a lockfile this tool reads` and `the refusal prints the
exact entry to add and says it goes on the base branch first`; config
validation in `loadConfig acknowledgedLockfiles`.

**Lockfiles below the root are read when this tool can read them.** npm and
pnpm lockfiles at any depth are parsed and judged.

Which file a finding names is NOT uniform across checks, and an earlier
version of this paragraph said it was. Corrected 2026-10-13 after an
independent audit found both halves false:

- `lockfilePath`: a lockfile-tamper finding carries the lockfile whose
  entry changed (`checks/tamper.ts`, the `report` helper and its callers
  pass `entryChange.lockfilePath` or `change.lockfilePath`), and so does a
  dependency-confusion finding from the lockfile walk. An install-script
  finding does NOT: `checks/install-script.ts` stamps `delta.lockfilePath`,
  the primary lockfile, on every finding, so in a repository with
  lockfiles in several directories it can name a lockfile that holds no
  entry for that package. Known open.
- `manifestPath`: an entry a manifest declares is anchored to the first
  declaring manifest `attributeLockNames` (`delta.ts`) finds, searching the
  lockfile's own directory first and then every manifest in the repository
  that has no lockfile of its own, whatever its directory. So an entry in
  `build/package-lock.json` can be anchored to `packages/vendor/package.json`
  when that manifest declares the same name and has no lockfile beside it.
  An entry no manifest declares is anchored to its lockfile. Known open;
  the anchor is part of the fingerprint, so changing it re-keys baselines
  and needs its own decision.

`package.json`,
`pyproject.toml` and `requirements.txt` are read at any depth. A manifest
with no dependencies (a `pyproject.toml` that holds only `[tool.*]` config)
counts as resolved, so it does not by itself make the scan a could-not-run
when another manifest or a read lockfile resolved. Paths git ignores are
not scanned. A directory named `node_modules`, `.venv`, `venv`, `dist`,
`build`, `vendor` or `vendored` drops only an undeclared stray manifest
under it, named in `manifest-skipped-dirname` (`node_modules` and `.git`
are dropped without a note); a `package.json` a workspace pattern resolved,
a manifest with an npm-family lockfile in the same directory, a
`package.json` the workspace patterns of such an install root name, the
target of a `file:`, `link:` or `portal:` dependency or of an npm lockfile
link entry, and an npm-family lockfile at any depth are read whatever
directory names are on their path. Under `node_modules` only the
explicitly named ones are promoted: a local target or lockfile link
target, and a member reached through a symlinked workspace path outside
`node_modules`; a lockfile beside a manifest or a workspace pattern does
not promote anything there (0.17.0, "A target under node_modules is
read", below). A Python lockfile under a skipped
directory name is not read, though it still makes the manifest beside it a
project (below), and that manifest is parsed only to decide whether it
stops the scan; its dependencies are not read.
"Read" here means the manifest's lines reach the name checks; before
2026-10-13 a lockfile under such a directory was read while the manifest
beside it was dropped, so none of its names were checked (see "A manifest
beside a lockfile is a project" below). Every other `package.json` git tracks is read, test fixtures and
templates included; an `ignorePaths` entry is how one is dropped, read from
the trust base on a run with `--trust-base` and from the tree being scanned
otherwise, plain `--base` included. `pyproject.toml` is parsed as TOML and dependencies come from
`project.dependencies`, `project.optional-dependencies` and the poetry
tables only.

Manifests that do not parse (0.15.0; design
`docs/design/2026-10-18-unparseable-stray-manifests.md`):

- A manifest that does not parse is exit 2 (`manifest-parse`) unless it is
  a stray that `ignorePaths` covers (read from the trust base on a
  `--trust-base` run, otherwise the config on disk), in which case it is
  dropped with `manifest-unparsed` and counted in
  `run.ecosystems.*.notParsed`. There is no default drop. Reason, as
  measured in review: bun 1.3.10 installs from a `package.json` with
  comments, trailing commas, single quotes, hex or leading-dot numbers, and
  arbitrary text after the first complete value, all of which fail
  `JSON.parse` and the last of which fails any JSONC reader; npm 10.9.8
  and pnpm 9.15.9 refuse all of them. "Not JSON" is therefore not "not
  installable", and no syntax test separates a broken fixture from a file
  bun installs from. A head that adds the entry for its own broken file
  still exits 2 under `--trust-base`.
- When every manifest that does not parse is a stray, the others are judged
  and reported, and the run is still exit 2 with `run.couldNotRun` code
  `manifest-parse` (issue 215). The exit reads no finding and no finding
  control: `failOn`, the baseline, `allow` and an `ignorePaths` entry for
  some other path all leave it at 2, and so does a run that found nothing.
  The findings are those of a run whose `ignorePaths` covered exactly the
  broken files, before any other effect of such an entry. `loadStates`
  (`git-source.ts`) hands back a `ManifestHold` only to a caller that asks
  with `judgeRest`, and `scan` is the only one that does; any other caller
  gets the throw. The scan stops with no report, as it did before, when any
  broken manifest is a project, when one is on the trust base
  (`loadRefState`, and `stopIfTrustBaseForbids` in `scan.ts` when the
  `--base` ref is the same tree), or when no manifest is left to judge. A
  `--staged` run with `--trust-base` reads only which paths are projects on
  that ref, so a broken stray there does not stop it, as before.
- What such a run must not do: look anything up online (a manifest nobody
  read may define a private name), write SARIF (an uploader sends whatever is
  written, and code scanning would close the open alerts of the unread
  file), or print a line that reads as clean. A reason that would otherwise
  hold `run.couldNotRun` is said as a diagnostic, and an error thrown while
  the rest is judged is reported after the broken manifests, under
  `manifest-parse`.
- `run.manifests` is on every run: `found` is the sum of `judged`, `ignored`
  (did not parse, and `ignorePaths` covers it) and `notJudged.count`, all on
  the judged side. `notJudged.count` is exact and is the number to read;
  `notJudged.paths` is sorted and holds the first 100 paths at most
  (`MAX_NOT_JUDGED_PATHS`, `manifestCounts` in `git-source.ts`), so it is
  shorter than the count on a run with more. The text report prints the
  counts on its first line, at zero too, and names ten paths at most.
- A Python manifest left unjudged gives the resemblance check no local
  names. The names a `pyproject.toml` declares for the repository's own
  packages are read from the parsed file, so while it is a broken stray a
  low resemblance finding it would have suppressed, or one it would have
  produced, can differ from the run with the file fixed. The run is exit 2
  either way.
- A manifest is a project, and stops the scan when it does not parse
  whatever `ignorePaths` says, when it is the root `package.json`; a root
  workspace member; in a directory with a lockfile dep-guard recognises, of
  any ecosystem (npm, pnpm, yarn, bun, `uv.lock`, `poetry.lock`,
  `pdm.lock`, `Pipfile.lock`); named by the workspace patterns of such an
  install root, or by `[tool.uv.workspace].members` and not `exclude` of a
  `pyproject.toml` beside `uv.lock`; or the target of a `file:`, `link:` or
  `portal:` specifier or of a `"link": true` npm lockfile entry. pnpm
  `importers` and `yarn.lock` workspace entries are not inputs. Nothing
  under `node_modules` is a project as a root, a member, an install root
  or its member, or beside a lockfile; a local target or lockfile link
  target there, and a member a symlinked workspace path outside
  `node_modules` lands on there, is (0.17.0, "A target under node_modules
  is read", below). Every input is subject
  content and can only add a project path (`classifySide`, `git-source.ts`);
  a negation inside one input (a `!` workspace pattern) removes only a path
  that input alone would add, never one another input adds, since each
  input is evaluated with its own negations only (0.16.0).
  A failure at the root manifest or at a member the root workspace walk
  read is a project by its parse site, whatever the classification says:
  the walk can reach a member the listing shows under no pattern (a
  symlinked member directory resolves to its real path on the working
  tree, a gitignored directory on disk is listed by readdir and not by
  git, case-insensitive expansion under `core.ignorecase`), so the root
  manifest and every root workspace member stop the scan whatever
  `ignorePaths` says.
- A manifest under a skipped directory name that is a project only through
  a Python lockfile beside it, or as a uv workspace member, is parsed only
  to decide whether it stops the scan; its dependencies are not read, and
  its `manifest-skipped-dirname` note says so.
- Each side computes its own project paths. A judged-side error is fatal
  when the judged side or the `--base` or `HEAD` comparison side counts the
  path as a project; a comparison-side error only when that side does. For
  a file `ignorePaths` covers, the trust base contributes the entry only,
  never project paths; its own errors are decided by its own projects
  (`settleParseFailures`). For a judged-side stray no entry covers, the
  trust base's projects count too: a path that is a project there stops the
  scan with no report (`stopIfTrustBaseForbids`, `scan.ts`; issue 215), and
  so does any path when that ref's projects could not be read. Without it a
  head could delete the lockfile beside a project, or its workspace entry,
  and have its own broken manifest treated as a stray on a run with
  `--trust-base` and no `--base`. That check goes by path, so it cannot
  tell a project the change moved from a new stray. So on a run that names a
  trust base, when at least one manifest on the judged side was not judged
  and at least one project manifest the trust base has is at no manifest
  path on the judged side (moved, replaced by another kind of manifest, or
  removed), the scan stops with no report
  and the same `manifest-parse` refusal, which says that a manifest could
  not be read and a trust-base project is gone, and to fix the unreadable
  file or make the change without it: when both happen in one change the run does not
  guess. It reads nothing from the unreadable file. A project the trust base
  has is one with a position there whose file that ref lists, since the root
  `package.json` has a position whether or not it exists
  (`ProjectClassification.manifestPaths`, `state.ts`). A project deleted
  with every manifest readable stops nothing, a broken stray with every
  trust-base project still in place has the rest judged, as it does when one
  of them stays at its path as a stray (its lockfile deleted), and a run with no
  trust base is unchanged. The trust base's reasons excuse an
  `ignorePaths` drop, and never make the failure of a covered file fatal
  (0.16.0, "ignorePaths cannot cover a path the change wires into the
  install").
- The project set is computed from the whole listing whatever the scan
  prefix; out-of-prefix files are read for classification only and raise
  no diagnostics except `classification-input-unread`, and an unreadable
  input that would stop a root scan makes every manifest under the prefix a
  project. An out-of-prefix stray a root scan would drop contributes
  nothing. "Every manifest under the prefix" holds for the read gate too
  (fix round 7 of 0.16.0; the gap was pre-existing since 0.15.0): while a
  side has such an input, every manifest under the prefix outside
  `node_modules` is read past the skipped-directory-name filter, so a
  manifest under `build/` inside the prefix is read for names and, when it
  does not parse, stops the scan. See "ignorePaths cannot cover a path the
  change wires into the install", the subdirectory read gate.
- Every fatal manifest parse error of every side and every parse site (the
  root manifest, a root workspace member, every other manifest) is reported
  in one exit 2, ten paths at most, judged side first, then root, members
  and the rest, then path. A lockfile parse error keeps its own throw and
  code. No exit 2 message carries parser text or a raw key from the file: a
  non-string specifier prints the key's leading npm name characters
  (`npmNameFragment`, `manifest.ts`), and the syntax or shape class is
  decided after the byte order mark is stripped.
- The same error says how many manifests were found on the judged side (the
  ones that did not parse included) and how many were judged, none on a run
  that stops with no report, and, when a listed path can be cleared by an
  entry, shows the `ignorePaths` JSON for `.dep-guard.json` (issue 215). A
  path that is a project on any side is never in that JSON, since no entry clears it. Nor is a path the matcher
  would read as more than that one file (`writableAsExactEntry`,
  `git-source.ts`): one with a `*`, which makes the entry a glob, or one
  whose entry also matches another manifest, failure or lockfile path on a
  loaded side, such as one under a directory of that name. When one is left
  out the error says, in one fixed sentence, that it cannot be written as an
  exact entry, and the advice on that file says only to fix it (on the base
  branch for a comparison side), not to cover it with `ignorePaths`. The
  message names where the config is read, as `scan.ts`
  reads it: the trust base on a run with `--trust-base` (with or without
  `--base`), and the tree being scanned otherwise, plain `--base` and
  `--staged` included; the per-file advice follows the same rule. Each entry is the exact path
  in the form the matcher takes (`ignorePathsEntry`, `git-source.ts`): a
  leading `./` when the path begins with whitespace, which the matcher
  trims, and escapes for the characters `sanitizeText` strips. Tests: E4 to
  E9 below, and `a manifest-parse refusal says how to leave a broken fixture
  out` in `cli.test.ts`, which writes the JSON shown back and scans again.
- An `ignorePaths` entry whose only effect is dropping a manifest that does
  not parse, on the judged or the comparison side, is a match and is not
  reported as `ignore-path-unmatched` (`scan.ts`).
- The paths that reach an out-of-prefix read quietly or meet a symlinked
  out-of-prefix input are tested: a tracked directory replaced on disk by a
  symlink out of the repository makes a classification read hit
  `path-outside-root`, which a subdirectory scan does not report; a
  symlinked out-of-prefix `package.json` is unread on the judged side and
  contributes nothing on a comparison side.

Tests (`nested-manifests.test.ts`): the 0.14.0 tests `an unreadable stray
package.json on an ignorePaths path does not exit 2`, `an unreadable stray
package.json with no ignore entry exits 2 and names the path`, `under
--trust-base, a head that adds the ignorePaths entry for its own broken
package.json still exits 2`, `an ignored package.json beside its own
lockfile that does not parse still exits 2`, `an ignored member a nested
install root's workspace patterns name that does not parse still exits 2`
and `an ignored workspace member that does not parse still exits 2`,
unchanged; and the describe blocks `vouched positions (0.15.0)` (T1, T4,
T5, T7), `Python manifests beside a lockfile (0.15.0)` (P1 to P4), `an
ignorePaths entry that only drops an unparsed manifest (0.15.0)`, `which
side decides (0.15.0)` (T11, T11b, T12, T13: a separate trust base that
alone counts a path as a project does not make it fatal, with a control),
`a root workspace member the walk reaches is always a project (0.15.0)`
(a symlinked member under `--base` and `--trust-base`, a gitignored member
present on disk), `subdirectory scans (0.15.0)` (S1 to S10), `every fatal
parse error in one exit 2 (0.15.0)` (E1 to E9) and `manifest-parse
messages carry no file content (0.15.0)` (M1 to M3), and `strays that do not
parse: the rest is judged and the run is still exit 2` (P1 to P15, issue
215; P13 is the stop when a trust-base project is gone, with its controls,
P14 what a refusal on the head and on a separate trust base prints, P15 the
cap of 100 on `notJudged.paths`). What the text report says on such a run is held by `renderText: the
manifests judged and not judged` in `output-text.test.ts`, and stdout,
stderr and the exit code by `cli.test.ts`. Bench tests
(`bench/tests/row-config.test.mjs`): B1 to B4.

Mutation-checked, each applied, shown red, and reverted (2026-10-18): any
default drop for a syntax failure turns T7, E1, E2 and the three 0.14.0
no-entry and `--trust-base` tests red; limiting projects to `package.json`
turns P1 (all six rows), P2, P3 and the ignored P4 row red; pairing rule 3 by ecosystem
turns only the P1 `package-lock.json` row red; building rule 3 from the
npm-family lockfile names only turns the five Python-lock P1 rows, P2, P3,
both P4 rows, the P4 control (its note) and the S6 `uv.lock` row red; not parsing a project under a skipped
directory name that is not promoted (rule 3 after the directory-name
filter) turns both P4 rows red; dropping uv members turns only P2 red;
dropping rule 5 specifiers turns T4 (three rows), S4 and the M3 `file:`
rows red; dropping rule 5 link entries turns T5, S5 and the M3 link rows
red; the judged side's projects only turns both T11 rows and the T13
control red; applying the union to comparison-side errors turns only T11b
red; classifying from the files under the prefix turns S1 to S6, S8 and
the S10 judged-side row red; taking a root workspace member's position
from the classification instead of its parse site turns the symlinked and
the gitignored member tests red; never splicing the quiet reads'
diagnostics turns only the S9 `path-outside-root` test red; a symlinked
out-of-prefix input stopping on every side turns only the S10
comparison-side row red, and never stopping turns only the S10 judged-side
row red; an unreadable
out-of-prefix input contributing nothing turns S3 (both) and S6 (three
rows) red; failing closed on an out-of-prefix input a root scan would drop
turns only S7 red; emitting scanned-file diagnostics for out-of-prefix
files turns only S9 red; listing only the first fatal error turns E1 and
E2 red; settling the comparison side before the judged side is loaded
turns only E1 red; folding a lockfile parse error into the manifest list
turns only E3 red; deciding the class before stripping the byte order mark
turns only M1 red; printing the raw dependency key turns only M2 red;
echoing `JSON.parse` text turns the six M3 rows of the body the parser
quotes red (the npm/cli shape alone does not, since V8 does not quote that
input); not collecting the root manifest's failure turns E1 and the two M3
root rows red, and not collecting a root workspace member's turns E1, the
two M3 member rows and the 0.14.0 workspace-member test red; reading
`ignorePaths` from disk instead of the trust base (in `scan.ts`) turns only
the `--trust-base` test red. Bench: accepting a `config` without
`configNote` turns B1 red, allowing any config key turns B2 red, checking
only `.dep-guard.json` turns the B3 `.dep-guard.local.json` row red, and
treating a missing `configApplied` as no drift turns both B4 direction
tests red. For issue 215 (2026-12-23), each applied alone and reverted:
exit 1, or the findings' own exit, on a held run turns P1 to P6, P8 and P12
or a part of them red; letting `failOn` or the baseline decide it turns only
the P2 controls test red; treating a broken project as a stray turns the
P10 `--base` rows, E4, T1, T4, T5 and M3 rows red; ignoring the trust
base's projects turns ten P10 tests red; not stopping for a trust base that
is also the `--base` side turns only P9 red; doing the lookups turns only P5
red; dropping the nothing-judged rule turns only the P3 rows for it red.

Lockfile
coverage is judged per directory: an unread root lockfile that changed is a
downgrade only when the root had a read lockfile with entries on the
comparison side, and a directory whose read lockfile is gone on the judged
side while a manifest it recorded still declares dependencies is a
downgrade, a lockfile higher up notwithstanding; a lockfile below the root
present on the comparison side and absent on the judged side is named in
`lockfile-nested-removed`. `dep-guard scan <path>` reads the named
directory and nothing above it; a lockfile in an ancestor directory is
named in `lockfile-outside-prefix` and not applied, and paths stay relative
to the git root. A lockfile this tool does not read (yarn, bun, a v1 npm
file) below the root is still not judged. One whose blob differs from the
comparison side, a new one included, is named in `lockfile-nested-changed`,
which says the run says nothing about what would be installed from it; the
run continues and the exit code is decided by the findings. A path covered
by `ignorePaths` (from the same config the findings filter uses: the trust
base's on a `--trust-base` run, otherwise the `.dep-guard.json` on disk in
the scanned repository, which is the judged side's) drops findings under
that path, and an unread lockfile there is `lockfile-nested-ignored`
instead. Such an entry is not reported as unmatched. The no-lockfile note
`lockfile-missing` is printed only when the inventory is empty and the
judged side holds an npm manifest;
`lockfile-not-read` names every lockfile this tool does not read.
`--staged`, `--base` and `--trust-base` compare each manifest with the same
path on the other side. Tests: `manifests below the scan root`, `a skipped
directory name does not hide a declared package or a lockfile`,
`pyproject.toml`, `lockfile coverage is judged per directory`, `a root
lockfile does not stand in for a deleted nested one`, `a finding names the
lockfile that changed`, `scan <path> says when an ancestor lockfile was not
read`, `a frontend and backend layout with nothing at the root` and the
`N8:` group.

**Two hashless unreadable resolutions at a held version are a finding.**
When both resolved values are unreadable, neither side has an integrity
hash, the version is held and the location text moved, `compare` raises a
high `resolution-unreadable` (`checks/tamper.ts`); a moved version stays the
`tamper-resolution-unreadable` diagnostic. Tests `two unreadable resolutions
at a held version, with no hash on either side, are one high
resolution-unreadable` and `two unreadable resolutions where the version
moved, with no hash on either side, are noted, not reported`.

**A scope pinned to a private registry skips the corpus check.** A new
dependency whose scope the `.npmrc` pins to a non-public origin is not
checked against the public corpus and `unknown-package-private-scope-skipped`
names the scope (`checks/existence.ts`, `privatePinnedScope` in
`online/registry-scope.ts`). Only the scoped-pin half counts: a private
default registry does not. The pins are the trust base's under
`--trust-base`. Tests `a name whose scope is pinned to a private registry is
skipped with a diagnostic naming the scope`, `a name whose scope is pinned
to registry.npmjs.org is still reported`, `an unscoped name under a private
default registry is still reported`, `a pin added only on the head does not
clear a new private-scope name` and `a pin on the trust base clears it even
when the head deletes .npmrc`.

**pnpm from lockfileVersion 5.x.** `parsePackageKey` reads the 5.x
`/name/version` and `/@scope/name/version` keys (peer sets after `_`
dropped), and `requiresBuild: true` is an install script in lockfiles older
than v9; `pnpm-no-install-script-flag` is raised only for a lockfile not
provably older than v9. Tests: `parsePnpmLockfile lockfileVersion 5.x keys
and requiresBuild`.

**Workspace patterns: what is expanded, and the rest refuses.** Each list
(`package.json` workspaces, `pnpm-workspace.yaml` packages) is resolved on
its own, by the rules of npm's workspace mapper as measured against npm
10.9.8's `@npmcli/map-workspaces` (`discoverWorkspaceDirs` in
`git-source.ts`): patterns in order; a run of leading `!` negates when odd;
one leading `./` or run of `/` is stripped; a positive pattern cancels an
earlier exclusion its text matches, and an exclusion left at the end removes
the positive patterns its text matches; a backslash in a positive pattern is
a separator; `*` matches within any segment and a segment that is exactly
`**` matches zero or more directories, neither matching a name that starts
with `.` unless the pattern does; `node_modules` is never a workspace; runs
of slashes read as one. On a git side (the index or a ref) of a repository
whose `core.ignorecase` is true, pattern segments, literal and wildcard,
match directory names without regard to case, as npm does on a
case-insensitive file system; with the setting false or unset, matching is
exact. This only ever widens the scan (the `N16:` group, four tests, both
settings, for `lib/a` and `lib/*` against `Lib/A`). The expected results in
the test group `package.json workspaces resolve to the directories npm
maps` are npm's own output for the same tree. Whether pnpm resolves `pnpm-workspace.yaml` the
same way is not established here. What is not reproduced refuses: a
positive pattern with a `..` segment or a drive letter (when a `..`
pattern resolves inside the repository the message says to write it
without the parent segment) or using other glob syntax (`?`, `[...]`, `{...}`, extglob groups,
unless the directory it would expand has no subdirectories) is
`workspace-glob-unexpandable`, exit 2, and so is a `**` walk deeper than 32
directories; each message says how to rewrite the pattern. That refusal is
made on the side being judged only. On a comparison side the same pattern
names no workspace packages there and is noted in
`workspace-pattern-unread-comparison-side`, so the judged side's members
are compared against fewer manifests and their dependencies count as new,
and the pull request that rewrites the pattern passes when it is clean. In that
pull request the checks that compare a lockfile entry with its earlier
resolution have no earlier resolution to compare against for that file, so
the note is printed and the lockfile in that pull request should be reviewed
by a person
(the `N17:` group, among them `a pull request that rewrites an
unexpandable base workspace pattern passes, with a note`, `an unexpandable
workspace pattern on the head side is still refused` and `an unexpandable
base workspace pattern never hides a dependency the head adds to a
member`). A pattern with a
`.` segment, which npm maps to nothing, and `.` itself, which npm maps to
the root that is always scanned, are notes (tests `the pattern "." is noted
as the repository root, which is scanned anyway` and `a pattern with a
parent segment that resolves inside the repository is refused for the
segment`). An
exclusion that cannot be applied exactly is not applied and noted, which only
ever widens the scan. A `**` walk visits each real directory once per
pattern position, so a symlink loop ends it. Tests: that group, `a workspace
pattern reaching outside the repository root is could-not-run`, `a backslash
in a workspace pattern reads as a separator, so "..\evil" is could-not-run`,
`a workspace pattern naming a drive is could-not-run`, `a double star walk
ends at a symlink cycle`, `a pattern using glob syntax this tool cannot
expand is could-not-run`, `an exclusion this tool cannot apply only ever
makes the scan cover more`, and the `N12:` group.

**A leading byte order mark is accepted.** Every JSON and YAML file the scan
reads, and the project `.npmrc`, passes through one helper
(`withoutByteOrderMark` in `text.ts`) before it is parsed. npm's ini parser
honours the first `.npmrc` line after the mark, and so does this tool.
Tests: `a leading UTF-8 byte order mark is accepted wherever a file is
parsed` (its `.npmrc` case included) and `a root manifest and a workspace
manifest with a byte order mark are both read`.

## Path spellings have one source

Every path in a finding, a diagnostic, or a config match is anchored to the
git repository root and spelled the way `git-source.ts` produced it. It
resolves workspace directories by identity rather than by the spelling that
reached them, so a symlinked package directory is reported once, under its
real path, on both sides of a scan.

This matters far beyond tidiness, because three separate consumers key off
that spelling and none of them can tell a different spelling from a
different file. `ignorePaths` matches against it. The baseline matches
against it through the fingerprint, which hashes the manifest path. And the
two sides of a delta are paired by it -- if the git side and the working
tree side spell one package differently, every dependency of it reads as
removed from one path and added at the other. Anything that invents a path
of its own has to justify it against those three.

A finding the lockfile walk discovered is located IN THE LOCKFILE, and is
anchored there. It used to borrow the root manifest -- a file that has
nothing to do with a transitive entry -- on the reasoning that the root
manifest always exists. That reasoning ignored the three consumers above:
`ignorePaths: ["package.json"]`, a spelling `config-invalid` deliberately
allows so a monorepo can say it only cares about its workspace packages,
silently deleted every transitive tamper, install-script and pin-mismatch
finding in the repository. Anchoring them to the lockfile makes ignoring
them an explicit, comprehensible choice instead of a side effect, at the
cost of changing those fingerprints once -- cheap now, expensive after a
release. An entry a manifest DOES declare keeps that manifest, which is
also what lets a fact reached by both walks deduplicate into one finding.

Two fabricated anchors remain, both deliberate. `checkSingle` uses a
synthetic `package.json` for a question that has no file behind it, and
therefore skips both path-based filters, so that a repository's config for
an unrelated location cannot launder "is this name safe" into "clean". And
pnpm's workspace-wide `onlyBuiltDependencies` findings are anchored to the
root manifest, because the setting really is a property of the workspace
root and can live in that very file.

## A pnpm lockfile is a YAML stream, and which document is the project's is a rule, not a guess

`pnpm-lock.yaml` is not one YAML document. pnpm 12 self-manages the pnpm
binary and records that as its own document in the same file, separated by
a bare `---`, alongside the project's real lockfile. The parser used
`yaml`'s `parse()`, which throws `MULTIPLE_DOCS` on such a file, and the
throw arrived as `lockfile-parse` -- so every scan of a pnpm 12
repository was a could-not-run exit 2 that the umbrella turned into a
block on every commit, with no way around it. It reads the stream with
`yaml`'s streaming `Parser`/`Composer` now, capped.

The cap is a security property, not tidiness. A real pnpm 12 lockfile has
exactly two documents; anyone who can write the lockfile can instead make
it a stream of arbitrarily many, and a file of nothing but bare `---`
separators up to the 64 MB ceiling the git-diff path already imposes
composes one `Document` per separator and then materialises each with
`toJS()`, turning tens of megabytes into millions of Documents and array
entries before one is validated. So the stream is composed lazily and
fails closed the instant a document past the fourth appears -- four is
generous for a two-document format -- and nothing beyond the cap is ever
composed, nor anything materialised with `toJS()` until the whole stream is
known to be within the cap. `parseAllDocuments` is eager (it builds the
whole array before returning), which is why the streaming API is used
instead. The over-cap refusal is the same `lockfile-parse` throw every
other unreadable lockfile is, and its message names the cap. The
alias-bomb variant -- one document whose anchors expand combinatorially
under `toJS()` -- is bounded separately by `yaml`'s `maxAliasCount`, which
defaults to 100 (confirmed in yaml 2.9.0) and throws once expansion
exceeds it; `toJS()` is called with no options, so that default applies.

Two more things about the streaming read are load-bearing and neither is
obvious. The composer, like `parseAllDocuments`, does not throw for a
malformed document the way `parse()` does: it collects the failures on each
`Document`'s own `errors` array and hands the document back regardless, so
an unread `errors` array would let a document that failed to compose arrive
as an ordinary empty mapping and satisfy every lockfile-backed check
against a tree nothing read. Every document's errors are checked, and any
of them is the same `lockfile-parse` throw a single-document failure has
always been. And every document in the stream must be a mapping, not merely
the one that gets selected, for the same reason: understanding half a file
is how a partial read gets reported as a whole one.

The selection rule, in this order, because the order is the whole trick:

1. A stream of one document IS the lockfile, whatever shape it has. A
   repository whose only dependency is pnpm itself has exactly one
   document and it is the self-management block.
2. Otherwise the self-management documents are discarded FIRST. A
   self-management document is recognised the way pnpm writes it: it has
   importers, every one of them carries a `packageManagerDependencies`
   block, and none of them declares `dependencies`, `devDependencies` or
   `optionalDependencies`. Both halves of that test are required --
   "carries `packageManagerDependencies`" alone would misfile a project
   document that records its own packageManager field, and "declares no
   dependencies" alone would misfile a genuinely empty project.
3. Among what is left, the project lockfile is the document whose
   importers carry the `.` (root project) importer.
4. Absent any `.` importer, it is the document with the most importers,
   and only where that maximum is unique.
5. Anything else -- no candidate document at all, two candidates each
   claiming `.`, a tie on importer count, no document carrying importers
   -- is a `lockfile-parse` failure whose message names the ambiguity.

Step 2 has to precede step 3, and the reason is the exact shape of a real
pnpm 12 file rather than tidiness: BOTH documents claim a `.` importer
there, because pnpm's self-managed binary is recorded as a dependency of
the root project in its own document. A rule that reached for `.` first
would call every such lockfile ambiguous and keep failing precisely the
scans this exists to fix. This is the standing trap for anyone
re-deriving the rule from the format description instead of from a file.

The selected document is what the manifest walk reads. Every other
document shaped like a pnpm lockfile (a lockfile version, and importers and
packages that are mappings when present), the self-management document
included, is read as well, into a lockfile of its own whose path is the
file's path plus `#package-manager` (numbered after the first) or
`#document-N`. Those lockfiles ride as extra lockfiles: their entries go
through every check, and each is diffed against one lockfile on the other
side, chosen as for every extra lockfile (`computeDelta` in `delta.ts`): the
same labelled path when the other side has it, else the first lockfile of
the same format there, which is normally that side's project document, else
that side's primary lockfile. Within one side, entries of different
documents never merge and never make an ambiguity by accident, and these
lockfiles never count as the project's coverage (`documentOf` in
`lockfiles/types.ts`). Tests: `the self-management
document is read into a lockfile of its own`, `the same name and version in
two documents stays one entry in each, never merged`, `a pnpm
self-management document prepended with a tarball on another host is a
finding, exit 1`, `a pnpm self-management document repointed to another
host is a finding, exit 1` and `an honest pnpm self-update is exit 0 with no
refusal`. A document that is not shaped like a pnpm lockfile is not read;
`pnpm-multi-document-lockfile` counts those documents and only those, and
the downgrade rule compares the file's bytes outside the read documents
(test `a document not shaped like a pnpm lockfile is not read, is named in a
diagnostic, and its text is kept`).

## Diagnostics never change the exit code

The exit code comes from findings and the `fail_on` threshold, and from
nothing else. A diagnostic is how the engine says "I looked at this and
could not judge it" or "this coverage did not run", and it is deliberately
not a finding, because inventing a finding for a package the engine cannot
name is how a gate becomes noise people learn to skip.

One exit is not a finding and not a diagnostic either (0.16.0, audit B2):
`run.couldNotRun`, which has four codes: `online-names-unchecked`, a
`--base` or `--trust-base` run that left a candidate name unchecked online;
`online-local-name-unconfirmed` (0.21.0), such a run that withheld from the
registries a name only the head says is local, whatever `onlineUnchecked`
says (see "A name the repository defines is never sent to a public
registry" below); `deny-lockfile-unread` (0.20.0), a `--base` or
`--trust-base` run with a deny list and an install it could not read (see
the deny list section below); and `manifest-parse` (issue 215), a run of any
kind that left out stray manifests that do not parse. In all four the run
scanned and `exitCode` is 2. In the first three the report is complete;
under `manifest-parse` it covers the judged manifests only, and says so. It
is a separate
field precisely so that this section stays true of every diagnostic,
including the `online-deadline-exceeded` and `online-check-unreachable`
notes that accompany it. `evaluateGate` stays 0 or 1.

The obligation this creates runs the other way: any coverage the engine
cannot provide must produce a diagnostic rather than silence, because
silence is indistinguishable from a clean result. That is why a missing
lockfile, an unparsed lockfile format, a binary lockfile, pnpm's absent
install-script flag, audit mode's unreachable tamper comparisons,
`checkSingle`'s reduced coverage, an unparseable npmrc pin, an unreadable
resolved URL, an ambiguous lock entry selection, an unmatched ignore entry,
a workspace directory the walk could not read, a resolved path escaping
the repository root, a symlink chain that cycles back on itself, a file
whose package or project name could not be read for the local-name rule,
and findings dropped by a matched one all have codes. Adding a code is the cheapest possible fix for
a gap, and a gap with no code is a bug even when the code that has the gap
is correct.

Current diagnostic codes: `audit-anchor-differs`,
`audit-no-tamper-comparison`, `check-single-name-only`,
`classification-input-unread`, `delta-ambiguous-lock-entry`,
`delta-new-lock-entries`, `delta-unknown-earlier-entry`,
`deny-entries-unread`, `deny-entry-kept-from-comparison-side`,
`deny-head-config-invalid`, `deny-kept-over-baseline`,
`deny-lockfile-acknowledged`, `deny-lockfile-unread`,
`deny-nothing-to-judge`, `deny-overrides-allow`, `deny-review-overdue`,
`ignore-path-dropped`, `ignore-path-project-kept`, `ignore-path-unmatched`,
`local-name-file-unread`, `local-name-listing-unread`,
`lockfile-binary-skipped`, `lockfile-downgrade-acknowledged`,
`lockfile-format-manifest-only`, `lockfile-missing`,
`lockfile-nested-changed`, `lockfile-nested-ignored`,
`lockfile-nested-removed`, `lockfile-not-read`, `lockfile-outside-prefix`,
`lockfile-unread-comparison-side`, `lockfile-unread-sibling`,
`manifest-alias-empty`, `manifest-skipped-dirname`, `manifest-unparsed`,
`multiple-lockfiles`, `npm-lockfile-invalid-entry`,
`npm-lockfile-unverifiable-name`, `npm-lockfile-v1`,
`npmrc-pin-unparseable`, `online-check-unreachable`,
`online-deadline-exceeded`, `online-local-name-not-sent`,
`online-local-name-unconfirmed`, `online-names-unchecked`,
`path-outside-root`, `pnpm-lockfile-invalid-entry`,
`pnpm-multi-document-lockfile`, `pnpm-no-install-script-flag`,
`publish-age-allowed`, `publish-age-package-unknown`,
`publish-age-private-origin-skipped`, `publish-age-version-unknown`,
`pypi-names-not-checked`, `pypi-private-index-skipped`,
`python-index-unread-comparison-side`, `python-lockfile-unreadable`,
`python-name-invalid`, `python-workspace-unconfirmed`,
`registered-squat-private-origin-skipped`, `requirements-line-unread`,
`symlink-cycle`, `symlinked-input-comparison-side`,
`tamper-resolution-unreadable`,
`typosquat-asymmetry-private-origin-skipped`,
`unknown-package-private-origin-skipped`,
`unknown-package-private-scope-skipped`, `workspace-dir-unreadable`,
`workspace-duplicate-directory`, `workspace-glob-unsupported`,
`workspace-link-unconfirmed`, `workspace-pattern-unread-comparison-side`.

This list is compared with the code by
`scripts/tests/invariants-diagnostic-codes.test.mjs`, in both directions:
every value a `code:` property is given anywhere under `packages/*/src` (a
string literal, or a constant declared as one) must be listed here or be
one of the few the test names as not a diagnostic, and every code listed
here must be found that way. `Diagnostic.code` is still typed `string`, so
that test is the only check there is, and it reads `code:` properties and
nothing else: a code that reached a diagnostic some other way (assembled
from parts, or handed over as a bare argument) would be invisible to it and
would still have to be added here by hand. Two codes a `code:` property
carries are left out because neither is a diagnostic: `manifest-parse` is a
`run.couldNotRun` code and is never pushed as one (`deny-lockfile-unread`,
`online-names-unchecked` and `online-local-name-unconfirmed` are both, the
last two only on a run where `manifest-parse` holds the field, and are
listed), and `audit-limits` is the label the text report gives the line it
folds an audit run's limits into. The codes a thrown `DepGuardError`
carries are exit 2 reasons, not diagnostics, and are not listed either.

## A suppressed decision is reported, allow among them, and every count prints even at zero

The three ways a user tells the gate to stand a finding down are the
baseline, `ignorePaths`, and an `allow` entry, and each is the user's own
earlier decision rather than the engine's silence. A report that omitted
them would be byte-identical to a scan that found nothing, which is the
exact footgun the separate `suppressed` and `ignored` counts already
close: `suppressed` is the baseline's specifically, `ignored` is
`ignorePaths`'s specifically, and collapsing either into the other re-hides
what it hid. `allowed` is the third of that family and obeys the same rule.
All three are printed even at zero -- in the text summary line, in the JSON
result object, and (a SARIF result being only ever an emitted finding, so a
cleared name has no result to attach to) on the SARIF run's `properties` --
because a decision that only shows up when it happens to be non-zero is a
decision a reader cannot audit for.

`allowed` counts distinct package NAMES an `allow` entry cleared this scan,
not the number of rules that would have fired for them: an allowed package
that trips several checks is one decision the user made, and `allowedNames`
carries those names so the count is attributable rather than a bare number.
The count is a new report field rather than folded into `suppressed`
on purpose -- the stability policy freezes an existing JSON field's
meaning, so widening `suppressed` to also mean "or allow" would be a
breaking change, while a new additive field is the minor-safe path and
keeps the three decisions three distinct numbers.

The recording is done by `allowClears` in `checks/allow.ts`, which every
check calls in place of the bare `isAllowed` predicate -- and it is called
at the FINDING point, past the condition that decides a finding, not at the
top of the loop over changes. That placement is the whole of what keeps the
count honest: it records a clearance only where a finding would otherwise
have been reported, never merely because an allow-listed name appeared as a
change. `hygiene` and `install-script` gate after their own would-be-finding
tests; `existence` records only past the corpus and internal-name gates,
and `typosquat` only past `matchName`, because a name that is corpus-known
or bears no resemblance was never going to be a finding, so allow-listing it
cleared nothing. The two candidate-fed checks record at their own emission
points rather than in the shared `newRegistryNames` builder for exactly this
reason: the builder has not yet judged the name, so dropping (and recording)
an allowed name there would count a clean, corpus-known, correctly-pinned
dependency as a clearance that never happened. `confusion` runs both its
rules first and records once if either would have fired. This also cannot
broaden which rules `allow` covers -- it changes nothing about the dropping,
`lockfile-tamper` and `non-registry-source` are still not subject to `allow`
for the reason `checks/allow.ts` states, and a rule that does not consult `allow` still
records nothing. A future check that silences a package by `allow` records
it for free by using `allowClears` at its finding point; one that calls it
before the finding condition, or reaches for `isAllowed` directly there, is
the over-count this placement exists to prevent.

## Failing closed, and the error codes that do it

Anything the engine cannot parse or trust stops the scan with a
`DepGuardError` carrying a code, because a security gate that passes on a
parse failure is how tampering hides. A malformed lockfile is not an empty
lockfile; a config file that is present but broken is not an absent one.

The codes, and what each one means:

- `python-index-invalid` (0.13.0) -- on a `--trust-base` run, the trust
  base copy of a Python file the run reads is a gitlink or another non-file
  other than a symlink, or does not parse. Its index declarations are a
  control input, and no declarations is the loosest setting, not the safest
  (`python-trust.ts`; test `a base copy that is a gitlink still stops a
  --trust-base run`, scan-pypi.test.ts). A base copy that is a symlink is
  ruled differently, by the screenSymlinkedInputs rule that a comparison
  side still holding a link does not block the pull request replacing it:
  the base then contributes no declarations and no workspace members for
  that path, so every name in it is looked up (fail closed), and
  `python-index-unread-comparison-side` names the file (test `a PR that
  replaces a symlinked base requirements.txt with a regular file passes`).
  A symlink on the judged side is still `symlinked-input`.
- `config-invalid` -- a config file is present but unreadable, not JSON,
  not an object, carries an unknown key, or holds a value the gate cannot
  honour. Includes an `ignorePaths` entry that would match everything: a
  security gate does not get a quiet off switch, and dropping findings
  before the gate weighs them is one. "Everything" is any entry with no
  literal in it at all -- every character a wildcard or a separator, so
  `**`, `**/*` and `*/**` are all the same switch differently punctuated.
  A bare `package.json` is deliberately allowed: ignoring the root manifest
  names one file, and is how a monorepo says it only cares about its
  workspace packages.
- `baseline-invalid` -- the baseline file is present but not the shape a
  baseline has. Accepting a broken baseline would accept everything in it.
- `manifest-parse` -- a manifest is present and unparseable, and is not a
  stray that `ignorePaths` covers. When only strays are, the other manifests
  are judged and reported, and the exit is 2 all the same (see "Manifests
  that do not parse" above).
- `lockfile-parse` -- a lockfile is present and unparseable, including a
  lockfile that declares a format version whose required structure is
  missing (an npm lockfile whose version promises a packages map it does
  not have is refused on the side being judged; on a comparison side it is
  an unread lockfile there, noted as `lockfile-unread-comparison-side`), a
  multi-document pnpm lockfile whose documents leave the
  selection rule below no single project document to read, and a pnpm
  lockfile stream holding more documents than the parser will read before
  it fails closed (four; a real file has two). This case is a
  throw and not a diagnostic on purpose: falling
  back would leave the entries map empty and every lockfile-backed check
  silently satisfied.
- `lockfile-downgrade` -- the lockfile set lost what this tool reads, or
  gained root lockfile bytes it does not read, against a comparison side;
  deleting the only lockfile while dependencies are declared included (test
  `a lockfile deleted with nothing in its place while dependencies are
  declared is a downgrade`, control `control: a lockfile deleted together
  with every dependency is left to the lockfile-missing path`). The message
  names which half fired, the paths, the reason (a format switch is how a
  tampered lockfile escapes inspection) and the remedies for a genuine
  migration: the exact `acknowledgedLockfiles` entries to land on the base
  branch first, review by hand and merge with an admin override of the
  failing check, or relax the gate on the base branch in a separate
  reviewed pull request and restore it afterwards. The pull request cannot
  clear its own refusal, and advisory mode does not help because this is
  exit 2 (test `N5: a format switch names the files, the reason, and the two
  ways to land a genuine migration`). See "The lockfile set may not lose
  coverage or gain unread bytes".
- `workspace-glob-unexpandable` -- on the side being judged, a positive
  workspace pattern uses glob syntax this tool does not expand and could
  match something, contains a `..` parent segment (the message says to
  write it without the segment when it stays inside the repository, and
  that it names a directory outside the repository when it does not), or
  starts with a drive letter; or a `**` walk is deeper than the cap. On a
  comparison side the same pattern names no members there and is noted
  (`workspace-pattern-unread-comparison-side`). See the workspace paragraph
  of the same section.
- `symlinked-input` -- on the side being judged, a root lockfile this tool
  parses, the root `package.json`, or a workspace member's `package.json` is
  a symlink. On a comparison side it is treated as absent there and noted
  (`symlinked-input-comparison-side`). See "A symlinked input is never
  parsed".
- `corpus-missing`, `corpus-unreadable`, `corpus-corrupt` -- the shipped
  corpus is absent, damaged, or -- for `corpus-corrupt` specifically --
  valid but written in a shape this build refuses to trust: a
  `formatVersion` this build does not understand, a
  `walkComplete: false` (or anything other than the literal boolean
  `true`) from a walk that was stopped early or never finished, or a bloom
  filter whose bit-fill ratio is implausible (near 1, so it answers present
  for every name and silently disables unknown-package; or near 0, so it
  answers absent for every name). None of those is damage -- the file
  parses and the fields are the right types -- but this build cannot tell
  what it does not know, or must not serve a partial or fail-open result as
  if it were a complete one, so all are refused the same way a corrupt file
  would be. A corpus that reads as empty would flag every name, and a
  saturated one would bless every hallucinated name. See "The corpus format
  is versioned", "A partial corpus refuses itself", and "A bloom filter the
  reader cannot trust fails closed at load" below for the three checks this
  covers.
- `path-missing` -- the path to scan does not exist, or is not a directory.
  A path nobody looked at must not report a clean result.
- `read-error` -- a path exists but cannot be read.
- `git-error` -- git could not resolve what a delta mode needs, including a
  base ref that is not a usable ref.
- `name-invalid` -- `checkSingle` was asked about an empty name, which has
  no meaningful answer and must not be answered "safe".
- `severity-invalid` -- a finding or threshold carried a severity outside
  the known order. Unreachable today; it exists so that the day it becomes
  reachable, the scan stops instead of scoring the finding below every
  threshold and passing it.
- `manifests-unresolved` -- a resolve found zero manifests while a manifest
  exists on disk under the scan root: a misrooted or vacuous scan, not a
  dependency-free repository. Exits 2 (could-not-run), never a clean pass.

Online checks are the one deliberate exception to failing closed: a network
problem degrades to the offline result with a diagnostic, and never blocks.

## Online checks degrade, and degrading has a precise meaning

The rule above is a sentence; this is what it obligates, now that it governs
a whole subsystem rather than one code path.

Degrading is diagnostic-only on a plain run and on an audit. On a run with
`--base` or `--trust-base` (and `check --trust-base`) it is also exit 2,
since 0.16.0: see "An unchecked name does not pass a pull request (0.16.0)"
below. The findings themselves degrade exactly as described here on every
run; only the exit differs.

Degrading means the affected check contributes nothing it could not
establish offline, and nothing it did establish is taken away. The
one online step that lowers a severity is described in "Standing a
finding down is a different act from suppressing one" below, and it is
an exception to the second half of that sentence rather than a
counter-example to it. The
typosquat popularity-asymmetry check either escalates a low or medium
resemblance match (medium is the top-name slip, 0.22.0) to high, when the network confirmed the candidate is
genuinely unpopular, or leaves it at the severity typosquatCheck already
gave it offline; a network failure means it leaves every candidate exactly
as it found them. The registered-squat check either adds a medium finding
for a recently-published, near-zero-download name, or adds nothing; a
network failure means it adds nothing, the same outcome as a scan that
turned up no candidates for it at all.

"Near-zero-download" includes a name the downloads API has no record for
at all, and that case is not an edge case for registered-squat: a
freshly-registered attacker name is exactly the name npm has no download
history for yet, so treating an absent count as "skip" made the check
structurally unable to fire on its own defining example. For
typosquat-asymmetry, the same absent-count case is a stronger version of
the low-download signal it already escalates on -- it is not specific to
a freshly-registered name the way registered-squat's purpose is; it
applies to any resemblance match the offline pass could not price.
`registry-client.ts`'s `fetchWeeklyDownloads` answers this with three
states, not two, and both checks read the distinction rather than
collapsing it: a name npm reports a real count for; a name npm's
response confirms it has no record for -- either a null entry in a
successful bulk response, or (a scoped name always, or an unscoped name
whenever it is alone in its 128-name batch of unscoped names) a
single-name 404 that a sentinel probe confirmed was genuine rather than
a symptom of a broken downloads API, by asking the same downloads
endpoint about a name certain to exist and certain to have downloads
(`react`, verified against the corpus's own popularity list) before
trusting the original 404 -- both checks treat this, and only this, as a
confirmed zero; and a name that is unresolved, which in practice a
single-name 404 no longer produces (it resolves via the sentinel probe,
or the whole fetch call throws and is diagnosed instead), so reaching
this state now means the fetch returned a malformed or unrecognized
response shape -- both checks
leave this one exactly as they would have before the distinction
existed, at the candidate's offline severity, never promoted to a
signal. Deliberately probing the downloads API rather than the registry
(fetchPackument) to confirm a single-name 404: those are two different
services with independent failure modes, and a downloads API that 404s
on everything while the registry is perfectly healthy would make every
existing scoped package read as a confirmed zero if the registry were
asked instead -- the same fabricated-block failure this whole
distinction exists to prevent, just moved to a different service.
Collapsing "confirmed no record" and "unresolved" into one absent-key
case, the way both checks did before this distinction was added, would
have let a broken downloadsApi silently mint a finding for every
single-name lookup instead of surfacing as online-check-unreachable --
the same failure mode a real network outage is supposed to produce, not
a wave of new findings.

Neither check downgrades a finding, removes one, or turns a network
problem into a reason to trust a name more than the offline checks
already do. Whatever a check could not establish is named, not implied:
a diagnostic with code `online-check-unreachable` says which check was
asking, how many findings or candidates were affected, and why the
request failed, so a consumer can tell three things apart, not two --
"the network was down" (a diagnostic fired), "the API answered and
confirmed nothing was on record" (now a signal, per above), and "the API
answered but this one name's status is unresolved" (silence, the same as
if the name had never been asked about) -- instead of reading any
silence as interchangeable with any other.

`enrichOnline` -- the function `scan()` and `checkSingle()` both call to run
the online checks -- must never itself throw. Each check it calls
(`applyTyposquatAsymmetry`, `findRegisteredSquats`) owns its own
try/catch around every network call it makes and turns a failure into a
diagnostic before returning, precisely so that `enrichOnline` never has
to. A network problem is routine, not exceptional, for this subsystem; if
it ever reached `scan()` as a thrown error, `--online` would turn a
pre-commit hook into something a flaky connection can block, which is the
one failure mode this whole feature exists to avoid.

The online cache (`online/cache.ts`) is deliberately not a trust input, and
that is a different property from failing closed rather than a relaxation
of it. `config.ts` and `baseline.ts` fail closed on a broken file because
trusting a corrupt one would accept whatever it happened to contain. A
stale or fabricated download count can swing a check in either direction
-- a forged high count can suppress an escalation the online checks would
otherwise have added, and (since the zero-download-blindness fix) a
forged low count, or a machine-global cache entry poisoned to a literal
0, can cause a check to fire, or escalate, for a package that is
genuinely fine; the cached 0 this fix writes for a confirmed no-record
answer persists for the same 24 hours as any other cached count and is
exactly as forgeable. What the online CACHE can never do, in either
direction, is remove or downgrade a finding the offline checks already
established. `applyTyposquatAsymmetry` only escalates a low or a medium to high or
leaves it alone, `findRegisteredSquats` only adds a finding or adds
nothing, and `resolveUnknownPackages` -- the one check whose answer CAN
lower a severity -- is deliberately not allowed to read this cache at
all. So a corrupt or forged online cache can cost an extra fetch, a
missed online-only escalation, or a spurious online-only finding, never a
name the offline checks flagged reading as clean.

That last exclusion is the load-bearing one and is easy to undo by
accident, so the reasoning is recorded here rather than left in a
comment. The cache holds `created:<name>` entries, written for
registered-squat's AGE question, and they never expire (CREATED_TTL_MS is
null, because a real creation date never changes). Serving
`resolveUnknownPackages` from them would be wrong twice over. A creation
date cannot answer the question that check actually asks -- it cannot
tell a real package from an npm security-holding placeholder or from a
name whose every version has been unpublished, which is the distinction
the whole check turns on. And because the entries never expire, a name
that existed when some earlier scan asked would read as present forever
afterwards on that machine, including a name npm has since REMOVED for
security reasons, which is exactly the case where a stale "it exists"
does the most damage.

The dominant removal path is npm's own security removal, not an author's
unpublish, and that is the reason this cannot be dismissed as rare. An
author-initiated unpublish is confined to npm's 72-hour window and is
genuinely uncommon; a security takedown has no window at all, happens
precisely to the malicious names this tool exists to catch, and happens
AFTER the name has been published long enough to be worth taking down --
which is to say, after the window in which a machine may well have
cached it. An earlier draft of this section argued the exposure was rare
by appealing to the unpublish window. That argument was wrong because it
was reasoning about the wrong removal path, and it is recorded here as a
mistake rather than quietly deleted, because the next person to think
about caching this answer will reach for the same argument.

So existence for the unknown-package downgrade goes to the network, or
the finding is left alone. Never to the cache. The cache remains exactly
as valid as it always was for registered-squat's age question, which is
what it was built for.

It is loaded permissively on purpose: a cache file
that fails to parse is discarded and rebuilt from an empty state, not a
`DepGuardError`.

## Online resolution may downgrade a finding, and may never remove one

`resolveUnknownPackages` (online/unknown-package.ts) is the only thing in
this engine that LOWERS a severity on the strength of a network answer.
It does not remove findings, and neither does anything else in the online
subsystem. The network never removes a finding and never lowers one
except through `resolveUnknownPackages`. (An earlier version of this
sentence said the network only ever adjusts how loudly; registered-squat
and publish-age already added findings, and the PyPI existence step of
0.13.0 adds a third kind.) That sentence is the invariant, and everything
below is why it is drawn there rather than one step further.

unknown-package asserts one specific thing: this name was not on the
registry when the corpus was walked. That assertion carries a stated
ambiguity in its own message -- hallucinated, or simply newer than the
corpus -- and it is the ambiguity, not the name, that makes the finding
decay. Every package published after a release's walk reads as unknown
to that release forever, so the false-positive rate on the flagship
BLOCKING check climbs continuously from the moment a release is cut, and
before 0.2.0 the only remedy a user had was an `allow` entry per
package: a permanent, rule-wide exemption bought to clear a finding that
was wrong about one fact.

A registry answer confirming the name exists contradicts that specific
assertion and nothing else. The finding is therefore DOWNGRADED to `low`,
which sits below the default `medium` gate, so the thing a user feels --
the commit is no longer blocked -- is delivered in full. It is not
removed.

An earlier version of this design removed it, on the reasoning that a
refuted claim should be withdrawn rather than merely quietened. The
reasoning was fine and the conclusion was wrong, because it conflated
"this finding should not block" with "this finding should not be
reported". Removing it makes "the corpus is stale about this package"
indistinguishable, in a JSON or SARIF report, from "there was nothing to
say about this package" -- and a reader auditing a report cannot then
tell a check that ran and cleared a name from a check that never ran at
all. Keeping the finding at `low` says both things at once: the gate is
satisfied, and here is what was actually established. It also keeps a
name a human may still want to look at in front of them, which matters
for the case in the next paragraph.

That case is the reason `low` and not silence, and it is a genuine gap in
coverage rather than a stylistic preference. A name REGISTERED after the
corpus walk but older than `REGISTERED_SQUAT_MAX_AGE_DAYS` falls through
registered-squat entirely -- that check only fires inside its age window
-- while also being absent from the corpus and now confirmed to exist by
the registry. For a name in that window, `--online` is NOT a superset of
offline coverage, and this downgraded `low` finding is the only signal
dep-guard emits about it at all. Removing the finding would close the
only channel that mentions it. Anyone tempted to drop these findings, or
to filter `low` out of a report by default, should read this paragraph
first.

The difference from suppression stays load-bearing. `allow`,
`ignorePaths` and the baseline suppress findings that remain TRUE; this
downgrades one whose specific claim was refuted, and it leaves every
other rule's verdict on that same package name completely untouched.
typosquat still reports the resemblance, registered-squat still prices
the name's age and downloads, install-script and tamper never enter into
it. "This name exists" and "this name is safe" are different sentences
and only the first one is ever being made here.

Four constraints follow, and none of them is optional:

- Nothing in this file removes a finding, on any branch. The function
  returns the same list it was handed. That is a property of the code
  rather than of any one branch, because a single branch that removed
  would be invisible in a test of the others, so there is a test that
  drives every reachable registry answer and asserts the list comes back
  the same length each time.
- A 200 is not by itself proof the package exists. npm keeps answering
  200 for a name whose every version has been unpublished, and for a name
  it has SEIZED after a malware or typosquat report and replaced with a
  `0.0.1-security` placeholder. The downgrade requires a real latest
  version, no unpublish record, and no security-holder marker; anything
  else leaves the finding untouched with its own reason recorded. The
  seized-name case is the one that matters most, because npm took that
  name over precisely BECAUSE it was malicious, and reading npm's seizure
  of a name as evidence the name is fine inverts the signal completely.
  The discriminator is computed once, in `registry-client.ts`, against
  the raw body -- a caller handed only `createdAt` cannot tell any of
  these apart, which is exactly how this bug got in.
- A 404 is not the mirror image of a 200 and must not be treated as one.
  It refutes the innocent half of the ambiguity instead of the guilty
  half, so it escalates to critical and rewrites the message to stop
  offering "published after that date" as an explanation the registry
  has just ruled out.
- Every other outcome -- a timeout, a 5xx, a malformed response, a spent
  per-run deadline -- leaves the finding exactly as the offline check
  made it. Not downgraded, not removed, not annotated into something
  weaker. A network that failed to answer is not an answer, and this is
  the one place where reading it as one would turn a blocking check off.

Neither the downgrade nor the escalation touches the fingerprint, and
neither can: the four hashed components are the rule id, the package
name, the manifest path and `details.signal`, and this function writes
only `details.onlineResolution` and `details.onlineResolutionReason`,
neither of which is hashed. A user who baselined an unknown-package
finding offline must not see it change identity the first time they pass
`--online`. Both directions have a test.

The existence question is asked LIVE and never served from the online
cache. See the online-cache section above for why: the cache holds
never-expiring creation dates written for a different question, and a
stale "it exists" is most harmful for exactly the names npm has since
removed.

## The online subsystem has one wall clock, and it is not the same as a request timeout

`registry-client.ts` bounds a REQUEST: two attempts, five seconds each,
plus whatever backoff cap the caller supplies. Nothing in that bounds a
RUN. A modest delta carrying twenty new names, each resolving in a
second or two, is a pre-commit hook that takes half a minute, and every
per-request budget involved is being honoured perfectly while it
happens. dep-guard runs per commit, so a latency budget that only holds
per request is not a latency budget.

`createOnlineDeadline` (online/deadline.ts) is therefore created once per
scan, in `enrichOnline`, and shared by every online step. A step asks it
before spending a request and stops when it is spent. What "stops" means
is fixed by the degrade rule above and is deliberately identical to what
a network failure means: the affected findings are left exactly as the
offline checks made them, nothing is removed, nothing is downgraded, and
the reason is recorded in an `online-deadline-exceeded` diagnostic rather
than implied by silence. A spent deadline can therefore only ever cost a
signal the scan would not have had offline either. It can never cost one
it already has.

The deadline is re-asked before every name in a per-name loop, not once
at the top of a step. A single slow lookup can spend the whole budget, so
a loop that legitimately started inside the budget can be outside it
three names later, and a step that only checked on entry would run the
remaining nineteen requests it had already decided to make. The three
places this matters are `resolveUnknownPackages`, `findRegisteredSquats`'s
packument loop, and `findPublishAgeFindings`'s per-name loop
(`online/publish-age.ts`), which is grouped by NAME rather than by
candidate for the same reason `resolveUnknownPackages` is: several
resolved versions of one package (a monorepo declaring it at two versions
across workspace manifests) answer from a single packument, so the
deadline is spent once per distinct name, not once per lockfile entry.

`applyTyposquatAsymmetry` is gated from OUTSIDE, in `enrichOnline`,
rather than internally, and that asymmetry is deliberate rather than an
oversight: it issues exactly one bulk request and has no per-name loop,
so it has exactly one point at which it could stop, and that point is
before it starts. Adding a deadline parameter to it would be a second
copy of a decision with only one branch.

The order the five steps run in is a priority decision about how the
budget is spent, and it is written down because it looks arbitrary and is
not (`enrichOnline`, scan.ts). npm unknown-package resolution runs FIRST
because it is the only step that can stand a blocking false positive down,
and the only one whose absence gets steadily worse as a release ages away
from its corpus walk; a budget spent before it leaves a user holding a
blocking finding they have no way to clear. PyPI existence runs SECOND
(0.13.0). The three npm steps after it (typosquat asymmetry,
registered-squat, publish-age, in that order) add or escalate a signal that
does not exist offline, so putting PyPI ahead of them is a trade between two
online-only signals, and the cost is stated rather than hidden: on a tight
budget an npm registered-squat or publish-age finding can be lost to PyPI
lookups, and those steps' `online-deadline-exceeded` diagnostics say so. It
is decided this way because the PyPI step is the only existence check a
Python name has at all, offline or online, while an npm name has already
been judged offline by the corpus and the popularity list before step 3
runs. publish-age runs LAST among the three npm add-or-escalate steps for
no reason beyond the order they were written in -- nothing orders them
against each other. Test: `step order: PyPI runs after npm unknown-package
resolution and before asymmetry` (scan-pypi.test.ts).

The budget is a constant (`DEFAULT_ONLINE_BUDGET_MS`, twenty seconds) and
not a config key today. If it ever becomes one, it becomes a config key
-- it does not become a second constant somewhere else that has to be
kept in step with this one.

### The budget has two defaults, one per run shape, and the choice is a config key (issue #75)

The paragraph above is now only half true, and is kept rather than deleted
because the reasoning it states -- one constant, not two, and a future
config key rather than a second constant -- is exactly what happened.
`DEFAULT_ONLINE_BUDGET_MS` (twenty seconds, `online/deadline.ts`) is sized
for a pre-commit hook, where a developer is waiting on the command to
finish. On a `--base` or `--trust-base` run that trade-off is backwards:
CI has minutes to spend, and the expensive failure is not a slow job but a
large dependency change whose remaining lookups silently keep their
offline result once the hook-sized budget runs out, with only an
`online-deadline-exceeded` diagnostic to show for it (the observed case,
issue #75: a full local scan against a real dependency-heavy repository
gave up after 657 lookups). `CI_ONLINE_BUDGET_MS` (`online/deadline.ts`,
300,000ms) is the second default, chosen by `scan.ts`'s
`resolveOnlineBudgetMs` from the run shape alone: `--base` or
`--trust-base` present selects it, everything else keeps the hook default.

Precedence, in order, mirrors `resolveOnline`/`applyFailOnOverride`
exactly: an explicit `--online-budget-ms` CLI override wins outright; absent
that, an explicit `onlineBudgetMs` key in `.dep-guard.json` wins; only with
neither does the run-shape default apply at all. Both the config key and
the CLI flag are meaningless without `online: true` or `--online` --
`resolveOnlineBudgetMs` is only ever consulted from the branch that already
decided online checks are on.

`onlineBudgetMs` is validated in `config.ts` exactly the way `minAgeDays`
is (a non-negative integer; `0` is honoured, not special-cased, since
`createOnlineDeadline` already treats a zero-or-less budget as expired from
the first question) and is a CONTROL INPUT like every other key in
`.dep-guard.json`: on a pull-request run it reaches `scan()` through
`controls.config`, sourced from the base ref by the same trust-base path
every other config key already uses, so a head-side edit to it is reported
as a proposal (`trust-base.ts`'s `describeConfigChange`, with a regression
test in `trust-base.test.ts`) and never takes effect for
that run. The `--online-budget-ms` CLI flag is not a control input in the
same sense -- it is the workflow file's decision, and the workflow file is
already a pull-request-controlled input the README covers separately, the
same as any other flag a CI job bakes in.

An exhausted budget still never fails the run by itself: the standing
degrade rule two sections up applies unchanged regardless of which default,
or which override, produced the deadline that expired.

#### The JSON `online` summary (issue #75)

`ScanResult.run.online` is a sibling of `run.corpusBuiltAt`
(`scan.ts:buildResult`), always present so a JSON consumer -- the conductor
umbrella (issue conductor#72) in particular -- can read it unconditionally
rather than branching on whether `--online` was on for this run. Six
fields:

- `enabled`: were online checks on for this run at all.
- `budgetMs`: the budget actually used (`resolveOnlineBudgetMs`'s result),
  zero when `enabled` is false.
- `lookupsAttempted`: package NAMES for which a lookup was actually issued,
  counted at each of scan.ts's own cached-fetch call sites
  (`cachedFetchWeeklyDownloads`, `cachedFetchPackument`,
  `cachedFetchPackumentVersionTimes`, `liveFetchPackument`) rather than
  estimated from candidate counts -- a cache hit costs nothing and is never
  counted, only a name that actually reaches `registry-client.ts` is. Names,
  not wrapper calls and not raw HTTP requests, because those two units
  disagree with each other and with `lookupsSkippedByDeadline` (below) the
  moment more than one name is batched into a single call: registered-squat
  and the typosquat asymmetry step each issue exactly ONE bulk
  `fetchWeeklyDownloads` call carrying every one of their candidates (never
  one call per name), and that one call can in turn cost
  `registry-client.ts` several real HTTP requests internally (a 128-name
  unscoped batch, one request per scoped name, and a possible sentinel
  probe). An earlier version of this field counted 1 per call to
  `cachedFetchWeeklyDownloads` regardless of `misses.length`, which
  undercounted badly on exactly this batched path -- a 300-name pull
  request with 20 scoped names reported roughly 1 where about 23 real
  lookups had actually gone out (found in independent review). The fix
  (`cachedFetchWeeklyDownloads`) increments by `misses.length`, the number
  of names that were not already cached, rather than by 1 per call; the
  other three cached fetches already take one name per call, so "1 per
  call" and "1 per name" already agreed there and needed no change. Names
  are the one unit `lookupsAttempted` and `lookupsSkippedByDeadline` can
  share, which is what lets a consumer add them to answer "how many name
  lookups did the online checks want to make in total". Both are counted
  once per lookup, never per distinct name: a new name the corpus does not
  know can be looked up by unknown-package, twice by registered-squat
  (downloads, then creation date), and by publish-age, and counts once for
  each of those lookups -- the reason the fields
  are two counts of the same kind of thing rather than one being requests
  and the other being candidates. A fresh counter is created per
  `enrichOnline` call (never a module-level total) so two scans in one
  process, which the shared on-disk cache singleton above already
  anticipates, cannot mix each other's counts.
- `cacheHits` (issue #80): name lookups the on-disk cache answered, so
  nothing was sent to the registry. Counted at the same cached-fetch call
  sites as `lookupsAttempted` and in the same unit, once per lookup: a
  cached fetch counts each name it is asked about in exactly one of the two.
  `liveFetchPackument` is never cached and never adds to it.
  `lookupsAttempted: 0` with `cacheHits` above 0 is a warm cache; both 0 is
  a run with nothing to look up.
- `lookupsSkippedByDeadline`: skipped LOOKUPS, read back out of every
  `online-deadline-exceeded` diagnostic this run raised (`deadline.ts`'s
  `sumDeadlineSkipped`, parsing the count each diagnostic's own message
  already states) rather than kept as a second, independently-incremented
  count -- deliberately, so this number can never drift from what a human
  reading the same diagnostics would add up themselves. Not a count of
  distinct packages the budget cost coverage for: each of the three
  per-name-loop online steps tracks and reports its own skips
  independently, so the same package name can be counted here more than
  once if it was still queued in two different steps when the budget ran
  out. This also inherits the asymmetry step's own pre-filter asymmetry
  noted above: its count is taken before that step's internal-name and
  private-origin filters run, so it can overstate skipped lookups but never
  understate them, exactly as the diagnostic it is read from already does.
- `deadlineExceeded`: `deadline.expired()` at the end of the run, not
  merely "a diagnostic was raised" -- a deadline can be spent with nothing
  left to skip (every candidate already resolved) and this still reports
  true.

Disabled online checks (`enabled: false`) report every number as zero
rather than omitting the object, the same "always present, zero when
inapplicable" shape `suppressed`/`ignored`/`allowed` already use elsewhere
in `ScanResult`. Never reaches SARIF output -- a diagnostic is not a
finding, and this is run-level metadata, not either one -- but the text
renderer prints one line under its own run summary when `enabled` is true,
since that summary already prints other run-level facts (mode, findings,
blocking, exit).

## Minimum publish age reads the lockfile diff, not the manifest diff (0.7.x, issue #58)

`findPublishAgeFindings` (`online/publish-age.ts`) is the fourth
`--online` step, and it is deliberately built on
`ctx.delta.lockEntryChanges` rather than `candidates.ts`'s
`newRegistryNames`, which is what the other three online steps (and the
offline existence/typosquat checks) read. The two answer different
questions. `newRegistryNames` answers "which manifest-declared names are
new", which is right for a check that judges a NAME. This check judges a
RESOLVED VERSION, and a manifest range can stay unchanged while `npm
update` moves the lockfile to a version published five minutes ago -- the
exact case a minimum-publish-age policy exists to catch, and one
`newRegistryNames` cannot see at all.

The reason is worth stating precisely, because an earlier version of this
paragraph got it backwards. `computeDelta` (`delta.ts:1590-1594`) does NOT
skip a held specifier outright: `specifierHeld` only suppresses a change
when the specifier held AND the selected before/after lock entries do
NOT differ (`delta.ts`'s `!lockEntriesDiffer` clause). A held specifier
whose lock entry DOES differ -- exactly the `npm update` case above --
still reaches `changes` with `kind: 'changed'`, the identical entry a
manifest-level bump would produce. What actually keeps `newRegistryNames`
blind to it is its OWN filter (`checks/candidates.ts`): it admits only
`kind === 'added'` (or the alias protocol), so a `'changed'` entry is
excluded regardless of why it changed. The manifest walk sees the bump;
the name-based checks' own candidate filter is what does not.

`delta.lockEntryChanges` already answers the right question on its own
terms, with no special-casing needed in this check for base vs. audit
mode: `diffLockEntries` (`delta.ts`) treats every lockfile entry as
`'added'` whenever `beforeEntries` is empty, which is unconditionally true
when there is no before lockfile at all (audit mode) and conditionally
true per-name otherwise. So in base mode this array is exactly "every
resolved version added or changed in the diff", and with no earlier
revision it is exactly "every resolved dependency in the lockfile" --
the same "no before, everything reads as added" rule every other row in
the pull-request-mode table in `docs/pull-request-mode.md` follows, arrived at for free rather
than by branching on `hasComparisonBase` inside this check.

This also means an npm workspace-local sibling is never a candidate
without this check doing anything to exclude it: `lockfiles/npm.ts` never
puts a `link: true` entry into `ParsedLockfile.entries` in the first
place (it goes into `workspaceLocalNames` instead), so `lockEntryChanges`
-- which is built by walking `entries` -- structurally cannot contain one.
The check still checks `ctx.delta.workspaceLocalNames` defensively, the
same belt-and-suspenders posture `candidates.ts`'s own comment describes
for the name-based checks, but the invariant this section is naming does
not depend on that defensive check firing.

Internal names (`internalScopes`, `internalPrefixes`) ARE filtered before
any request goes out, for the identical reason `registered-squat.ts`
filters them: a private package name is not something this tool may put
on the wire to a public registry just to price a heuristic, not merely
that the answer would look suspicious.

### Which names may reach the public registry is one shared rule (0.7.x through #70)

`internalScopes`/`internalPrefixes` is a name-shaped declaration a user has
to remember to configure, and it is not the only source of truth about
which names are private. `isNonPublicName` (`online/registry-scope.ts`) is
the shared decision every online check consults before any request goes
out, judged from the project's own `.npmrc` alone -- a bare package NAME,
with no lockfile resolution to read:

1. **A scope pin decides by its OWN ORIGIN, unconditionally, and always
   outranks the default registry** (`ctx.npmrcRegistryPins`, the same map
   `checks/confusion.ts`'s pin-mismatch rule reads, via the identical
   `scopeOf` helper -- exported from there rather than re-derived here, for
   the same reason every other shared predicate in this engine is written
   once). A scope pinned to the public registry is PUBLIC even under a
   private project default; a scope pinned away from the public registry is
   PRIVATE even under a public project default.

   This corrects a coverage bug (issue #67, found after #70's own review):
   an earlier version of this rule treated ANY pinned scope as private
   without reading what the pin actually named, so a scope a project
   pinned at the public registry on purpose -- `@types`, say, pinned for
   clarity rather than for privacy -- lost publish-age coverage entirely.
   The fix is symmetric with the mismatch case below: a pin's origin is
   read, not merely its presence.
2. Absent a pin for this scope, the project `.npmrc`'s unscoped default
   registry (`ctx.npmrcDefaultRegistry`) decides: private when it is set
   and names a non-public origin, public otherwise (including when nothing
   is configured at all -- an absent default is neither public nor private
   evidence, so this does not guess).

`online/publish-age.ts`'s own `isNonPublicResolution` is built on top of
this, and the ORDER of its three checks is load-bearing, not incidental --
an earlier version got it wrong in a way an independent review caught. The
order is:

1. A PRIVATE scope pin decides unconditionally, regardless of what the
   entry's `resolvedUrl` says. This is `checks/confusion.ts`'s rule 1's own
   territory to raise as a MISMATCH finding, not evidence that this check
   may treat the name as public: a name the project has declared private
   by its own `.npmrc` must never reach the public registry through any
   online check regardless of what a possibly-mismatched resolution says.
2. Otherwise -- no pin for this scope, or a pin naming the PUBLIC registry
   -- a `resolvedUrl`, when present, decides by its own origin
   (`originOf(DEFAULT_REGISTRY)`, computed once in `registry-scope.ts` from
   `registry-client.ts`'s own constant so the two can never name a
   different "public registry" if it ever changes). A public pin does NOT
   short-circuit this step. The first version of this fix did exactly that
   -- deferred straight to `isNonPublicName` (step 1 or step 3 below)
   whenever a pin existed at all, public or not -- so a scope pinned to the
   public registry sent a name to the wire even when its `resolvedUrl`
   actually resolved from a PRIVATE host: the pin said nothing about where
   THIS entry came from, and a present `resolvedUrl` is always the more
   specific fact. A pin only ever narrows what step 2 needs to ask; it
   never overrides a `resolvedUrl` already in hand.
3. Only with NO `resolvedUrl` at all does `isNonPublicName` decide, from
   the pin (already established absent or public here) or the project
   default registry -- pnpm's ordinary shape: `lockfiles/pnpm.ts`'s
   `entryFromPackageValue` sets `resolvedUrl` only from a resolution's own
   `tarball` field, so an ordinary registry install never has one, and
   `state.ts`'s `parseNpmrcDefaultRegistry` is the only signal left to
   judge such an entry.

A *user*-level `~/.npmrc` default registry or an `npm_config_registry`
environment variable is invisible to `isNonPublicName` and to the rest of
the scan; a repository relying on either instead of a project `.npmrc`
must list the private names under `internalScopes` / `internalPrefixes`.
An npm lockfile written with its own registry-resolved URLs omitted has
the identical gap for `isNonPublicResolution`, for the identical reason --
that check has no registry to judge such an entry against beyond the same
project `.npmrc` default.

Like `npmrcRegistryPins`, `npmrcDefaultRegistry` is a CONTROL INPUT in
pull-request mode: `scan.ts` sources it from the base ref
(`TrustedControls.npmrcDefaultRegistry`), not from the head side under
judgment, so a pull request cannot add or change this one `.npmrc` line to
silence any of these checks for a package the same pull request
introduces. `trust-base.ts`'s own `npmrcChanged` used to be blind to a
pull request that edited only this line, though (issue #66): it OR'd
together `pinsDiffer` and the `.npmrc` shape change, neither of which
moves when only the unscoped `registry=` line does, so such an edit was
judged correctly (base-sourced, as above) but REPORTED as no change at
all. `npmrcChanged` now also ORs in
`parseNpmrcDefaultRegistry(base) !== parseNpmrcDefaultRegistry(head)`, and
`describeNpmrcChange` names it ("proposed: default registry changed") the
same way it names a pin added, removed, or repointed.

**Extracted for issue #70.** `unknown-package` and `registered-squat`
predate `isNonPublicResolution` and, before this fix, sent every
manifest-declared name to the registry regardless of `.npmrc` -- the
identical leak shape publish-age was built to close, reached through the
two checks that came first. Both now call `isNonPublicName` directly
(their own candidates are manifest names with no lockfile resolution to
read, so they need only the name-level half of the decision) before
fetching anything, in `resolveUnknownPackages`
(`online/unknown-package.ts`) and `findRegisteredSquats`
(`online/registered-squat.ts`). Each raises its own diagnostic naming the
skipped package -- `unknown-package-private-origin-skipped` and
`registered-squat-private-origin-skipped` -- rather than reusing
publish-age's code, because a reader has to be able to tell which check
declined to ask.

**The fourth online check was still outside this rule, and an earlier
version of this section claimed otherwise (found in independent review).**
`applyTyposquatAsymmetry` (`online/asymmetry.ts`) is the typosquat
popularity-asymmetry escalation, and it predates `isNonPublicName`
entirely, with no `internalScopes`/`internalPrefixes` filter of its own
either -- so it sent every low typosquat finding's `packageName` to the
downloads API regardless of a project's `.npmrc` or its internal-name
configuration, the same leak shape `unknown-package` and `registered-squat`
had before #70, just left unaudited in the one online check nobody had
revisited once the shared rule existed. It now filters both ways before
`fetchWeeklyDownloads` is called, taking `ctx: CheckContext` as a new
parameter for exactly this (`scan.ts`'s `enrichOnline` passes it through
alongside `resolved`): an internal name is dropped SILENTLY, the same
silent-by-design filter every other check applies to `internalScopes`/
`internalPrefixes` (see the note on silence below), and a name
`isNonPublicName` excludes is dropped with its own
`typosquat-asymmetry-private-origin-skipped` diagnostic naming it. All
four online checks now consult `isNonPublicName` before any request
leaves the machine; this is the properly-verified version of that claim,
not the one this section made before the gap was found.

A candidate `isNonPublicName` excludes, on either of its two grounds, or a
publish-age candidate its own resolvedUrl check excludes, raises a
diagnostic naming the package rather than a silent drop -- the same "a
suppressed decision must be reported" rule the allowlist skip below
follows. `internalScopes`/`internalPrefixes` exclusions are the
deliberate exception, ACROSS ALL FOUR checks: they are silent, not
diagnosed, because a name the adopter's own committed config already
lists is not a suppressed decision that needs surfacing -- the config
itself is the record. Only a `.npmrc`-derived skip (a scope pin, or the
default registry) gets a diagnostic, because that is the decision a
reader cannot see just by reading `.dep-guard.json`.

One packument fetch per distinct package NAME, not per candidate:
`findPublishAgeFindings` groups its candidates by name before fetching
(the same shape `resolveUnknownPackages` uses for the identical reason),
so a package resolved at two different versions across a monorepo's
workspace manifests still costs one request, and every version found in
its `versionTimes` map is judged against that one answer.

That grouping is also what made this check's cache entry fail open for a
while (found in review, 0.7.x). `scan.ts`'s
`cachedFetchPackumentVersionTimes` caches a name's whole `versionTimes`
map for a day (`DOWNLOADS_TTL_MS`), because the map grows every time the
package publishes again and a day is the same staleness bound the
downloads cache already accepts. A bound on STALENESS is not the same
thing as a guarantee of COVERAGE, though, and the gap between those two
is exactly this check's own reason to exist: a version published minutes
after the cache entry was written is missing from that map for as long
as the entry lives, which used to read as "not in the time map" -- the
outcome described below -- for up to a full day, silently
absorbing the exact fresh release this check exists to catch. The fix is
that a cache hit is trusted only when it already carries every version
the caller is currently asking about (`deps.fetchPackument`'s `versions`
parameter, threaded from `findPublishAgeFindings`'s per-name group);
anything short of that bypasses the cache, fetches live, and overwrites
the stale entry. A hit can therefore only ever save a request, never
manufacture a false "unknown" for a version the registry has actually
published. See the two-run regression test in
`scan-online-publish-age.test.ts`.

Four outcomes are diagnostics rather than findings, and each says
something a silent `continue` used to hide entirely. The registry not
knowing the name at all (`publish-age-package-unknown`) and the registry
knowing the name but not this exact resolved version, even after the
live-refetch guarantee above (`publish-age-version-unknown`), are both
loud now, not quiet notes. An earlier version of this section justified
the silent form of the first case by claiming the unknown-package check
already says the same thing under a different rule id -- that claim is
false for the overwhelming majority of this check's own candidates.
unknown-package's online resolution (`resolveUnknownPackages`) only ever
re-examines an EXISTING `unknown-package` finding, and that finding is
raised only for a name `newRegistryNames` surfaces -- which reads only
`ctx.delta.changes`, the MANIFEST walk (`checks/existence.ts:20`). This
check's candidates come from `ctx.delta.lockEntryChanges`, the LOCKFILE
walk, which is overwhelmingly transitive entries no manifest ever names.
A transitive dependency the registry no longer recognizes therefore never
reaches `newRegistryNames`, never becomes an `unknown-package` finding,
and so was never actually covered by the claim -- it would have vanished
with no trace at all. The two diagnostics close that gap: no finding of
this check's own (a name the registry cannot resolve at all is still
`unknown-package`'s rule id to own, for the direct dependencies it does
cover), but a visible record that the coverage gap exists for this
candidate.

The other two outcomes are also diagnostics, for the same "a suppressed
decision must be reported" reason `checks/allow.ts`'s `allowClears`
states for the offline `allow` list. An entry in the configured
`minAgeAllow` list is skipped with `publish-age-allowed`, naming the
`name@version`. And a lockfile entry that did not resolve from the public
npm registry, or whose scope is pinned to a different registry in
`.npmrc`, is excluded before any request goes out at all, with
`publish-age-private-origin-skipped` naming the package -- see "Publish
age never asks a private registry's own names" above for what that guard
actually checks and why it is two independent conditions rather than one.

Only a genuine registry error (a thrown fetch) was ever loud before this
review, and stays loud: it raises `online-check-unreachable` and never
silently drops the affected names, per the degrade rule above -- a
network problem may cost this check a signal it would otherwise have
added, but it may never manufacture a false sense that nothing needed
checking. The four diagnostics above extend that same posture to every
other path this check can decline a candidate through, rather than
leaving the unreachable-registry case as the only one with a trace.

The age comparison is a single inequality, `ageInDays(...) < minAgeDays`,
deliberately not two separate conditions for "too new" and "future
dated". A future-dated publish produces a negative age, and a negative
number is less than any non-negative `minAgeDays` (config.ts's own
validation refuses a negative `minAgeDays`), so the future case is the
general rule's own boundary rather than a second branch that could drift
from it -- including at `minAgeDays: 0`, where only a future timestamp
(age exactly zero does not qualify; the comparison is strict) can still
fire.

`minAgeAllow` entries are exact `name@version` strings, matched by exact
string equality against `"${candidate.name}@${candidate.version}"` --
never a bare name, and never a semver range. Config validation
(`config.ts`'s `isValidNameAtVersionEntry`) refuses an entry with no
version half, including a scoped name's own leading `@` mistaken for one
(`@acme/widget` alone is refused; `@acme/widget@1.0.0` is not), for the
same reason the field comment on `ResolvedConfig.minAgeAllow` gives: a
bare name would silence every future version of it too, which is the
much bigger door `allow` already is, not the one-release exception this
list exists to be.

"Never a semver range" used to be prose only, not an enforced rule:
`foo@^1.2.3` and `foo@1.x` both satisfied the old check, since it asked
only for a non-empty version half. That was the identical bare-name
problem wearing a version-shaped suffix -- a range silences every future
release matching it, not one reviewed release. `isValidNameAtVersionEntry`
now also runs the version half through `isExactVersion`
(`EXACT_VERSION_PATTERN`): three required numeric fields, an optional
dot-separated prerelease, an optional dot-separated build tag, no leading
operator, no `x`/`*` wildcard segment, and no space -- which refuses a
hyphen RANGE (`"1.0.0 - 2.0.0"`) for free, since a range's two endpoints
are joined by whitespace and the pattern admits none, while a bare hyphen
INSIDE a prerelease identifier (`"1.0.0-beta-2"`) is untouched by that and
still names one exact release.

## The popularity list is a trust input, and it is sized for its own rule

`scripts/data/top-packages.txt` is the list typosquat reads, and it is the
only corpus artifact that grants something rather than describing it. A
name in it is permanently exempt from being reported as a squat of
anything, so getting a name onto it buys immunity from the rule. Five
constraints follow, and none of them are conveniences.

- **Every name is verified twice, independently, before it is listed.** It
  has to exist in a walk of the registry this project performed itself, and
  npm's downloads API has to report it above the usage floor, measured at
  the time the list is built rather than claimed by whatever proposed it.
  Nothing is listed because a ranking said it was popular.
- **The floor is ten thousand downloads in the last week.** It is orders of
  magnitude above what a package with no adopters receives and cannot be
  reached by publishing alone, so clearing it means real installs. It is a
  bar and not a proof: counts can be bought, which is why the other
  constraints exist.
- **A name we put forward ourselves enters only by a reviewed nomination
  that passed both the floor and an age check.** Nominations live in
  `scripts/data/popularity-nominations.txt`, each with the recorded run that
  reported the name wrongly, and never come from a package's author.
  `checkNominations` in `scripts/lib/nominations.mjs` accepts one only at
  ten thousand downloads or more in the last week AND over 366 days on npm,
  by its creation date and by its oldest version still published. The floor
  is not lowered by `--floor`, and the figure is measured on that run, never
  taken from the cache. The measured week has to be seven days long and to
  have ended no more than `MAX_DOWNLOAD_WEEK_AGE_DAYS` (10) days before the
  run, counted from 00:00 UTC on its last day, so an answer about a week
  years ago is refused. A name whose every installable version is deprecated
  is refused, and so is one with a deprecation notice that is not text; an
  empty notice counts as none. Missing or odd data, a failed request, a
  redirect or an answer about another name refuses it. The file is not
  merged into the candidates.
  **A refused nomination stops `--verify`.** `gateNominations` in
  `scripts/refresh-top-list.mjs` judges the nominations before anything else
  in the run, and still requires the registry walk to have seen an accepted
  one. If any is refused, `main` prints each refused nomination with its
  reason (`refusedNominationsMessage`) and returns 1 before candidates are
  gathered, before a download is measured, and before the cache or the list
  is written, so the outputs are left as they were. `--check-nominations`
  writes nothing. For each accepted name both modes print `note` lines
  (`renderReviewerNotes`, `resemblingNames`): whether it is already on the
  list, and which listed names it is one edit or one swap of neighbouring
  characters away from, measured with the built core's `bandedDistance` and
  `topNameSlip`. A note is information and never a refusal. Held by
  `scripts/tests/nominations.test.mjs` and
  `scripts/tests/refresh-top-list.test.mjs`. The age check covers this source
  only: the ranking, the sweep and the seed can still propose a young name.
  Nor does it stop:
  - an old squat with bought downloads;
  - a parked name, where a placeholder version such as `0.0.1` went up years
    ago and the first real version days ago: it is accepted, because the
    oldest installable version is old;
  - a package whose maintainers changed recently while its old versions
    remain installable: nothing here reads who publishes a name;
  - a listed package that changes hands later.

  The first three are for the human reviewer of the nomination to judge, and
  the notes are there to help. Nothing here covers the last.
- **No third-party fetch at build time.** The list is checked in, reviewed
  and diffed like source. A public ranking may nominate candidates, but it
  is vendored into the repository with its version and integrity recorded
  in the file header, read with a scanner rather than executed, and never
  pulled from someone's server while a corpus is being built. A
  supply-chain tool that fetches its own trust data from an unvetted source
  on every build is arguing against itself.
- **The list is sized for the rule that reads it.** Ten thousand names
  minimum. A short list does not fail loudly; it produces confident false
  positives, because a popular package that is absent is not exempt and so
  gets reported as a squat of whichever popular neighbour it resembles.
  This is not hypothetical: a five-hundred-name list reported micromatch as
  a squat of picomatch, npm-run-all2 of npm-run-all, and `@types/jsesc` of
  `@types/jest`.

Scoped names are the case that goes wrong quietly. npm's bulk downloads
endpoint refuses them, so they cost one request each where an unscoped name
costs a hundred and twenty eighth of one, and a list assembled without
noticing that ends up with no scoped names in it and no sign that anything
is missing. They are measured one at a time instead. The residual gap, that
a scoped package can only be listed if something nominated it, is written
into the candidates file header rather than left to be discovered.

The alias list is checked before this exemption, and `assertAliasKeysNotPopular`
is what keeps the two from contradicting each other. That guard now runs
against twenty thousand names rather than five hundred, so it is enforced in
the test suite as well as in the corpus build.

## The corpus format is versioned, and absence of the version is not the same as a wrong one

meta.json carries an optional `formatVersion` field, emitted as `1` by
`buildMeta` (scripts/lib/corpus-guards.mjs) from the first published corpus
onward and never before -- a format version cannot be assigned
retroactively once corpora exist in the wild, so nothing shipped before
this field existed can be given one after the fact. `assertMetaShape` in
packages/core/src/corpus.ts refuses to load a corpus whose `formatVersion`
is present and not one of `SUPPORTED_CORPUS_FORMAT_VERSIONS` (today, only
`1`), throwing `corpus-corrupt`: the corpus is not damaged, but its
declared format is not one this build knows how to read, and that is
exactly what `corpus-corrupt` covers (see "Failing closed" above).
docs/release/stability-policy.md promises a release reads its bundled
format and at least the immediately previous format version, so the day a
version 2 exists, `SUPPORTED_CORPUS_FORMAT_VERSIONS` has to grow to admit
both, not just move the comparison -- that promise is why the constant is
a list and not a single literal. The refusal message names the supported
versions by reading this same list (`.join(', ')`), rather than restating
them as a literal in the message text, so the two cannot drift apart the
day a second version is added.

`formatVersion` is ABSENT-tolerant on purpose: a corpus missing the field
entirely is accepted, not refused. That is the same "refuse only what is
explicitly wrong, tolerate absence" rule `walkComplete` follows (next
section) and for the same reason -- nothing has ever shipped, so a
meta.json written by a builder that predates this field (the committed
fixture corpus, and any corpus already built with a pre-versioning
dep-guard) is a legitimate local artifact missing the field, not a corpus
in the wild claiming an unsupported version. That is narrower than "every
meta.json anywhere": the current builder writes the field on every corpus
it produces now, and this suite's own tests build metas that carry it too
-- the tolerance is for what a pre-versioning builder could have already
produced, not a claim that nothing ever carries the field.

The reader's tolerance-of-absence is now safe to rely on, and the gate that
makes it safe is described in the next section. Before that gate existed, a
hand-built or otherwise malformed corpus with genuinely missing fields
would have loaded exactly as if it were a legitimate pre-versioning
artifact; the gate is what makes that scenario unreachable for anything
this project actually publishes.

## core and cli publish in lockstep, and a burned version is never re-released

`packages/core` and `packages/cli` always move to a new version together,
even when only one of them changed. `.github/workflows/release.yml`
asserts this before publish (see its "Decide the release kind, and refuse a
tag that is neither" step, which calls `scripts/classify-release-tag.mjs`)
and refuses to continue if they disagree. The lockstep check is the first
thing that script does, before it even looks at the tag, so a lockstep break
reports as a lockstep break rather than as a tag mismatch -- and it runs on
both kinds of release, an action-only tag included.

The reason is `pnpm`'s own publish behavior, not caution for its own
sake: `packages/cli/package.json` depends on core via `workspace:*`, and
`pnpm` rewrites that to an EXACT version pin -- not a range -- at pack
time, pinned to whatever core's version is at that moment. A cli
published without a matching core bump pins the OLD core, and a fix that
only touched core silently does not ship to anyone who installs cli at
its new version: npm resolves cli's dependency to the pinned old core
version regardless of what core's latest version is, and there is no
range for a later core patch to satisfy. Lockstep versioning is what
keeps that pin meaningful.

The corollary is that a version number, once published, is never
reused, broken or not: npm does not allow re-publishing an existing
version under any circumstance, so there is no version number a
corrective re-release could target even if this project wanted one. A
release that goes out broken is fixed by a new version, bumped in both
packages together, exactly like any other change -- not by finding a way
to overwrite the old one. See the comment on the publish loop's
already-on-registry skip in release.yml for the failure mode this
prevents: that skip exists to make a partial-release re-run safe, and it
must never be asked to make a corrective re-release of an existing
version look safe too, because there is no version left for it to target.

## A published corpus is built in the release job, never committed, and a release gate demands what the reader tolerates

`packages/core/data/corpus` (the path `DEFAULT_CORPUS_DIR` in scan.ts
resolves to when nothing overrides it) is gitignored on purpose: a built
corpus is about ten megabytes of generated data whose provenance is a dated
registry walk, and it belongs to a release, not a commit. Nothing is ever
checked in there.
Instead, `.github/workflows/release.yml`'s `release` job runs `node
scripts/build-corpus.mjs --out packages/core/data/corpus` as one of its own
steps, so every release builds its own corpus fresh from
`replicate.npmjs.com` and ships it inside the published tarball --
`packages/core/package.json`'s `files` array lists `data` alongside `dist`
for exactly this reason, and `scripts/tests/core-package-files.test.mjs`
guards against that entry ever being dropped again, since nothing else in
`pnpm test`'s suite would catch its removal. That test proves only that
the string `"data"` is present in the `"files"` array, though -- it cannot
prove npm actually packs the directory it names. The check that proves
that is `scripts/check-corpus-packed.mjs`, wired into release.yml right
after the shippability gate: it packs `packages/core` the same way the
publish step will (`npm pack --dry-run --json`) and reads the listing
back, so it is the one gate that actually observes the corpus reach a
tarball rather than inferring it from a string being present in a JSON
array. It is not part of `pnpm test` and does not run in CI outside a
release, which makes it easy to mistake for a redundant duplicate of the
test above and delete while tidying the workflow -- it is not: an agent
or reviewer who cannot picture how the two differ should re-read this
paragraph before removing either one.

That step has to run after `pnpm test`, never before, in the same job.
`packages/cli/tests/cli.test.ts`'s "a first run with no corpus built yet"
case asserts that a scan with no `--corpus-dir` and nothing at the default
corpus path fails with an actionable `corpus-missing` message -- the whole
test depends on that default path being empty when it runs. Building the
corpus first, at that same default path, would make the test's premise
false in CI the same way a local `corpus:build --out
packages/core/data/corpus` makes it false on a developer's machine. The
test now diagnoses that precondition itself (an explicit failure naming the
path, rather than the opaque `Expected: 2, Received: 0` it used to produce)
and release.yml's corpus-build step carries a comment pointing at this same
constraint, so reordering the steps for tidiness has to go through that
explanation first.

A corpus that is about to be published cannot lean on the same
pre-versioning-artifact excuse `assertMetaShape` extends to `formatVersion`
and `walkComplete` above -- nothing has shipped before this gate existed,
so there is no legitimate "written by an older builder" case for a corpus
this build is about to publish. `scripts/lib/shippable-corpus.mjs`
(`assertCorpusShippable`, run by `scripts/check-shippable-corpus.mjs` and
wired into release.yml right after the corpus-build step) is the release
gate that closes that gap: it refuses to publish unless all four corpus
files exist, `meta.formatVersion` is PRESENT and is one of
`SUPPORTED_CORPUS_FORMAT_VERSIONS` (imported from the built core, not
restated -- see "derive, do not describe" at the top of this file),
`meta.walkComplete` is PRESENT and is exactly the boolean `true`, the
walked-name floor and bloom-size cross-check below both hold, the
directory loads through the real `loadCorpus` with a known-popular name
(`react`) resolving as present in the bloom filter, and its bit-fill ratio
is plausible for a filter that actually received its claimed inserts. That
known-name check makes the gate additive to the reader's own checks rather
than a replacement for them: a corpus this gate accepts still has to load
the way a real scan would load it -- but it only catches a corrupted,
truncated, or substituted bloom filter, not an incomplete walk, because
`collectExtras` (scripts/build-corpus.mjs) injects every name on the top
list into the filter regardless of what the walk found, and `react` is on
that list; no other popular name would fare differently, since anything
popular enough to be worth probing is on the same list.

None of the checks below establish walk completeness on their own, and it
is worth being precise about what each one actually proves, because two of
them were mistaken for proof of completeness before and the gap that left
open is exactly what let a near-empty corpus pass every check but one.
`walkComplete` and `meta.nameCount` are self-reported: they are what the
builder claims about itself, and a hand-edited or stale `meta.json` can
claim anything. The bloom-size cross-check below pins `meta.json` against
`names.bloom` as they stood at build time -- it proves the two were not
edited out of step with each other AFTER the filter was written, which
rules out a mismatched hand-edit but says nothing about what was in the
filter when it was written. A filter created with the right geometry and
near-zero content -- a truncated or misread name store, with the walk
still self-reporting complete -- passes every check described so far. The
bit-fill-ratio check below the geometry check is what closes that: it
reads the bit array itself and asks whether roughly the claimed number of
names was actually inserted, which is the one thing in this list that is
physical evidence of content rather than a self-report or a consistency
check between two self-reports.

`meta.nameCount` does not clear a bare floor. It clears the floor MINUS
the names `top.json` and `aliases.json` inject into the filter regardless
of the walk -- the same union `collectExtras` computes, read directly from
the two files the corpus being gated ships, not recomputed from anywhere
else. A bare `nameCount >= floor` check could in principle be satisfied by
an inflated top list alone, with the walk itself contributing almost
nothing; subtracting the injected extras first closes that. The floor
itself is unchanged (`DEFAULT_MIN_NAME_COUNT`, one million, against a real
walk's several million names). This is still a check on the SELF-REPORTED
`nameCount`, though, not on the filter's actual contents -- see the
bit-fill-ratio check below for the one that reads the artifact itself.

`meta.json` is self-reported; `names.bloom` is a physical artifact on
disk. The gate asserts they agree: the expected serialized size for
`meta.nameCount` and `meta.fpRate` is derived by calling the real
`BloomFilter.create([], meta.nameCount, meta.fpRate).serialize().byteLength`
(imported from `packages/core/dist/bloom.js`, the same module
`scripts/build-corpus.mjs` uses) rather than restating the bit-array
sizing formula or the header layout as a second copy -- again "derive, do
not describe". `BloomFilter.create` sizes its bit array from the count and
fpRate it is given, never from what it actually inserts, so an empty
filter built with a corpus's own claimed values has exactly the geometry a
real one built with those same values would. Comparing that against
`names.bloom`'s actual on-disk byte count is what stops a hand-edited or
stale `meta.json` from claiming a walk that never happened: every field
in it can read as a plausible type while the physical filter never grew to
match, and only a comparison against the artifact itself catches that. It
proves meta and the filter agree; it does not prove either of them is
telling the truth about what was walked, because `BloomFilter.create`
sizes its bit array from `count` and `fpRate` alone and never from what is
actually inserted -- a filter built with a huge claimed count and a single
real insert has exactly the same on-disk size as one genuinely built from
a huge walk.

The bit-fill-ratio check (`assertBloomFillRatioPlausible` in
scripts/lib/shippable-corpus.mjs) is the physical check the two checks
above are not. A bloom filter sized the standard way (`m` and `k` chosen
from `n` and a target false-positive rate) has an expected bit-fill ratio,
after `n` real inserts, of `1 - e^(-kn/m)`, which the optimal
`k = (m/n) * ln(2)` that `BloomFilter.create` computes drives to almost
exactly 0.5, independent of `n` and of the target false-positive rate. A
filter that claims `n` but received only a handful of real inserts reads
nowhere near that -- fill approaches 0 as the real insert count falls far
below the claim. The gate reads `names.bloom` back through the real
`BloomFilter.deserialize` (not a reimplementation of the header layout
bloom.ts documents -- `bits` and `bitCount` are typed private in bloom.ts,
but TypeScript's `private` erases to a plain instance property in the
compiled output the gate imports, so they are genuinely reachable without
hand-parsing the header) and refuses anything outside `[0.25, 0.75]`,
generous margin around the ~0.5 expectation. This is the check that
answers the question the two above cannot: not "do meta and the filter
agree", but "does the filter actually hold what it claims to".

`scripts/tests/shippable-corpus.test.mjs` exercises both directions of
every rule, including the two cases the reader tolerates and this gate does
not (formatVersion absent, walkComplete absent) -- verified adversarially
by weakening the gate to match the reader's tolerance and confirming those
specific tests, and no others, go red -- and also covers `readMeta`'s two
failure branches directly (meta.json present but unreadable as a file, and
present and readable but not valid JSON), the walked-name floor's
extras-subtraction specifically (a nameCount that clears the bare floor
but is almost entirely injected extras, verified adversarially by
reverting the subtraction and confirming exactly that test goes red), and
the bloom-size cross-check in both directions, including the case the
check exists for: a `meta.nameCount` inflated far beyond what the
`names.bloom` on disk actually holds (verified adversarially by disabling
the cross-check and confirming exactly those tests go red).

The release smoke job (`smoke-published`) passes no `--corpus-dir` to any
of its four `dep-guard check` invocations, on purpose: the point of that
job is to prove the corpus that actually shipped inside the published
package resolves correctly at its default path, not to re-prove something
about the repository's own fixture corpus (which the job no longer checks
out at all). It asserts `react` resolves as known and that ALL THREE
distinct hallucinated names resolve as `unknown-package` findings --
three names, and requiring every one of them, because the corpus is
rebuilt on every release now, so a single name's non-collision against the
bloom filter's 0.0001 false-positive rate is a fresh draw each time
instead of a fact fixed against a committed fixture. Requiring all three
is the stronger check: a bloom filter that wrongly answered "present" for
roughly half of all inputs -- a plausible shape for a deserialization
regression -- would still pass a weaker "at least one" check 87.5% of the
time (it only fails when all three collide, which is down near 1e-12 at
the real rate), where requiring all three fails in that same scenario
87.5% of the time. What that costs is a higher spurious-failure rate
against a genuinely healthy corpus, roughly 3e-4 per release, from the
union of three independent ~0.0001 chances that any one collides -- well
within tolerance for a gate that runs once per release.

## A partial corpus refuses itself, and the builder has to verify around that refusal

`buildMeta` writes `walkComplete: false` when a build is stopped early
(`--max-names`, which `pnpm corpus:slice` uses) -- see
scripts/build-corpus.mjs. `assertMetaShape` refuses to load any corpus
whose `walkComplete` is present and not exactly the boolean `true`,
fail-closed on any other value (a stray string, number, or `null`, not
only an explicit `false`), throwing `corpus-corrupt`: a partial corpus
reports every name the walk never reached as unknown, which is dangerous
in production and useful only for testing the build pipeline itself, so
it must never serve a real scan. `buildMeta` itself now requires
`walkComplete` to be a real boolean before it will write one, for the same
reason -- the value entering a load-bearing field has to already be the
type the reader trusts, not something that merely compares loosely equal
to it.

That refusal is deliberately in the reader every scan goes through, which
means the builder's own post-write verification cannot route a partial
build through that same path -- `loadCorpus` would refuse the exact
artifact the builder just wrote on purpose, on every `--max-names` run,
including `corpus:slice`, and the artifacts would already be on disk with
the build's own resume hint unreachable. (This was exactly the shape of
the bug this section exists to prevent a repeat of: the first version of
these checks routed every build's own verification through the newly
strict loader with no exception, so `corpus:slice` broke itself the day
the loader got stricter.) The builder verifies a partial build's artifacts
directly instead (bloom membership and top-rank order, read straight off
the files just written), and only routes a complete build through
`loadCorpus` itself, which is the stronger check -- it proves the artifact
is what the scanner will actually accept, not just that the raw files are
well-formed. See `verifyBuiltCorpus` in scripts/lib/corpus-guards.mjs, and
its tests in scripts/tests/corpus-guards.test.mjs, which exercise both
branches against real on-disk artifacts and assert that `loadCorpus`
genuinely does refuse the partial one `verifyBuiltCorpus` accepts -- proof
the two paths are different, not just that neither happens to throw.

## A bloom filter the reader cannot trust fails closed at load

`BloomFilter.deserialize` validates the magic, the version, the geometry
(bitCount and hashCount both at least 1) and the byte length, and none of
those can see a filter that is saturated or empty: an all-ones bit array and
an all-zeros one both keep an intact header and the exact right length. A
saturated filter answers `has()` true for every name, so `hasName` is true
for every hallucinated name and the flagship unknown-package check is
silently disabled -- no finding, no diagnostic, the fail-open direction. An
all-zeros filter is the mirror: every name reads as unknown. Either is a
corpus this build cannot trust, so `loadCorpus` refuses it (`corpus-corrupt`)
via `assertBloomFillPlausible` in `packages/core/src/corpus.ts`, keyed on
`BloomFilter.fillRatio()`.

The check is in `loadBloom`, not `loadCorpus`'s eager section, so it stays
lazy the way the rest of the bloom load is (a scan that never calls
`hasName` never reads or validates the filter), and the validated filter is
cached only AFTER it clears the guard -- caching before would leave a bad
filter in the closure and every later `hasName` would answer from it without
re-checking, reopening the fail-open on the second call. The refusal lands
the first time `hasName` needs the filter, exactly like the existing
truncated-bloom case.

What this window is worth is narrower than its presence suggests, and
overstating it is the failure this paragraph exists to prevent. It is a
backstop against WHOLESALE degenerate shapes, not an anti-tamper control, and
a corpus that clears it is not thereby verified. Two facts fix that scope:

- Partial saturation passes. The false-accept rate of a filter at fill `f` is
  about `f^k`, so a filter well inside this window is already badly degraded.
  Measured on a 5000-name geometry: at fill 0.85 roughly 14 percent of
  hallucinated names are accepted at `k`=13 and 23 percent at `k`=10; at fill
  0.90, roughly 21 percent and 42 percent. Every one of those PASSES this
  window, and a corpus in that state would miss most of what
  unknown-package exists to catch while reporting nothing.
- A targeted insertion is invisible to any window. Setting the `k` bits for
  one specific name moves the ratio by `k/m` -- on the production filter
  (`k`=13, `m`=82,434,282) about 1.6e-7. No fill band of any width can see
  that; detecting it needs a signature over the artifact, which this is not.

So the window's job is only to refuse the all-ones and all-zeros shapes, and
its bounds are chosen to do that without false-rejecting a real corpus.
It is `[0.10, 0.90]`, deliberately WIDER than the release gate's
`[0.25, 0.75]` (`assertBloomFillRatioPlausible` in
scripts/lib/shippable-corpus.mjs). A bloom filter sized the way
`BloomFilter.create` sizes one has an expected fill of `1 - e^(-kn/m)` after
its `n` inserts, which the optimal `k` drives to almost exactly 0.5,
independent of `n` and of the false-positive rate -- so the release gate,
which only ever sees a full multi-million-name production corpus, can afford
the tighter band. The reader also serves the committed dev fixture (53
names, measured 0.5085) and, in tests and local development, one-name and
other tiny corpora. A tiny corpus's fill is a noisy single realization of
that 0.5 expectation, not the expectation itself: measured single-name
filters range about 0.25 to 0.70 across different names and fpRates, and the
ANALYTIC worst case is lower than any of those measurements -- for `n`=1 at
fpRate 0.0001 the geometry is `m`=20, `k`=14, and when the double-hashing
stride shares a factor with `m` the `k` probes collapse onto as few as 2
distinct bits, a fill of exactly 0.10. The earlier version of this section
quoted "0.25 to 0.667" as though it were a bound; it was two measurements,
and the analytic floor sits well below them, which is exactly the kind of
anecdote-as-fact this file warns about at the top.

So the release window would false-reject a legitimately small corpus at load,
and -- this is the part that rules out the more obvious design -- an
EXPECTED-fill band (observed against the fill implied by the claimed name
count) tight enough to be meaningful would too, because the variance is
larger than the drift of the expectation it would centre on.

The boundary is INCLUSIVE at both ends, and that is load-bearing rather than
incidental. The test is `fill < MIN || fill > MAX`, so a fill of exactly 0.10
and a fill of exactly 0.90 both PASS. At the low end that is required: the
analytic worst case for the smallest legitimate corpus is exactly 0.10, and
an exclusive bound would reject it. At the high end it is acceptable because
the shape being caught is exactly 1.0, a full 0.10 clear of the bound, and
because anything that ships has already been through the tighter release
band -- the load guard is the last net, not the first.

The production corpus fill quoted elsewhere in these notes (0.4904) was
measured against a local `.corpus-work` build. It is NOT reproducible from a
clone: `packages/core/data` is gitignored and empty in the repository, and
the shipped corpus is built fresh in the release job (see "A published
corpus is built in the release job"). Treat that figure as one observation
of one build, not as a checked-in fact a test could re-derive.

The window reads the physical bit array only (`fillRatio()` counts set bits
up to `bitCount`); it never consults the self-reported `meta.nameCount`,
which is exactly the field a corpus forged to justify a saturated filter
would inflate. This is why deriving an expected fill "for the claimed name
count" would be not only variance-fragile but a smaller trust surface than
reading the bits directly: an attacker who controls `meta.json` could set a
`nameCount` whose implied expected fill is near 1, and a saturated observed
fill would then match it. The physical-fill window has nothing for such a
lie to move.

This is additive to the release gate, never a replacement: the gate's
`[0.25, 0.75]` is tighter and still runs at publish, so it still catches
fills between 0.10 and 0.25 or between 0.75 and 0.90 that the load window
lets through. Because `assertCorpusShippable` reaches `loadCorpus().hasName`
(in `assertLoadsAndResolvesKnownName`) BEFORE its own
`assertBloomFillRatioPlausible`, a near-empty or saturated corpus now trips
the reader's guard first, with a message that also names the bit-fill ratio
-- the gate still refuses to ship it, just one check earlier.

This is a security hardening at the read boundary, a new refusal REASON at
load rather than a change to any verdict, signal, fingerprint, exit code, or
output shape. It fits the stability policy's patch case (a security defect
in dep-guard itself: a corpus that fails open was accepted), but it rides
the same release as the tamper-signal minor above, so it ships as part of
that minor.

## A control input is not read from the tree being judged (0.6.0)

There are exactly two kinds of file dep-guard reads from a repository, and
conflating them is what made a muting pull request work. A SUBJECT is what
is being judged: manifests and lockfiles. A CONTROL INPUT is what decides
how the judging goes: `.dep-guard.json`, `.dep-guard.local.json`,
`.dep-guard.baseline.json`, and `.npmrc`. Concretely the control surface is
`failOn`, `allow`, `ignorePaths`, `internalScopes`, `internalPrefixes`,
`extraAliases`, `online`, the baseline fingerprint list, and the `.npmrc`
scope-to-registry pins.

**The test for which kind a file is: does a rule READ it to decide whether
to fire, or does a rule JUDGE what is in it?** `.npmrc` fails that test in
the way that is easy to miss, and it was miscategorised here until a
reviewer caught it. Its dependency lines are nothing; its scope pins are
the entire precondition of the dependency-confusion pin-mismatch rule
(`checks/confusion.ts`, `pinMismatch`), which fires only for a scope that
HAS a pin. So a pull request that deleted `.npmrc` deleted the rule. That
was live and it was worse than silent: the run reported "no control input
changed in this pull request" while a control input had just been removed.
A file being repository content, and being read by `loadStates` alongside
the manifests, does not make it a subject.

Outside pull-request mode both kinds come from the same place, and that is
correct: a pre-commit hook and a direct CLI run on a developer's own
checkout are inside the trust boundary already. In pull-request mode
(`--trust-base <ref>`) the subject stays the head tree and every control
input comes from `<ref>`.

The rule generalises to any control input added later, but only the
ENFORCEMENT half generalises for free. A new config key is a control input
by default and is covered the moment it is read off the base-ref config,
because the whole config object comes from `<ref>`. The reporting half does
not: `describeConfigChange` in `trust-base.ts` enumerates keys by hand to
build its parenthetical, so a key added without touching that function will
be correctly IGNORED for the run but summarised as a bare `config changed
in this pull request` with nothing naming it. Adding a config key means
adding it there too.

The corpus is deliberately outside all of this: it is not a repository
file, and its own load-time fill-ratio guard is the backstop that covers
it.

Three consequences hold and are each pinned by a test:

- The head-side value is never silently obeyed. It is ignored, and the
  report says it was proposed. Where there is no base counterpart at all
  (first adoption) the run uses the DEFAULTS and says `config added`,
  rather than trusting the head because it is the only copy there is.
- Both sides of the base-versus-head comparison are read through git, never
  one through git and one off disk. `readFileSync` follows a symlink and
  `git show` does not, so a mixed pair compares a link's target text
  against the linked file's contents and reports a symlinked control input
  as unchanged. That is the first half of a two-step whose second half
  never shows the control path in its diff at all.
- Failing to read a control input is could-not-run, exit 2, never a
  fallback. That covers an unresolvable trust base, a trust base that IS
  the tree being judged (same commit, or a different commit with an
  identical tree, which is what a merge ref looks like), a base-side
  config or baseline that will not validate, and a base-side config,
  baseline or `.npmrc` that is not a regular file (a symlink or a gitlink
  at the ref). The last one is a misconfiguration on the protected branch
  rather than something the pull request did, and the message says so,
  but it is refused all the same: an `.npmrc` read through a link yields
  no pins, and no pins is the loosest possible setting, not the safest.
  Every one of those has a tempting quiet fallback and every one of those
  fallbacks is reachable by whoever opens the pull request.

The reason this is stated as an invariant rather than left to the
implementation: the hole was not one bug, it was one CATEGORY of bug
reproduced five times over five different config keys, plus `.npmrc` on top
of that, and the next control input will make seven unless the rule is
written down where someone adding one will read it.

### Known open, in this same category (0.6.0)

Three things sit in this category and are NOT closed. They are recorded
here rather than fixed because each fix has a cost that needs deciding
rather than assuming, and an unrecorded known-open is indistinguishable
from an oversight.

**Workspace-local names are read from the head.** `candidates.ts` skips a
name the judged side confirms as workspace-local, so a pull request that
adds a workspace package named after the dependency it is introducing makes
the existence check skip that name. The fix is not simply to read the set
from the base: a pull request that legitimately adds a workspace package
would then have its own new package reported as an unknown dependency,
which is a false positive on an extremely ordinary change; a union of both
sides is probably the right shape, and that is a design decision rather
than a patch.

What changed on 2026-10-13, and what did not. An earlier version of this
entry recorded that a `"link": true` lockfile entry alone, three lines in
any lockfile, switched the name checks off, and an audit showed a decoy
`package-lock.json` beside the `pnpm-lock.yaml` an install reads doing
exactly that. That is closed (see "A link entry is a claim until this side
confirms it" below): the link has to come from the npm lockfile its
directory installs from, point at a `package.json` with that exact name on
the same side, and that directory has to be a workspace member under the
install root's `workspaces` field, read from the trust base on a
`--trust-base` run wherever the base has that manifest.

A first version of this fix stopped at the name check and this paragraph
then claimed npm would link a planted package rather than fetch from the
registry. That was false, and an independent review showed it: a
`package.json` planted outside every `workspaces` glob is not a workspace,
`npm install` rewrites its link entry to a registry fetch, and the scan had
exempted the name. What remains now is a pull request adding a real
workspace member under a glob the base already declares; npm links that
member, and its code is in the diff under review. A `--base` run without
`--trust-base`, a staged run, and an install root the pull request adds
itself still read the `workspaces` field from the head.

**Workspace globs are read from the head**, in `package.json`'s
`workspaces` and in `pnpm-workspace.yaml`. These decide which manifests are
DISCOVERED, so de-listing a directory hides its manifest from the scan
entirely. Reading them from the base has the mirror-image cost: a pull
request adding a new workspace package would have that package's manifest
go undiscovered, which hides the very thing the gate should be looking at.
Discovery inputs may need a different rule from control inputs, namely the
union of both sides rather than either one.

**The composite Action's `base` input (action.yml, around line 101, wired
to `DG_BASE` and appended as `--base` in the run step's ARGS block, around
line 856).** A `pull_request` run always passes `--base
origin/$GITHUB_BASE_REF`: this is the default and, unlike `trust-base`, it
cannot be redirected there, since the validate step refuses an explicit
`base` on that event (issue #62). A push, schedule, or workflow_dispatch
run passes no `--base` unless the `base` input is set, and scans in audit
mode when it is not, so the comparison-based lockfile-tamper signals
(integrity-changed, tarball-repointed, and the rest of the list in the
`delta-new-lock-entries` diagnostic) do not evaluate there; see the
pull-request-mode table (`docs/pull-request-mode.md`) for
which checks still run in that state. Before issue #62 the composite
Action never passed `--base` on any event, so every CI run, `pull_request`
included, scanned in audit mode; that gap was pre-existing in 0.5.0 and
not introduced by pull-request mode, and is recorded here because the
trust-boundary work is what made it legible.

## The scanner is itself a control input, and comes from outside the tree

The section above draws the line between a SUBJECT and a CONTROL INPUT and
then lists the control inputs as files. That list was incomplete, and the
missing entry is the largest one: **the program doing the scanning**. A gate
that reads its config from the base branch and then runs a binary the head
chose has moved the decision, not removed it.

The Action used to run `npx --yes "@vaultcompass/dep-guard@${DG_VERSION}"`
with the checkout as its working directory. Two routes followed from that.
Both were exercised against real npm during the investigation, and **the
harness now pins the two attacks' outcomes**: `bench/action-install.mjs` runs
action.yml's own install and run steps against real npm and two local,
ephemeral-port registries (no network),
once for this worktree's current `action.yml` and once for the pre-fix
`action.yml` read out of the `v0.6.0` tag, across three checkout shapes -- a
committed `.npmrc` alone, the scoped-key variant, and a planted `node_modules`
copy alongside it. The recorded result is `bench/baseline.action-install.json`;
`pnpm bench:action-install` compares a fresh run against it and exits non-zero
on any drift, and `pnpm bench:action-install:update-baseline` re-records it.
The v0.6.0 cases are the negative control: if they ever stop showing the
attack, the harness has stopped being able to see the thing it exists to
watch for, and `--compare` fails on that as loudly as on a regression in the
current action. The two routes it pins:

- **A committed `.npmrc` repoints the registry.** npx in non-global mode
  reads project config from its cwd, and `--yes` means no prompt. A pull
  request adding one root file chooses which registry the scanner is
  fetched from. Note that `.npmrc` was already on the control-input list
  for its scope pins; this is a second, sharper reason it belongs there.
- **An installed copy wins outright.** `npx pkg@version` run in a tree whose
  `node_modules` already satisfies that spec runs the local copy and never
  contacts the registry. The version pin degrades from a choice of program
  to a satisfaction check on a package the head wrote, and any workflow with
  an install step before the gate hands that over.

**The rule: install the scanner from the registry into a prefix under the
runner temp, start npm from the runner temp, and call the result by absolute
path.** Not "install outside and run wherever": a composite step with no
`working-directory` runs at the workspace root, so npm would still start
with the head's `.npmrc`, manifest and lockfile under its cwd. Global mode
is documented not to read project config, which is a property of a version
of npm rather than of this repository, and is not what the boundary should
rest on.

**The install also refuses to run the tree's scripts, and verifies what
arrived.** Two more properties of the same step, both following from the
scanner being a control input rather than an ordinary dependency.

`--ignore-scripts`, because the step runs on a runner holding the job's token.
Without it every package in the resolved tree gets arbitrary code execution
there on every run.

A ROOT MANIFEST under `<prefix>/lib`, and it is load-bearing. `npm audit
signatures` audits the tree's EDGES OUT, and a global install leaves that
directory with a `node_modules` and no manifest, so the root declares nothing
and the package just installed is on the far end of no edge. Without it the
audit covers the dependencies and SKIPS THE SCANNER, the one package it exists
for. Measured in the sibling repositories, where the gap is always exactly the
packages under check: vault-guard 13 installed and 12 audited without the file,
conductor 36 and 32. vault-guard shipped that bug once and recorded the short
count as evidence the check worked; this repository has the manifest from the
start.

WHAT THE VERIFICATION PROVES, narrowly, because the obvious summary is wrong.
It asks the registry for each name and version in the tree and checks the
signature served back. It does NOT read the installed files, so a tampered
install is invisible to it. It does NOT defeat a compromised registry, which
signs what it serves. And a MISSING attestation is not a failure, only a
missing or invalid signature is, so it does not require provenance despite this
package publishing it. What remains is that every name and version in the tree,
the scanner included, has to be one npmjs currently serves with a valid
signature.

KNOWN CONSEQUENCE OF FAILING CLOSED: a runner pointed at a mirror or proxy that
does not serve `/-/npm/v1/keys`, or a sigstore outage, installs fine and then
fails this step with `EMISSINGSIGNATUREKEY`.

**Enforced by:** the install cases in `scripts/tests/action-run-script.test.mjs`
(the argv carries the flag, the manifest names the version being installed, and
the audit is recorded). The stub is npm, so those prove the action ASKS; the
counts above are what a real npm does.

The install step's own `working-directory` line is DEFENCE IN DEPTH that
`bench/action-install.mjs` cannot observe directly, and that is worth stating
plainly rather than leaving a gap the harness's own coverage would seem to
close. `npm install -g` ignores project-level config regardless of its cwd,
so real npm behaves identically whether that step's `working-directory`
points at the runner temp or at the workspace root -- the real-npm harness has
nothing to compare, because there is no observable difference for it to
catch. It is the STUBBED suite, `scripts/tests/action-run-script.test.mjs`
("starts npm outside the checkout, so a committed `.npmrc` is never its cwd"),
whose stub records its own cwd and pins this particular line. The two suites
divide the claim rather than duplicate it: the stub proves where npm is told
to start; the real-npm harness proves what real npm does once it is asked to
run.

**The scan path passed to that binary must be ABSOLUTE, and the two halves
are inseparable.** Run from the runner temp with a relative `.`, dep-guard
resolves the runner temp as the repository, fails to resolve the trust base,
and exits 2 on every run, with a message telling the caller to fetch the
base branch with `fetch-depth: 0`, which they already did. A permanently red
required check explained by advice that cannot fix it. Ship both or neither.

**The version input takes an exact version only**, and defaults to the
SCANNER version the action tag shipped with, which is a different number from
the tag whenever an action-only release happens. A dist-tag hands the choice
of program to the registry on the morning of the run. A charset check is not
enough on its own: npm's specifier parser reads a value beginning with `.` or
ending in `.tgz` as a local path, so `.`, `..` and `payload.tgz` resolve
against a directory instead of the registry, and a value that is not valid
semver at all, such as `01.2.3` or `0.6.00`, falls back to being treated as a
dist-tag.

## On a pull request, `version` may not pin BACKWARD

The shape check above is a check on the FORM of the input and is not the
control for version choice: it admits every published version. On a same-repo
`pull_request` event GitHub runs the workflow file from the HEAD, so `version:`
is written by the pull request being judged. Once a second scanner version
exists, that is a bypass with an innocent shape: deleting a security step reads
as deleting a security step, while `version: 0.11.0` reads as version
management. Thirty-four scanners are published below the tag scanner, 0.1.0
through 0.23.0, so the shape check admits thirty-four versions below it. What stops those today is
not the shape check but a FLAG: `--trust-base` arrived in 0.6.0, the run step
appends it on every pull-request run with no opt-out, and a scanner at or below
0.5.0 answers `error: unknown option '--trust-base'`. A backward pin therefore
already fails the job today, at the scan rather than at validate, with a
message about an unknown option instead of about the pin. This rule moves the
failure to the validate step and names the cause.

So on a pull-request event the step refuses a version BELOW the scanner this
action tag ships, and accepts anything at or above it. Pinning FORWARD stays
allowed, which is the direction the input exists for. That rests on an
ASSUMPTION the rule does not enforce: that a newer scanner is at least as
strict. Nothing bounds a forward pin, so a version ahead of the tag scanner is
accepted whatever its rules turn out to be.

Four properties, each load-bearing:

- `DG_TAG_SCANNER_*` is a constant of its own. It is not the npm floor in the
  install step, which is a property of the npm CLIENT and says nothing about
  the scanner, and it is not derived from the input. This repository declares
  no flag-compatibility floor on the scanner, unlike vault-guard, where the two
  constants sit next to each other and mean different things; it does have an
  undeclared one, because the run step passes `--trust-base` on every
  pull-request run and no scanner below 0.6.0 knows that flag, which puts a de
  facto floor at 0.6.0 on exactly the event this rule governs. Here the tag
  scanner is the only scanner-version constant in the file, so the check
  follows the version shape check directly.
- The comparison is against that hardcoded constant, never against anything
  derived from an input. `inputs.version` looks identical whether a consumer
  pinned the current version or the default supplied it, so the step cannot
  tell a pin from a default; the constant is the only source of truth. It is
  trustworthy because `action.yml` comes from the ref the consumer's workflow
  names, not from the pull request's tree. That holds when the consumer names
  this action by owner and ref; a LOCAL-PATH reference, the `./some/dir` form,
  reads `action.yml` out of the pull request's own tree, so the constant is
  author-controlled there and this rule protects nothing.
- The event test is `GITHUB_BASE_REF` being non-empty, the same one the run
  step uses to decide whether to pass `--trust-base` under `auto`, rather than
  a second detector to keep in step. It rests on a PLATFORM GUARANTEE worth
  recording, because a same-repo pull request's author writes the workflow file
  and the obvious bypass is therefore `env: GITHUB_BASE_REF: ""` at job level.
  Quote the page at the strength it actually claims: "You can't overwrite the
  value of the default environment variables named GITHUB_* and RUNNER_*." That
  line is stated flatly, with no hedge attached to it. The hedge on the same
  page ("However, it's not guaranteed that this will always be possible")
  qualifies a different rule, the CI variable exception, not the GITHUB_*/
  RUNNER_* no-overwrite rule this invariant relies on. So the guarantee relied
  on here is a documented platform promise, not a hedged one. The same page
  confirms the other half relied on here, that `GITHUB_BASE_REF` is set only on
  `pull_request` and `pull_request_target` events
  (https://docs.github.com/en/actions/reference/workflows-and-actions/variables).
  The Validate inputs step also DECLARES `GITHUB_BASE_REF: ${{ github.base_ref }}`
  in its own `env:` mapping, the same spelling the run step uses. A step-level
  entry wins over a job-level one, and `github.base_ref` is read out of the
  event payload rather than out of anything a workflow author writes, so the
  value cannot come from the workflow file either way. The declared form is
  defense in depth and is stronger than a bare read of the runner default,
  because its value comes from the event payload rather than from anything a
  workflow author can write, but it is not absolute immunity: a job-level
  `env: BASH_ENV: <a file>` that runs `unset GITHUB_BASE_REF` would still
  defeat it, because BASH_ENV is sourced before the step script runs and is
  not itself one of the GITHUB_*/RUNNER_* variables the no-overwrite guarantee
  covers. The platform guarantee above remains a second, separate line of
  defence, and neither form is depended on as the sole control.
- Written accept-only-if, not refuse-if, for the same reason as the npm floor:
  `[` returns 2 on a malformed comparison and an `if` reads 2 as false, so a
  refuse-if shape turns an arithmetic error into permission. The comparison is
  component by component and never textual, because `0.10.0` sorts below
  `0.7.0` as a string and above it as a version, so a lexicographic check would
  refuse the forward pin this rule deliberately leaves open.

**What this does NOT cover, stated because the obvious summary is wider than
the rule.** It closes pinning backward on a SAME-REPO pull request, and nothing
else.

- Not forks, and on forks the rule costs something rather than merely doing
  nothing. A fork's `pull_request` run uses the BASE repository's workflow
  file, so a fork author never writes the `version:` that judges them and there
  is no hole there to close. But `GITHUB_BASE_REF` IS set on a fork pull
  request, so the check fires anyway and judges the base repository's own
  trusted workflow file. A maintainer's deliberate backward pin in that base
  workflow fails EVERY fork pull-request run: a pure false refusal, on a pin
  nobody untrusted wrote. The remedy is the same as for
  any consumer, which is to remove the `version:` input.
- Not a pull request that deletes the step, moves the `uses:` pin to an older
  action tag, or edits the job away. Those are workflow-file edits, and the
  control is branch protection with required review on `.github/workflows/**`.
  Nothing in `action.yml` can substitute for it.
- Not push events. The rule fires exactly where `GITHUB_BASE_REF` is set, which
  is `pull_request` and `pull_request_target`; push runs are out of scope. Read
  that as scope, not as safety: a push to an UNPROTECTED feature branch runs
  that branch's own workflow file, written by the same author, with
  `GITHUB_BASE_REF` empty, so it is as author-controlled as a pull request and
  the rule does not cover it.
- It is not free today. Thirty-four scanners are published below the tag scanner,
  so a consumer pinning any of 0.1.0 through 0.23.0 passes the shape check on a
  pull request now and is
  refused, with a message telling them to remove the input or raise it. A pin
  below 0.6.0 is already broken on that event, because no scanner below 0.6.0
  knows `--trust-base` and the run step always passes it; the rule changes
  that failure from the scan to a named refusal at validate. A pin of 0.6.0
  through 0.23.0 fails on version alone, since each knows `--trust-base` and
  would otherwise run cleanly. Pins at or above 0.23.1, the scanner this
  tag ships (`DG_TAG_SCANNER` in `action.yml`), are unaffected.

**Enforced by:** the `pinning the scanner backward on a pull request` cases in
`scripts/tests/action-run-script.test.mjs`. One case drives the SHIPPED,
unmodified step with `version: 0.5.9` and `GITHUB_BASE_REF` set, and asserts
the refusal names both 0.5.9 and 0.23.1, with the same input accepted when
`GITHUB_BASE_REF` is unset: the rule is observable on the real file, because
thirty-four published versions sit below the tag scanner. The cases that need a
version below a FUTURE tag scanner, to exercise the comparison as it will
behave once a second scanner in the 0.11.1-or-newer family ships, drive the real
step text with the tag-scanner constant advanced one minor version and assert
the replacement matched, so deleting the constant turns them red. Plus a drift
case tying `DG_TAG_SCANNER_*`, the `version` input's default and both
`packages/*/package.json` versions to one number, reading the default with
`readActionVersionDefault` from `scripts/lib/release-kind.mjs` rather than by
position, so inserting an input above `path:` cannot satisfy it; a text guard
asserting the shape check's pattern and the re-match's are byte-identical,
which is what makes the re-match's "internal error" branch unreachable rather
than merely unreached; a case proving the shape check answers first for a value
that is not a version at all, so `latest` is told it is a dist-tag rather than
lectured about pull requests; and an ordering case bounding the
`GITHUB_BASE_REF` gate between the shape check and the flag initialisation, at
both ends. The lower bound is what the assertion needs, because an unbounded
search finds the run step's own copy of the same idiom; the upper bound is kept
so that a future SECOND use of the variable inside the validate step, below the
flag initialisation, could not satisfy the assertion in a deleted gate's place.
Deleting the gate turns the case red today.

## The action tag and the scanner version are two numbers, and both get bumped

0.6.1 was the first release where they came apart, and the release commit that
created the split broke this rule inside itself: the README's copy-paste
example still said `@v0.6.0` while the prose ten lines below told the reader
to move to `@v0.6.1`. The one block anybody actually copies was the one
handing them the pre-fix action. A reviewer caught it.

**The rule: when either number moves, grep for BOTH.** The places that carry
one or the other, as of 0.6.1:

- `action.yml`, the `version` input's `default:` (the scanner version)
- `action.yml`, the `DG_TAG_SCANNER_*` constants in the Validate inputs step
  (the scanner version). Added in 0.6.4 with the pull-request pin rule above.
  A constant left BEHIND a published scanner is the dangerous direction: it
  goes on admitting the very pin it exists to refuse, and it does it quietly.
  `scripts/tests/action-run-script.test.mjs` ties it to the `default:` and to
  both package versions, so this one cannot be forgotten in silence.
- `action.yml`, the `version` input's description, which names an example
- `README.md`, the `uses: vaultcompasshq/dep-guard@vX.Y.Z` example (the tag)
- `README.md`, the prose about which scanner a tag installs (both numbers)
- `CHANGELOG.md`, the release heading and any migration line naming a tag
- `package.json` and each `packages/*/package.json` (the scanner version)
- `bench/baseline.action-install.json`. Its top-level `scannerVersion` field
  is NOT itself what `--compare` checks: `compareRuns` walks each recorded
  case's `observed` object only, so a stale top-level value would sit there
  uncompared and unnoticed. What actually catches a scanner bump is inside
  the cases instead: the `current--*` cases' `installedScanner.version` (the
  version npm actually installed), and the two negative-control cases that
  reach the hostile registry (`npmrc-only` and `scoped-npmrc-only`, at the
  `v0.6.0` revision) whose `evilRegistry.paths` still name the hostile
  stand-in's tarball at its packed version -- the third negative-control
  case, `npmrc-and-planted-copy`, never contacts a registry at all, so it
  carries no version either way. `legitRegistry.paths` no longer carries the
  version at all: it is recorded as package identities rather than tarball
  filenames on purpose (see `bench/action-install.mjs`'s `packageNamePaths`),
  so an ordinary commander or yaml bump stops failing the compare for a
  reason unrelated to the scanner's own version. A scanner bump without a
  `pnpm bench:action-install:update-baseline` still leaves this baseline out
  of step with the number everywhere else on this list, and `--compare` still
  catches it, just through these per-case fields rather than through the
  field at the top of the file.

**The release workflow now knows both shapes, and the tag has to earn the
second one.** `.github/workflows/release.yml` used to assert that a pushed tag
read `v` plus the package version and fail otherwise, so the v0.6.1 tag push
went red before install, build or publish and got no Release page at all. Its
version step now calls `scripts/classify-release-tag.mjs` instead.

A tag equal to `v` plus the package version is a package release, and it
publishes and tests exactly as it always has -- with one addition: the script
reads `action.yml` on this path too, fails if it cannot read the `version`
input's default, and refuses the release when that default is not the version
being published. Publishing 0.7.0 under tag `v0.7.0` while the action that tag
ships still installs 0.6.0 is the same split as an action-only release, in the
one direction nobody chooses on purpose. That check is skipped when the package
version carries a prerelease, since `action.yml` refuses a prerelease pin
outright and no legal default could match it.

Any other tag is treated as an action-only release ONLY if all five of these
hold, and fails with a message naming the one that did not: the tag is `v` plus
exact semver (no prerelease, no build suffix, no leading zeros, the same shape
`action.yml` validates its `version` input against); it is strictly greater than
the package version by numeric ordering, so `v0.9.0` against packages at 0.10.0
is a mistake and not a forward move; `CHANGELOG.md` at the tagged commit carries
a `## [X.Y.Z]` heading for the tag version, which is what separates a release
somebody decided to make from a forgotten bump pushed as a tag, since every
other condition here is satisfied by that mistake; both
`@vaultcompass/dep-guard-core` and `@vaultcompass/dep-guard` are already on the
npm registry at exactly the package version; and `action.yml`'s `version`
default equals that same package version.

On the action-only path the run still installs, builds, typechecks, lints and
tests. It is tempting to skip those on the grounds that `ci.yml` already ran
them, but this workflow never learns that: the ancestry check proves the tagged
commit is an ANCESTOR of `main`, which every intermediate commit of a merged PR
branch also is without ever having had a CI run of its own. And an action-only
release's whole payload is `action.yml` plus docs, which is precisely what the
public-hygiene lint and the action suites cover. What it skips is what exists to
protect a publish that does not happen: the corpus walk and its checks, the
packed-tarball install gate, the npm upgrade for OIDC trusted publishing, and
the publish itself. It then cuts a Release whose body says nothing was
published.

The ancestry check -- the tagged commit must be on `main` -- applies to both
kinds, because an action-only tag still moves the ref people run in `uses:`.
Every workflow condition that reads the decision is spelled positively
(`== 'false'` for the publish-side steps, `== 'true'` for the action-only
Release body): an output that is empty or missing then skips publishing instead
of running it, which `!= 'true'` would not. The registry lookup runs from a
temp directory with an explicit `--registry`, so no `.npmrc` in THIS REPOSITORY
can decide what "already published" means. That is the whole claim: a
scope-specific line such as `@vaultcompass:registry=...` in a user-level or
runner-level `.npmrc` still outranks `--registry`, and nothing here reaches
that. The rules and the reasoning live in
`scripts/lib/release-kind.mjs`; `scripts/tests/release-kind.test.mjs` covers
them with the registry lookup injected, and also asserts the workflow's own
wiring: which steps are gated, and the exact ordered list of every step from
the decision step to the END of the release job, so a step inserted anywhere
after the decision -- including after tag resolution, where a second publish
would sit next to the Release that announces it -- fails the suite until
somebody says which side of the gate it belongs on. The same file reads the
real `action.yml` and the real `CHANGELOG.md`, so a moved default or a
reformatted heading goes red in the pull request that does it rather than at
tag time.

Releases classify from a `packages[]` list in lockstep: every published
package must carry the same version, checked before the tag is looked at
(`scripts/lib/release-kind.mjs`). The CHANGELOG heading match is a literal
`## [X.Y.Z]` prefix on a trimmed line, one space after `##`, never a regex
built from the version. The canary in `scripts/tests/release-kind.test.mjs`
("the real CHANGELOG.md") uses that same `trim().startsWith` check against
the current package version, so a heading reformatted to two spaces after
`##` goes red in the pull request that does it.

They are allowed to differ, and an action-only release is the normal reason:
nothing in the scanner changed, so publishing a new scanner purely to keep two
strings matching would burn a version through a one-way trusted-publisher
path. What is not allowed is a document telling a reader to pin one number
while an example next to it pins the other.

**What this does NOT cover**, and the comment in `action.yml` says so: a
pull request can edit the workflow file, because a `pull_request` run uses
the workflow as it is in the merge commit. Branch protection on the base
branch with review required for `.github/workflows/**` is the control for
that, and nothing the action does substitutes for it. The boundary here is
against the TREE choosing its own judge, which is a smaller and achievable
claim. The absolute binary path is likewise not total: the shim starts with
`#!/usr/bin/env node`, so the interpreter is still a PATH lookup that a
cooperating workflow can influence.

**Testing this needs a harness that derives each step's environment and
working directory from action.yml itself.** A harness with its own table of
variables, or its own idea of the cwd, asserts a property of the harness: a
review deleted the entire install step from a copy of `action.yml` and all
25 tests passed, and removing `working-directory` from a step passed too.
The suite now reads both from the file, and `DG_ACTION_FILE` points it at a
mutated copy so any of this can be made to fail on demand. Both action test
files honour that override; one of them not honouring it produced a green
run against a weakened file.

## A link entry is a claim until this side confirms it (2026-10-13)

A `"link": true` entry in an npm lockfile makes a name workspace-local, and
so exempt from unknown-package and typosquat, only when all of this holds
on the same side (`confirmWorkspaceLocalNames` in `git-source.ts`):

- its lockfile is the npm lockfile its directory installs from:
  `npm-shrinkwrap.json` when one is present there, else `package-lock.json`;
  and either the directory's own `package.json` has a `packageManager`
  field naming npm, or it has none and no other lockfile format
  (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `bun.lockb`) sits beside it;
- the entry's `resolved` path, joined to that directory, stays inside the
  repository and holds a `package.json` this side parsed whose own `name`
  is exactly the linked name;
- that path, relative to the lockfile's directory, is covered by the npm
  `workspaces` field of the `package.json` in that directory
  (`workspacePatternsCover`, matching rather than walking; a pattern this
  module cannot match exactly covers nothing here). On a `--trust-base`
  run the field is read from the trust base whenever the base has that
  `package.json` (`reconfirmWorkspaceLocalNames`, called from `scan.ts`),
  so a pull request that widens the field cannot confirm its own link, and
  the diagnostic says so;
- and the exemption reaches only a dependency whose own lockfile (the one
  `lockfileForManifest` picks for its manifest) sits in that same
  directory.

`ParsedLockfile.workspaceLocalNames` is the file's claim and no check reads
it. Every claim that fails is named in `workspace-link-unconfirmed`, which
like every diagnostic never changes the exit code. Tests (all in
`audit-2026-10-12.test.ts`): `a decoy package-lock.json link entry in a
pnpm repository does not hide a typosquat`, `a decoy link entry backed by a
planted package.json of that name still does not exempt it under pnpm`, `a
real npm sibling in another directory does not exempt the name for a
manifest its lockfile does not cover`, `a decoy link entry beside a
yarn.lock does not hide a typosquat`, `a link entry pointing at a directory
with no manifest is not honoured, even in an npm-only repository`, `a link
entry pointing at a manifest with a different name is not honoured`, `a
packageManager field naming pnpm keeps a lone package-lock.json from
exempting a name`, `a package-lock.json shadowed by an npm-shrinkwrap.json
contributes no names`; controls `a real npm workspace sibling with that name
stays exempt` and `a packageManager field naming npm settles a directory
with two lockfile formats`. Mutation-checked: dropping the manifest test
turns the npm-only and wrong-name tests red, dropping the active-lockfile
test turns the planted-manifest, packageManager and shrinkwrap tests red,
and dropping both turns the original decoy red. Review round: `B1a: a
planted package.json outside every workspaces glob does not exempt the
name`, `B1b: a pnpm repository switched to packageManager npm with a
planted package does not exempt it`, `B1f: a bare packageManager npm with a
planted package does not exempt it`, `under --trust-base a workspaces glob
the pull request adds does not confirm its own link`; control `a member the
base glob already covers, added in the pull request, stays exempt`.
Mutation-checked: dropping the glob test turns all four red; reading the
head's field under `--trust-base` turns the last one red.

The `packageManager` field is head-controlled. Setting it to npm in a pnpm
repository makes pnpm 9 and corepack refuse to install, which is loud. The
head also chooses its own workspace packages; see "Workspace-local names
are read from the head" above.

## A registry tarball is the package its entry names (2026-10-13)

Every added or changed npm or pnpm lock entry whose resolved URL is an
http(s) URL on a trusted registry host (the public registries plus every
host the project `.npmrc` names, from the base under `--trust-base`) is
held to the package its tarball path names (`registryTarballIdentity` in
`resolution.ts`, the tarball-identity rule in `checks/tamper.ts`). This
holds whether or not the version moved: the comparison signals are blind to
it, because an ordinary bump moves the version, the URL and the hash
together.

- The tarball's package must be the entry's `packageName`, or (for a
  changed entry) a package an earlier candidate's tarball named, or (for an
  ADDED entry no manifest declares, `LockEntryChange.declared` unset) the
  entry's vouched `lookupName`, and only when some entry in the same
  lockfile also records an `npm:<lookupName>@` alias edge for that key
  (`acceptedTransitiveAliasTarget` in `delta.ts`). A manifest-declared
  entry never gets the `lookupName` excuse, and a changed entry gets it only
  when every earlier entry it is compared with is unknown (see "An earlier
  entry with no resolution metadata is unknown, not a baseline"). Otherwise
  `tarball-name-mismatch:<package>`, critical.
- An accepted alias target is name-checked: `checks/candidates.ts` adds it
  to the names unknown-package and typosquat judge, anchored where the lock
  entry is.
- The version in a `<basename>-<version>.tgz` file name must be the
  entry's version (build metadata stripped), else `tarball-version-mismatch`,
  high. A file name of any other shape makes no version claim.
- A path on a trusted host that has neither the npm shape nor the GitHub
  Packages shape, after stripping an `.npmrc` registry's own path, is
  `unparseable-tarball:<host>`, medium. Never a pass.
- `allow` is not consulted, as for every tamper signal.

These are the second and third deliberate uses of `lookupName` beyond the
registry query: it may EXCUSE a mismatch on an added transitive entry that
also has an alias edge, because that is how npm records `string-width-cjs`
installed from `string-width`, and the excused target is then judged as a
name, under its own name. It never decides an allow match, a pin or the
identity of any other finding.

Tests (`audit-2026-10-12.test.ts`): `a version bump repointed at another
package tarball on the public registry is critical`, `a new transitive entry
resolving to another package tarball is critical`, `a name field naming the
other package does not excuse a changed entry`, `a name field does not
excuse an entry a manifest declares under its own name`, `pnpm: an entry
bumped to another package tarball URL on the registry is critical`, `a
tarball of the same package at another version is high`, `a registry URL
whose path names no package is medium, never a pass`, `a scoped package is
compared whole, scope included`, `a registry with a path prefix in .npmrc is
read past the prefix`; controls `an ordinary bump, scoped and unscoped,
raises no tarball signal`, `a manifest-declared npm alias resolving to its
target is not a mismatch`, `a transitive alias npm records with a matching
name field is not a mismatch`, `an alias that was already there survives a
version bump`. Mutation-checked: dropping the comparison turns ten tests red
across this file and `check-tamper.test.ts`; dropping the declared guard
turns the declared-entry test red. Review round: `C1: an added transitive
entry whose name field names another package, with no alias edge, is
critical`, `C1b: the same under a nested key is critical`, `an alias edge
clears the tarball check, and the alias target is name-checked instead`,
`C1c: a changed transitive entry gets no alias excuse even with an alias
edge`, `C1c as the review wrote it, with no alias edge, is critical`, `@types%2fnode reads as @types/node and
is clean`, `@evil%2fws under @types/ws is critical`. Mutation-checked:
dropping the alias-edge requirement turns C1 and C1b red, dropping the
added-only guard turns the C1c-with-edge test red, and dropping the
percent-decoding turns both percent tests red.

Known residual: a pull request that writes both a `name` field and a
matching alias edge gets the alias accepted. Its target is then judged by
unknown-package and typosquat, so a hallucinated or typosquatted target
still blocks; a real, published, malicious target with a corpus-known name
does not, which is the same coverage a manifest `npm:` alias to that name
has. `registryTarballPackageName`, which vouches `lookupName`, reads past a
registry's path prefix by taking the last segment (two for a scope), so a
transitive alias on such a registry keeps its excuse (the prefix test above
also pins `string-width-cjs` there). A registry that percent-encodes the
scope in that path still loses the `lookupName`, and its transitive aliases
are reported as mismatches: a false positive, never a pass.

## A manifest beside a lockfile is a project (2026-10-13)

A manifest under a directory named `.venv`, `venv`, `dist`, `build`,
`vendor` or `vendored` is read like any other when any recognised lockfile
sits in the same directory, and so is every `package.json` that the install
root's own workspace patterns name (its `package.json` `workspaces` field,
or a `pnpm-workspace.yaml` beside the lockfile), matched against the listed
paths (`readDespiteSkippedName` in `loadState`, `git-source.ts`; a pattern
this module cannot match exactly reads more, never less). Only a manifest
there that is neither an install root nor one of its members, and no
repository-root workspace pattern names, is dropped, and
`manifest-skipped-dirname` says so without promising lockfile coverage.

`node_modules` is the exception for a manifest nothing names: a committed
`node_modules` package that ships a lockfile is not promoted, and that
lockfile is still read while its manifest is not.

WITHDRAWN 2026-10-27: this exception used to rest on the ruling "nothing
is installed from inside it", and that premise is false. npm 11 installs
the dependencies of `"helper": "file:tools/node_modules/helper"` at the
root (audit 2026-10-27, M1, verified with a real `npm install
--ignore-scripts`), so a manifest a `file:`, `link:` or `portal:`
specifier, an npm lockfile link entry, or a symlinked workspace member
names explicitly is installed wherever it sits, and is read since 0.17.0.
The exception now covers only what sits under `node_modules` unnamed. See
"A target under node_modules is read (0.17.0)".

The two sentences an earlier version of this entry ended with were both
false, and an independent review showed it: "no lockfile is ever read while
the manifest beside it is dropped" (a workspace member under a skipped
name was still dropped while its root's lockfile was read, and node_modules
is now a deliberate exception), and "a filter on directory names may only
ever drop a file nothing else vouches for" (the root's workspace patterns
vouched for that member). What holds now: outside `node_modules`, a
directory-name filter drops a manifest only when no lockfile in its own
directory and no workspace pattern of an install root covering it reads it.
This is the same class as the withdrawn 0.11.0.

Tests (`audit-2026-10-12.test.ts`): `build/package.json with
build/package-lock.json beside it gets the name checks`, `vendor/package.json
with a pnpm-lock.yaml beside it gets the name checks`, `dist/package.json
with a yarn.lock beside it gets the name checks`, `B3a: build/app declared by
build/package.json workspaces gets the name checks`, `a pnpm install root
under vendor reads the members its pnpm-workspace.yaml names`; controls
`build/package.json with no lockfile beside it keeps the note and is not
read` and `a committed node_modules package with a lockfile beside it is
still not read`. Mutation-checked: restoring the drop turns the first three
red, dropping the member rule turns the two member tests red, and dropping
the node_modules exclusion turns its control red.

## Python names are checked, and every Python requirement is counted (0.13.0)

Before 0.13.0 Python manifests were read and every name check skipped them
without a word: `NAME_PROTOCOLS` admitted only `registry` and `alias`, so a
`pypi` dependency dropped out before any check saw it, and nothing recorded
the drop. That is the defect class 0.12.0 closed three times, a filter
deciding coverage with no diagnostic. Design:
`docs/design/2026-10-17-python-name-checks-pypi.md`.

- A Python project name is compared only in its PEP 503 normalised form,
  for lookup, delta keys, dedupe, distance, allow and identity; the written
  form is display only (`python-names.ts`; `registryName` of a `pypi`
  dependency; `depKey` in `delta.ts`; tests `re-casing a name is not an
  added dependency`, python-candidates.test.ts, and `normalised exists,
  written does not`, scan-pypi.test.ts).
- Every dependency is either a name candidate for exactly one ecosystem or
  counted under a named exclusion; no protocol is dropped without a count,
  and a Python name never reaches the npm corpus, registry or downloads API
  (`nameEcosystemOf` in `checks/candidates.ts`, a switch with a `never`
  default; `newRegistryNames` is the npm view of `newNames`; tests `every
  protocol is classified`, python-candidates.test.ts, and `a Python name
  never leaves for npm, nor does a Python resemblance`, scan-pypi.test.ts).
- A PyPI 404 is a critical `unknown-package`; a 2xx vouches only that the
  project exists; every other answer, and a spent budget, leaves the name
  unchecked with a diagnostic and a count, never a finding
  (`online/pypi-client.ts`, `online/pypi-existence.ts`), and in
  pull-request mode a could-not-run, exit 2 (0.16.0; "An unchecked name
  does not pass a pull request").
- PyPI existence is asked live and never read from or written to the
  online cache (`liveFetchPypiProject` in scan.ts; test `a cache never
  serves PyPI existence`). Any later PyPI cache entry uses a
  `pypi:<kind>:<normalised>` key; the unprefixed `downloads:`, `created:`
  and `version-times:` keys are npm keys.
- Python index declarations, per-name index mappings included, are control
  inputs: on a `--trust-base` run they are read from the trust base, a
  head-side change is a proposal, and a base copy that is a gitlink or does
  not parse is exit 2 (a symlinked base copy contributes no declarations,
  above). A lockfile's recorded source skips an entry only when it equals a
  declared origin (`python-trust.ts`, `PythonIndexRule` in
  `python-sources.ts`). A name skipped at one anchor and looked up at
  another is not reported as not checked (test `a name looked up at another
  anchor is not counted as skipped`).
- A `[tool.uv.sources]` entry of any kind applies only to its declaring
  project and, from a workspace root, to members under that root's
  `members` and `exclude`, read from the trust base where the base has the
  root. For each dependency the NEAREST declaring file decides, as uv
  decides: the manifest's own sources first, then the deepest root whose
  scope covers it. An earlier version took whichever declaring file the
  manifest list put first, so a root sorting before `services/` hid a
  member's own git override (tests under `uv source precedence: the nearest
  declaring file wins`). A `path` or `editable` source exempts only when its
  target is a parsed project of that name, or an archive file that exists
  on that side and whose wheel or sdist distribution name normalises to
  that name; a workspace claim needs a parsed member of that name under
  those `members` (`applyUvSources` in `python-sources.ts`; test `an
  archive target that is not on the judged side exempts nothing`). Every
  comparison side gets the same rewrite, by its own sources and members,
  before the delta is computed: applied to the judged side alone, an
  untouched git-sourced name read as moved from pypi to git and raised a
  tamper critical on every pull request, which the real-registry validation
  found (tests `an unchanged git source is not a change on a --base run`,
  and, for a trust base that is a different tree from the `--base` side,
  `an unchanged git source is the same non-PyPI dependency on the trust
  base as well`, scan-pypi.test.ts).
- What a diagnostic prints of a string that failed the Python name pattern
  is only its leading run of name characters, never the rest: an invalid
  requirement string can carry a URL with a token in its userinfo
  (`invalidNameFragment` in `python-names.ts`; test `a token after the name
  of an invalid PEP 508 string reaches no output surface`). The same holds
  for every name a `python-lockfile-unreadable` reason quotes (one test row
  per reason, `... never prints the token in python-lockfile-unreadable`)
  and, by `pathFragment`, for an unread `-r` target (test `an unread -r
  target prints only its path characters`). A symlinked base copy of a
  workspace root contributes no `members` (test `contributes no workspace
  members: a root path source no longer reaches a member`).
- A requirements line is classified in pip's order: URL and direct
  reference first (pip's `is_url` scheme set, `ftp:` and `svn:` included),
  then the archive test, case-insensitive as pip's is, on the
  extras-stripped string with its version specifier kept, then the path
  test on the requirement token. Every requirements line is a dependency, a
  recognised option (any spelling or unique abbreviation pip accepts), or
  counted under `excluded.unrecognised` (`python-requirement.ts`,
  `python-options.ts`, `parseRequirements`).
- Python `allow` and `internalPrefixes` entries carry a `pypi:` prefix; a
  bare entry is npm-only (`pypiAllowClears` and `isPypiInternalName` in
  `checks/allow.ts`).
- Python typosquat compares only against Python names the repository
  itself declares, on either side; no popularity list is consulted
  (`checks/python-typosquat.ts`).

Residuals, recorded rather than closed:

- A head-added or head-renamed path or editable target inside the
  declaring project earns the exemption: the target is subject content,
  read from the judged side. This is the same class as the npm residual in
  "A control input is not read from the tree being judged" (a real
  workspace member added under a glob the base already declares).
- A target under a skipped directory name (`vendor`, `build` and the rest)
  is never parsed, so a vendored path dependency gets a false critical.
  That fails closed: loud, never silent.
- Index declarations are read per file and not carried along the `-r`
  include graph, though pip applies an index option from any file in the
  chain to the whole install; an including file's private names are looked
  up and give a false critical, which fails loud. Repeat the index line in
  the including file on the base, or use `internalPrefixes`.
- A user-level `pip.conf`, `PIP_INDEX_URL`, `UV_INDEX_URL` or CI-level index
  setting is invisible; such names belong under `internalPrefixes`.
- A requirements file no pattern matches and no `-r` line reaches is not
  read.
- A `[tool.uv.sources]` exemption, even a confirmed one, holds for uv only:
  `pip install .`, `uv build --no-sources`, other build frontends and every
  downstream consumer resolve the name from PyPI.
- A uv workspace root the pull request adds itself has no base copy, so
  its `members` and `exclude` are read from the head, the same residual the
  npm link rule records for an install root a pull request adds.
- A head-written lockfile entry that claims a private source the base
  already declares is skipped; only a Python lockfile tamper rule could
  judge whether it should have moved there.

Python git pins, residuals recorded rather than closed (0.16.1):

- Delta mode: a poetry or uv git table with a `rev` beside a `branch`
  (already unpinned) that changes only the branch reports nothing, because
  the specifier is built from the `rev` first and its text does not move.
- Delta mode: in a uv multi-source list where every source is commit-pinned,
  changing a later source's host reports nothing, because the rewrite uses
  the first source's specifier.
- An unchanged poetry git array with several marker items can report a
  critical on every pull request: the delta indexes dependencies last-wins
  under one key, so the two sides can compare different items.
- The specifier shown for a dependency unpinned by the rev-beside-branch or
  the several-items rule still reads `#<sha>`, which looks pinned; only the
  severity and `commitPinned` say otherwise.
- Needs a ruling: pip resolves a 40-hex `@` ref against same-named branches
  and tags before treating it as a commit, so a branch or tag named like a
  commit id is credited as a pin.

## Coverage is stated per ecosystem, and wording never moves an exit (0.14.0)

Reporting and wording only: nothing in this section changes an exit code, a
severity or a blocking decision, with two named exceptions: the collapse
below, which keeps the exit and the severity and changes only the count, and
the resemblance length floor, which can move an exit only under failOn low,
as its own bullet states.

- **One finding, same severity, same exit, and no filter sees it first.**
  When the primary lockfile is an npm lockfile (the pnpm branch does not
  collapse), new in a change with an earlier revision behind it or sharing no
  entry with the comparison side, and it is the only npm or pnpm lockfile on
  the judged side, the per-package `install-script` findings that survive
  `ignorePaths` and the baseline are replaced by ONE finding at high, signal
  `acquired-on-new-lockfile` (`install-script-collapse.ts`, called from
  `scan()` after `applyPathFilters`; `isWhollyNewLockfile` in `delta.ts`).
  The exit is 1 either way. The collapse runs AFTER the filters on purpose:
  built inside the check it ran before them, and then a baseline entry for one
  package set, or an `ignorePaths` entry for the lockfile path, swallowed
  other packages (and declared dependencies) that 0.13.0 reported. Now
  `ignorePaths` and per-package baseline entries behave exactly as before. The
  collapsed finding's fingerprint is a hash of the sorted package set, and a
  baseline entry for it is honoured only for that exact set; no baseline
  widening is accepted. Every package stays in `details.packages` (the
  message names the first ten), a package an `allow` entry cleared is not in
  it, a platform-restricted optional dependency stays in it (no built-in
  allow list), and a lone package keeps its own finding. Audit mode is
  untouched. Tests: `probe A`, `probe B` and `an old per-package baseline
  entry` in `coverage-and-wording.test.ts`, and
  `install-script-collapse.test.ts`.
- **`lockfile-missing` is raised only when an npm manifest has no lockfile to
  read.** It is a diagnostic, never a finding, so it never decided an exit;
  it is now printed only when the judged side holds a `package.json` and no
  npm or pnpm lockfile (`computeDelta`). A Python-only or Go repository does
  not get it: what is true of them is in `run.ecosystems` (pinned
  requirements are not a lockfile dep-guard compares; `go.mod` and `go.sum`
  are not read). Tests: `lockfile-missing is raised only for an ecosystem
  whose lockfile dep-guard reads`.
- **The coverage statement is derived from `run.ecosystems`, not kept beside
  it.** `npm.lockfile`, `pypi.requirements`, `pypi.pinned` and `go.files` are
  computed from the same delta the checks read; the text `coverage:` lines
  (`renderCoverageLines`) are built from those fields and from `run.online`
  alone, and contain no repository content. `go.files` counts `go.mod` and
  `go.sum` outside skipped directories; neither file is ever opened. The
  `names:` line is unchanged.
- **An audit scan's limits fold in the text report only.** With no earlier
  revision, two or more of `audit-no-tamper-comparison`,
  `pnpm-no-install-script-flag` and `pypi-names-not-checked` print as one
  `audit-limits` note carrying every message in full; the JSON diagnostics
  are untouched. Tests: `the limits of an audit scan`.
- **A resemblance target is at least three characters.** The npm typosquat
  rules below the alias list and the Python check skip a target shorter than
  `MIN_RESEMBLANCE_TARGET_LENGTH`; the alias list is exempt. Every resemblance
  finding against a target that short is low (the medium top-name slip of
  0.22.0 needs a target of five), so the floor can change an exit only under
  `failOn: low` (accepted: `wss` against `ws` is no longer reported there).
  Test: `typosquat length floor`.

## ignorePaths cannot cover a path the change wires into the install (0.16.0)

Design: `docs/design/2026-10-18-head-defined-projects-and-ignore-paths.md`
(audit B1). Until 0.16.0 `applyPathFilters` dropped every finding whose
`manifestPath` an entry matched. On a `--trust-base` run the entries are the
base's, but every input that decides what is installed is head content, so
a pull request could wire a directory the base ignores into the install and
the base's entry erased its findings, exit 0, "no control input changed".

- **Reasons.** Each side records every reason a path is a project, not just
  the first: the tuple (rule, install root directory, input path, pattern
  text when the workspace match was inexact), `RepoState.projects.reasons`,
  built by `classifySide` in `git-source.ts` over the whole listing whatever
  the scan prefix, on every side the run loads, including the trust base of
  a `--staged --trust-base` run (`loadRefProjects`, a classification-only
  load that never throws). The rules are classifySide's 1 to 5 plus
  requirements-include: a requirements file another requirements file
  includes with `-r` or `-c`, followed over the whole listing with the
  loader's rules (relative to the including file, at most eight levels,
  each file once). That reason does not change which files stop the scan.
  Each workspace input (the root `workspaces` field, `pnpm-workspace.yaml`,
  a nested install root's field and yaml) is evaluated with only its own
  negations.
- **R1.** On a run with a reference side, `ignorePaths` drops a finding
  only when its anchor is not a project on the judged side, or when every
  reason the judged side records for the anchor is also recorded on the
  reference side. Otherwise the finding is kept, counted in `ignoreKept`,
  carries `ignoreOverride` (`entries`, `position`), and goes on to the
  baseline and the gate. `ignored` keeps its meaning (findings dropped).
- **The anchor.** `manifestPath`, or for a lockfile path the project
  manifest in its directory (`projectManifestForLockfile`). When the anchor
  is not a judged project and the finding carries `lockfilePath`, and that
  lockfile records an entry under the finding's package name, the entry is
  matched against `lockfilePath` instead, so a stray manifest declaring a
  root-lockfile name cannot pull that finding into an ignored directory.
  The record check is an implementation refinement over the design note:
  `tamper.ts` stamps the delta's primary lockfile on every finding it
  raises, including one about a stray's own git specifier or a requirements
  line, and those are facts about the manifest that section 2 of the design
  drops as before. The fingerprint is unchanged, and `ignoreOverride` is
  never placed in `details.signal`.
- **The reference side.** The trust base on a `--trust-base` run, with or
  without `--base`, and only the trust base, even with `--staged`. Without
  `--trust-base`: the `--base` ref, or `HEAD` for `--staged`. An audit, and
  a staged run with no committed `HEAD` and no trust base, have none, and
  drop as before. A reference side loaded without a classification excuses
  nothing. A reference side with an out-of-prefix input it could not read
  (`classification-input-unread`) excuses nothing under the prefix: that
  expansion is never a reason. A judged state reaching the filter without
  `projects` while a reference side exists is an internal error
  (`internal-error`), never read as "nothing kept".
- **Tamper on a base-installed project.** When every judged reason is on
  the reference side, a `lockfile-tamper` or `non-registry-source` finding is
  still kept, as `allow` never covers either rule (`isSourceOfBytesFinding` in
  `source-rules.ts` is the one test for both). This includes an entry naming a lockfile itself,
  whose directory's manifest (the root, for the root lockfile) is a project.
- **R2.** Every path under an entry, under the scan prefix, that the judged
  side makes a project with a reason the reference side lacks is reported
  whether or not a finding was kept there: an `ignore-path-project-kept`
  diagnostic per path on every run R1 applies to, and on `--trust-base` a
  proposal per path (ten at most, then one count line), with
  `trustBase.projectPathsChanged` and the uncapped, sorted
  `trustBase.ignoredPathsMadeProjects`. An entry whose only matches were
  kept findings or such paths is not `ignore-path-unmatched`.
- **What ignorePaths still does, and the residual.** A manifest no side
  classifies as a project is dropped as before. A project the reference
  side already installs the same way keeps every non-tamper finding
  dropped: the adopter's standing choice, both inputs base-written. Named
  plainly: on such a base any pull request can add a malicious dependency
  inside that directory and exit 0, with only the `ignore-path-dropped`
  note, which says "N of them on installed projects (P1, P2)" (projects on
  the reference side, or on an audit on the judged side). A diagnostic, no
  exit change.
- **The nested-lockfile exemption follows R1.** A changed nested lockfile
  this tool does not read (yarn, bun, v1 npm) is excused by `ignorePaths`
  only when R1 would drop a finding anchored to the manifest in its
  directory, without the beside-lockfile reason that lockfile itself
  gives. Otherwise it is judged: `lockfile-nested-changed` in place of
  `lockfile-nested-ignored`, no exit change, and the hint names the wiring.
  The matched entry still counts as matched.
- **One classification, two consumers.** The link exemption
  (`confirmWorkspaceLocalNames`, via `reconfirmWorkspaceLocalNames`) reads
  the trust base's `projects.workspaceFields`: keyed on "the base has a
  parsed `package.json` at the install root's path", lockfile or not, the
  field only, never `pnpm-workspace.yaml`. One deliberate difference from
  0.15.0, which read the trust base's scanned manifests: a base
  `package.json` under a skipped directory name that the base did not read
  now also supplies the base's field, which exempts less, never more.
- **Known open.** The reason diff is complete over the rules classifySide
  implements and no further: `overrides` and `resolutions` `file:` targets
  (audit N4) and Python path sources (`[tool.uv.sources]` path entries,
  poetry path dependencies, pip local paths and `-e`) are not project
  reasons, so R1 does not keep their findings. A file reached only through
  `-r` is not read by a scan of its own directory at all (the including
  file is outside the prefix), so there is nothing for R1 to keep there; a
  root scan reads it.
- **Bare local paths are reference targets.** A dependency specifier npm
  reads as a local directory with no protocol (`./x`, `../x`, `/x`, `~/x`,
  a drive path; `isLocalPathSpecifier` in `manifest.ts`, npm-package-arg's
  isFilespec) is a rule-5 reference target, the whole specifier being the
  path, exactly as `file:`, `link:` and `portal:` are.
- **A target that cannot be placed fails closed.** A reference target, an
  npm lockfile link entry's resolved path, or a requirements `-r`/`-c`
  include that this tool cannot place inside the repository (absolute,
  `~`, a drive path, a relative path that leaves the root, which can come
  back in through the checkout directory's own name, or a symlink on the
  way that does any of these, cannot be read, or runs past 40 hops) is
  recorded on every `package.json` (for an include, every requirements
  file) on that side, with a pattern of its text and, when the walk read
  any symlink on the way, every such link's path and text
  (`tracedPattern` in `git-source.ts`). Only the same text in the same
  input, through links with the same text, on the reference side excuses
  it: a head that keeps the specifier and retargets a link on its path is a
  new reason. A link whose text, or whose symlink answer, cannot be read is
  recorded with that side's own serial number, which no other side's
  reason carries, so it is never excused. A reason only: which files stop
  the scan on a parse error is unchanged.
- **Symlinked target directories are followed.** A reference or link
  target, or an include, whose path (the target itself or any directory
  above it) is a symlink on that side is followed inside the repository,
  each link read relative to its own directory (`resolveLinkedDir`; the git
  side reads the link text from the blob, the working tree uses readlink),
  and the reason lands on the manifest at the resolved path, the one the
  scan reads.
- **Link text and include text are walked physically.** The text of a
  symlink and a requirements `-r`/`-c` target are opened by the operating
  system, so they are resolved with the realpath walk over the side's
  FileSource (`walkPhysicalPath`), never by string normalization and never
  on disk: one segment at a time from an already-real directory, `.`
  skipped, `..` popping the path resolved so far (so `sub/..` after a
  symlinked `sub` is the parent of the link's target), a symlinked name
  replaced by its own text walked from the link's parent, sharing the 40-hop
  budget; climbing above the root, absolute or home text, or a read failure
  is null, which every caller fails closed on. A package.json specifier and
  an npm lockfile link entry's resolved path stay string-normalized first,
  as npm's path.resolve does, and only the result is then walked. The
  scan's own include reader (`followRequirementIncludes`), which loads the
  names that are checked, places an include with the same walk and reads it
  at the resolved path through the side's FileSource, so it reads through a
  symlinked directory on a git side too; an include whose last segment is
  itself a symlink is still not read (`requirements-line-unread`).
- **A workspace member reached through a symlinked directory is mapped,
  not sprayed (fix round 4).** A listed symlink outside node_modules whose
  path a workspace pattern covers (exactly or inexactly,
  `workspaceCoverage`, for the root `workspaces` field, the root
  `pnpm-workspace.yaml` and every rule-4 install root; for a uv root,
  `uvWorkspaceCovers`) or passes through (a proper prefix of the pattern,
  or a trailing `**`, matches it; `workspacePatternsReachBelow`; an inexact
  npm pattern counts) is followed with the walk above
  (`markSymlinkedMembers` in `git-source.ts`):
  - a link that reaches a listed file, or a path with nothing listed under
    it, is not a member directory and gives no reason (this closes the
    file-symlink over-keep under `**`);
  - a link that reaches a directory R maps it: each listed manifest
    R/sub/name is a member exactly when the same coverage that marks a
    listed member covers link/sub, the path a package manager sees, and
    gets that member's position and promotion. Its reason's pattern is
    `["symlinked-member", link/sub, covering pattern or null, ...every link
    read on the way]`. Since 0.17.0 R may be under `node_modules` and the
    member is still marked (link/sub, the path checked against coverage,
    never is), so `--staged` reads `packages/a -> ../node_modules/evil` as
    `--base` always did; so a widened pattern (a path newly covered has no
    reason on the base), a changed inexact pattern text, a retargeted link
    or the same manifest reached through another link path is a new reason,
    and an unchanged repository records identical reasons and is excused;
  - every listed symlink under R is a further candidate at its path through
    the link, followed the same way, with the links already read counted
    against the one 40-hop budget.
  A link that cannot be placed (it leaves the repository, is absolute or
  home text, cannot be read, runs past the hop budget, or reaches a
  directory already entered on its own chain) fails closed: the reason on every manifest of that kind on the
  side, its pattern `["unfollowed-symlink", path through the links, the
  input's canonical patterns (positives and negations, each sorted; for uv
  the members and the exclude list), ...every link read]`. So only the same
  links and the same patterns on the reference side excuse it: a widened
  pattern is a new reason here too, and a link whose text or symlink answer
  cannot be read carries the side's own serial and is never excused. A
  placeable link adds no reason to any manifest outside the directory it
  reaches. A reason only, as for an unplaceable target: neither kind of
  reason makes a parse failure fatal. The `ignore-path-project-kept` note
  names the links a mapped member was reached through, and for the
  fail-closed reason says the symlink could not be followed (for a loop,
  that following it loops back into a directory already on its path) and
  that the path "counts as a project here", not that the change made it
  one (`projectReasonText` in `git-source.ts`, `onlyUnfollowedLinks` in
  `scan.ts`).
- **The visit limit's reason is one no reference side excuses (fix round
  5, corrected in fix round 6).** The symlinked member walk of one
  workspace input makes at most 10,000 visits (`MAX_SYMLINKED_VISITS`),
  counted per input (fix round 6; round 5 counted every input of a side
  together, which let one input's fan-out cut another input's walk short
  and drop the member that walk would have placed). A walk that still has
  a link to visit once its budget is spent stops and puts one reason on
  every manifest of that kind on the side, its pattern
  `["symlink-fan-out", the input's canonical patterns, the side's
  serial]`. The serial differs on every classified side, so no reference
  side has that reason and a link past the limit, never read, cannot hide
  a retarget. A repository past the limit therefore keeps every ignored
  manifest of that kind, changed or not; the note says the symlinks under
  the top-level link whose walk spent that input's budget fan out past
  the limit, so each input's note names its own link. Round 5's wording,
  "fails closed in a way nothing excuses", held only for ignorePaths: the
  reason did not reach the skipped-directory-name read gate, so a member
  under `build/` past the limit was dropped with a
  `manifest-skipped-dirname` note and the run exited 0. The stand-in
  below closes that. The physical walk of each listed link is done once
  per side and reused (`walkLink` in `git-source.ts`): it reads only that
  side's source from the link's own directory, so its target and the
  links it reads do not depend on the chain that reached it, and the
  reuse changes no result.
- **A fail-closed reason stands in for promotion (fix round 6).** Every
  fail-closed reason of an input that promotes also adds each manifest it
  lands on to the side's `promoted` set (`standIn` in `git-source.ts`),
  the set the skipped-directory-name read gate consults
  (`readDespiteSkippedName`). The sites: the symlinked member walk's
  unplaceable link (out of the repository, absolute, unreadable, past the
  hop budget), its loop branch and its visit limit, for the root and
  install-root workspace inputs; rule 5's fallback for an unplaceable
  `file:` target or npm lockfile link entry; and the requirements include
  fallback. The uv member walk does not promote, so its fail-closed
  reasons do not stand in either: a uv member is parsed only to decide
  whether it stops the scan, placed or not. A stand-in gives no position,
  so it never makes a parse failure fatal whatever ignorePaths says; a
  stand-in under `build/` that does not parse is judged as a manifest
  outside any skipped name is, dropped with `manifest-unparsed` when
  ignorePaths covers it and stopping the scan with the ordinary advice
  when it does not. That second half is new: before round 6 such a file
  was never read, so an unrelated broken manifest under `build/` on a
  side with a fail-closed link now stops the scan unless ignorePaths
  covers it. Dropping it instead would let a member the walk could not
  place, written to fail this parser while a package manager still
  installs it, pass with exit 0.
- **The subdirectory read gate (fix round 7; pre-existing since 0.15.0).**
  On a scan of a subdirectory, a side whose classification has an input
  outside the prefix that could not be read and that a root scan would
  have stopped on (`stoppingUnreadInputs` in `git-source.ts`, the one
  decision behind both the `classification-input-unread` diagnostic and
  the "every manifest under the prefix" protection in
  `settleParseFailures`) reads every project manifest under the prefix
  outside `node_modules` past the skipped-directory-name filter
  (`readDespiteSkippedName`): a stand-in with no position, as `standIn`
  gives. Before this, the diagnostic said every manifest under the prefix
  was treated as a project while the read gate consulted `promoted` alone,
  so `app/build/a/package.json` declaring a known-malicious name was
  dropped with `manifest-skipped-dirname` and the scan of `app` exited 0
  (a broken root `pnpm-workspace.yaml` or `package-lock.json`, staged and
  audit; a root scan exits 2 on the same tree). The unread inputs are
  decided once, when the side is loaded, against the comparison sides
  already loaded (the judged side is loaded last in every mode), and
  `settleParseFailures` raises the diagnostic from that same list and
  throws an internal error if a side is settled against different
  comparison sides than it was loaded against, so the diagnostic and the
  gate cannot disagree. The stand-in is side-local: a comparison side's
  unread input promotes that side's manifests, not the judged side's.
  It covers nothing outside the prefix (the read gate only sees files
  under it, and the condition checks `underPrefix` again) and nothing
  under `node_modules`.
- **The side-wide visit limit (fix round 7).** Over the per-input budget
  sits one limit per side, `MAX_SIDE_SYMLINKED_VISITS` (100000) visits by
  every input's symlinked member walk together. Once it is reached, the
  next visit of any input fails closed exactly as the per-input limit
  does: one reason on every manifest of that kind on the side, pattern
  `["symlink-fan-out", the input's canonical patterns, the side's
  serial]`, never excusable, plus the stand-in; the note reads "the
  symlink walks on this side ran past the limit of 100000 visits in all
  before the symlink X" (cause `side-fan-out`). Ten inputs can each spend
  their own 10000 first, so TMPX7p's guarantee (another input's fan-out
  does not take a member's position) holds up to nine fanning inputs; past
  the side limit a member the remaining inputs would have placed has the
  stand-in only, no position, so a broken one under ignorePaths is
  dropped with `manifest-unparsed`. Accepted: only a side where ten inputs
  fan out pathologically reaches it, and its findings are still read.
- **Known behavior: a self-link under `**` over-keeps.** A link back to a
  directory on its own path (`packages/a/self -> .` under `packages/**`)
  is a loop, and a loop fails closed, so a new ignored manifest anywhere on
  the side, outside the patterns too, is kept (a manifest new on the head
  has no base reason). Accepted as rare; pinned by RC2.
- **Reasons are transitive.** A judged reason counts as present on the
  reference side only when its source manifest is itself excused, or is
  not a project on the judged side at all: the input for reference-target,
  requirements-include and uv-member; the install root's `package.json` for
  root-member, install-root-member and link-target; none for root and
  beside-lockfile. Without this, a base stray that references another
  ignored manifest records that reason on the base, and a pull request that
  wires only the stray into the install excused the manifest it reaches.
  Excused is the greatest fixed point (`excusedProjects` in `scan.ts`):
  every judged project whose reasons all appear on the reference side, less
  any whose reason's source is not excused, repeated until nothing changes;
  at most one pass per judged project path, and a run that did not settle
  within that excuses nothing. A cycle of base-standing references stays
  excused.
- **The text summary's kept count.** `N kept over ignorePaths` prints, at
  zero too, exactly when `ScanResult.ignoreRuleApplied` is true, which
  `applyPathFilters` sets when the run had a reference side. It is never
  derived from the mode: a staged run with no committed `HEAD` and no trust
  base has none.
- **Known open, after the implementation review (2026-10-18).** A target
  that differs only in case from the listed directory (`file:Fixtures/helper`
  on a case-insensitive macOS or Windows runner, where npm installs it) is
  not matched to that directory, so its findings are dropped. A yarn
  `patch:` specifier wrapping a `file:` target is not a reason. `ignoreKept`
  counts a kept finding that the baseline then suppresses. The
  `online-disabled` reason text says "the base config requires them" on a
  `--base`-only run, where the config in effect is the head's. (A workspace
  member reached only through a symlinked directory, open here until the
  re-check of 2026-10-18, is now a member at its real path; see above.)
  TB5, pre-existing since 0.13.0: a requirements include whose last
  segment is itself a file symlink is noted (`requirements-line-unread`)
  and not read for names, although pip reads it; the directories on its
  path are followed.

Tests (`nested-manifests.test.ts`, describe `a change that wires an ignored
path into the install (0.16.0)`): `H1 a file: dependency on an ignored
directory keeps its findings and is proposed`, `H1n the file: reason alone
keeps the findings` (pnpm-lock.yaml, and no lockfile), `H1b a base that
already counts the path as a project through rule 3 does not excuse a new
file: wiring`, `H2 a workspaces glob widened over an ignored directory
keeps its findings`, `H3 a project the base already installs that way
keeps ignorePaths, with the standing choice noted`, `H3t a lockfile-tamper
finding on a project the base installs is never dropped`, `H4 a manifest
under an ignored path that nothing installs is dropped as before`, `H5 a
lockfile added beside an ignored manifest keeps its findings`, `H6 a scan
of the ignored directory itself keeps the findings and makes the same
proposal`, `H7 a reference side whose out-of-prefix input is unreadable
excuses nothing under the prefix` and its control, `H8 an inexact
workspace pattern whose text changes is a new reason`, `H8b the same
inexact pattern on both sides excuses, with no proposal`, `H9 the same
rule applies to a --base run without --trust-base, as a diagnostic`, `H10
a staged change is judged against HEAD without --trust-base and against
the trust base with it`, `H11 an audit has no reference side and drops as
before`, `H12 a pull request that removes the wiring is dropped, with no
proposal`, `H13 an entry whose only matches were kept findings is not
reported unmatched`, `H14 both states reaching the filter carry projects,
and a judged state without them is an internal error`, `H15 a stray
declaring a root-lockfile name does not pull its tamper finding into an
ignored path`, `H15c a stray under an ignored path with its own git
specifier is still dropped`, `H16 a requirements file the root includes
with -r keeps its findings`, `H16s the include is seen from a scan of the
ignored directory, outside which it is written`, `H17 a
pnpm-workspace.yaml negation does not cancel a member the workspaces field
adds`, `H18 a nested lockfile whose only wiring is itself stays excused by
ignorePaths`, `H19 a nested lockfile in a directory the change wires in is
judged, and the hint names the wiring`, `H20 --staged --trust-base judges
against the trust base, not HEAD`, `H21 with --base X --trust-base Y, Y
decides even where X installs the path`, `H22 --trust-base without --base
applies the rule with the trust base as reference`, `H23 the proposal is
made when the newly wired path has no findings`, `H24 twelve wired paths
give ten proposal lines and one count line; JSON lists all twelve`, `H25
an audit of a tree that installs an ignored path says so in the dropped
note`, `H26 a clean pull request reports the new fields at zero`, `H27 the
link exemption still reads the base field where the base has the
package.json and no lockfile`, `H28 a kept finding has the fingerprint it
would have with no ignorePaths`, and from the implementation review: `H29
a bare relative-path dependency on an ignored directory keeps its
findings` (no lockfile, pnpm-lock.yaml), `H29c a bare-path wiring the base
already has keeps ignorePaths`, `H30 ... cannot be placed, so every ignored
package.json keeps its findings` (an absolute bare path, an absolute file:
path, a relative path that leaves the repository), `H30c the same absolute
specifier on the base is the same reason and excuses`, `H31 a file: target
reached through a symlinked directory keeps the real manifest's findings`
(without a lockfile, with a full npm lockfile), `H31c a symlinked wiring the
base already has keeps ignorePaths`, `H31o a symlinked target that leaves
the repository fails closed over every ignored package.json`, `H32 a
reference from a newly wired manifest is not excused by a stray's identical
base reason` (no lockfile, pnpm-lock.yaml), `H32d the kept status
propagates down a chain of stray references`, `H32c a reference chain the
base already installs keeps ignorePaths`, `H32y a base-standing reference
cycle stays excused`, `H33 an absolute requirements include fails closed
over every ignored requirements file`, `H34 the rule is recorded as applied
only on a run with a reference side`; from the re-check: `H32r the kept
status propagates down a reverse-named chain that needs a second pass`,
`H35 a link whose text climbs out of a symlinked directory is followed
physically`, `H35c the same climbing link the base already has keeps
ignorePaths`, `H36 a requirements include that climbs out of a symlinked
directory is followed physically`, `H37 a workspace member that is a
symlinked directory keeps the real manifest's findings` (the workspaces
field, pnpm-workspace.yaml), `H37c a symlinked member the base already has
keeps ignorePaths`, `H37o a symlinked member that leaves the repository
fails closed over every ignored package.json`, `H37i an install root's
symlinked member keeps the real manifest's findings`, `H38 a workspace
pattern that passes through a symlinked directory makes the member behind
it a project`, `H38c a
symlinked workspace directory the base already has keeps ignorePaths`,
`H39 a uv workspace member that is a symlinked directory is a member at its
real path`, `H39p an ignored symlinked uv member that is not TOML exits 2`,
`H39b a uv members pattern that passes through a symlinked directory makes
the member behind it a project`; from fix round 4: `B4 a pattern widened
through a symlinked directory the base already has keeps its findings`
(the workspaces field, pnpm-workspace.yaml), `B4i an inexact pattern
through a symlinked directory whose text changes is a new reason`, `B4u a
uv members pattern widened through a symlinked directory the base already
has is a new reason`, `FK1 a placeable symlink under a pattern does not
make a new stray outside it a project` (a directory symlink, a file
symlink), `FK1c a new manifest the pattern reaches only through a
placeable link is kept, and a stray beside it is not`, `TB1 a head that
retargets a link nested under a symlinked workspace directory keeps its
findings`, `TB2 an unchanged nested link chain still excuses a manifest
change behind it and beside it`, `U5 a pattern widened past an
unplaceable symlinked member keeps its findings`; from the second re-check: `H32r4 the kept status propagates down a
four-level reverse-named chain`, `ZZ1 a head that retargets a pass-through
symlinked workspace directory keeps its findings`, `ZZ1n a head that
retargets a pass-through symlinked directory to a new directory keeps its
findings`, `ZZ1m a head that retargets a placeable symlinked member keeps
its findings`, `ZZ2 a head that retargets an unplaceable symlinked member
keeps its findings` (absolute, through the checkout directory name), `ZZ2c
the same unplaceable symlinked member the base already has keeps
ignorePaths`, `ZZ5 a head that retargets a link on an unplaceable file:
specifier keeps its findings`, `ZZ6 a head that retargets a link on an
unplaceable requirements include keeps its findings`, `ZZ3 an include that
climbs out of a symlinked directory is read for names`, `ZZ3c an include
written as the real path is read for names`, `ZZ3g an include through a
symlinked directory is read for names on a git side`, `ZZ3w an include
through a symlinked directory is read for names on the working tree`; from
fix round 5: `RC1 a retarget past the symlink fan-out limit keeps its
findings`, `RC1c the same retarget of a symlinked member with no fan-out
keeps its findings`, `RC2 a self-link under ** fails closed, so a new
ignored stray outside the patterns is kept`, `RC2b a retargeted link in a
two-link loop keeps its findings`, `RC2c an unchanged two-link loop the
base already has still excuses a manifest change`; from fix round 6
(staged mode, the index judged): `TMPX7 a fan-out under one input does not
drop a member another input reaches under build/`, `TMPX7c the same member
with no fan-out keeps its findings`, `TMPX7p past another input's fan-out
the member keeps its position, so a broken one stops the scan`, `TMPX6 a
fan-out under the same input does not drop a member under build/`, `N1
each input's fan-out reason names its own link`, `TMPX8 %s to a member
under build/ does not drop it` (an absolute link; a link out and back in
through the checkout name), `TMPX8c a member under build/ reached only
past a link loop is not dropped`, `TMPX9 a file: target under build/ the
tool cannot place is not dropped`, `TMPX9r a requirements include under
build/ the tool cannot place is not dropped`, `TMPX10 a fail-closed link
and an unrelated broken manifest under build/ (%s)` (covered by
ignorePaths: dropped, exit 0; not covered: exit 2 with the ordinary
advice); from fix round 7: `SD1 a subdirectory scan with %s outside it`
(a broken root pnpm-workspace.yaml; a broken root package-lock.json), each
with `reads a manifest under build/ for names (%s)` (staged, audit) and
`reads a manifest under build/ for names on the working tree under
--base`, `SD1n a subdirectory scan with an unread input still does not
read under node_modules`, `SD1c control: a subdirectory scan with every
input readable still skips build/`, `SC1 past the side-wide visit limit a
later input fails closed and still reads its member for names`; and
in output-text.test.ts `H34
printed, at zero, only when the run applied the ignorePaths project rule`.
CLI (`trust-base-cli.test.ts`): `H1 CLI
text`, `H1 CLI JSON`, `H1 CLI SARIF`. Changed by this rule: `ignoring the
root lockfile no longer silences a lockfile-tamper finding on it (0.16.0)`
and `a surviving pattern that drops findings reports the highest severity
it dropped` (scan.test.ts), `ignorePaths on the base no longer clears a
tamper finding in a nested project the base installs (0.16.0)`
(silent-passes.test.ts).

Mutations, each applied alone, the test files named run
(`nested-manifests.test.ts`, plus `audit-2026-10-12.test.ts`,
`scan.test.ts`, `silent-passes.test.ts` or `trust-base-cli.test.ts` after a
build where the row needs them), and reverted (2026-10-18). Every test the
design's table requires went red; the column lists everything that did.

| Mutation | Went red |
|---|---|
| Drop on an entry match before consulting reasons | H1, H1b, H1n (both), H2, H3t, H5, H6, H7, H8, H9, H10, H13, H14, H16, H16s, H17, H20, H21, H22, H28 |
| Read the reference reasons from the judged side (ignorePaths consumer) | H1, H1b, H1n (both), H2, H5, H6, H8, H9, H10, H13, H16, H16s, H17, H19, H20, H21, H22, H23, H24, H28 |
| Read the link exemption's base field from the head (link consumer) | H2, H27, `under --trust-base a workspaces glob the pull request adds does not confirm its own link` |
| Excuse by path instead of by reasons | H1b, H8 |
| Inexact-pattern reasons never excuse | H8b |
| Skip the proposal line | H1, H1b, H2, H5, H16, H16s, H23, H24, H1 CLI text, JSON, SARIF |
| No reason for `file:` targets (the rule ignores reference-target reasons) | H1, H1n (both), H19, H21, H23, H24 |
| The unread-input expansion excuses everything under the prefix | H7 |
| The reference side's unread inputs ignored | H7 |
| R1 in audit mode | H11, H25 |
| Drop tamper on a base-installed project | H3t, `ignoring the root lockfile no longer silences a lockfile-tamper finding on it (0.16.0)`, `ignorePaths on the base no longer clears a tamper finding in a nested project the base installs (0.16.0)` |
| Keep non-tamper on a base-installed project | H3, H7 control, H8b, H10 |
| Match `manifestPath` for a non-project anchor | H15 |
| Match `lockfilePath` without the record check | H15c, `a surviving pattern that drops findings reports the highest severity it dropped` |
| No requirements-include reasons | H16, H16s |
| Requirements includes from the scan prefix only | H16s |
| Field and yaml negations evaluated together | H17 |
| Count the judged lockfile's own rule-3 reason | H18 |
| Nested exemption on ignorePaths alone | H19 |
| HEAD as reference for `--staged --trust-base` | H10, H20 |
| The `--base` side as reference under `--trust-base` | H21 |
| Missing judged `projects` read as nothing kept | H14 |
| Link check keyed on the base having a lockfile there | H27 |
| `ignoreOverride` placed in `details.signal` | H28 |
| Bare local paths left out of rule 5 | H29 (both), H30 (absolute bare path) |
| An unplaceable target dropped instead of covering every manifest | H30 (all three), H31o |
| Symlinked target directories not followed | H31 (both), H31o |

The implementation-review rows above were run against
`nested-manifests.test.ts` alone. Still to be run for this round: a
reason whose source is not excused still counts (expected red: H32, H32d),
no propagation pass (H32d), seeding the fixed point empty (H32c, H32y),
an unplaceable include dropped (H33), `ignoreRuleApplied` always true
(H34 core) and the text summary read from the mode (H34 text). Also still
to be run, from the re-check: one propagation pass that returns its
partial set (the `settled = false` assignment dropped; expected red:
H32r4, which the second re-check showed exits 0 with w dropped and
x, y, z proposed under it; the three-level H32r stays green under it,
since the final check against the partial set catches one level),
link text string-normalized instead of walked (H35), include text
string-normalized instead of walked (H36), symlinked members skipped
(H37 (both), H37o, H37i, H39, H39p), the pass-through check dropped (H38,
H39b), and the unfollowable-member fallback dropped (H37o). From the
second re-check: M13, the fail-closed symlink reason keyed back on the
link's path only (expected red: ZZ1, ZZ2 (both)); M13b, the rule-5 and
include fallbacks keyed back on the written text only (expected red: ZZ5,
ZZ6); M14, the scan-side include reader back to string normalization
(expected red: ZZ3, ZZ3g). From fix round 4, pending: M13c, links nested
under a symlinked directory not followed (expected red: TB1); M15, the
covering pattern dropped from the symlinked-member reason key (expected
red: B4i; B4 itself stays green under M15, since a path the base pattern
does not cover has no base reason at all, whatever the key); M15b, the
patterns dropped from the fail-closed key (expected red: U5); M16, the
blanket spray restored for placeable links (expected red: FK1 (both),
FK1c, H38); M17, a link that reaches a file failed closed instead of
skipped (expected red: FK1 (a file symlink)). Deleting the early return
for a file or empty target alone is not a mutation that can go red: the
mapping under a file finds no manifest and no nested link, so it gives no
reason either way. From fix round 5, pending: M18, the visit limit's key
without the side's serial (expected red: RC1); M19, the loop branch skips
instead of failing closed (expected red: RC2, RC2b). From fix round 6,
pending: M22, fail-closed without the stand-in (`standIn` calls removed
from the symlinked member walk, rule 5 and the include fallback; expected
red: TMPX6, TMPX8 (both), TMPX8c, TMPX9, TMPX9r, TMPX10 (not covered by
ignorePaths); TMPX7 stays green under M22, since the per-input budget
alone lets the apps/* input place the member); M23, the visit budget
shared over every input of a side again (expected red: TMPX7p, N1; TMPX7
stays green under M23, since the stand-in alone reads the member, so
TMPX7p, which needs the member's position, is what pins the per-input
budget). From fix round 7, pending: M24, the subdirectory stand-in removed
(`readDespiteSkippedName` back to `promoted` alone; expected red: the four
SD1 staged and audit cases and the two SD1 `--base` cases, all six red on
the pre-fix code in TDD; SD1n and SD1c stay green under M24); M25, the
side-wide cap removed (the `MAX_SIDE_SYMLINKED_VISITS` check dropped;
expected red: SC1, whose r10 reason is then a followed member reason, not
`side-fan-out`; not yet shown red, since SC1 was written with the cap in
place).

## An unchecked name does not pass a pull request (0.16.0)

Design section 8 (audit B2, and the 2026-09-29 ruling F8). On a run with
`--base` or `--trust-base` (and `check --trust-base`) with online lookups
on, a candidate name an online step left unchecked makes the run exit 2,
with the report built in full: `run.couldNotRun` is `{ code:
"online-names-unchecked", message }`, `exitCode` is 2, `evaluateGate`
stays 0 or 1 (scan.ts, `settleOnlineUnchecked`).

- Only "it exists" or a 404 is a checked name. Unchecked is `budget` (the
  budget was spent before the name came up), `unreachable` (an answer the
  client already counts as unreachable: network error, timeout, a 5xx after
  the retry, a 429, any other 4xx except 404, and on PyPI a 3xx or a 2xx
  naming another project; with the HTTP status where known, carried on the
  client's error, `online/http.ts` and `online/pypi-client.ts`), or
  `online-disabled`. A tombstone, a security-holding placeholder and a
  packument with no usable version are answers, so checked; a name absent
  from a downloads response is unanswered, so unchecked.
- Every step reports its own unchecked names through one sink
  (`online/unchecked.ts`): npm unknown-package resolution, PyPI existence,
  the typosquat asymmetry step (whose budget gate is in scan.ts, listing
  the names the step would have sent), registered-squat and publish-age.
- Never counted: a name an `allow` entry clears (filtered after the steps,
  without recording a clearance, since PyPI looks a name up before asking
  `allow`), an internal name, a confirmed workspace sibling and a name from
  a private registry or index (both skipped by the steps themselves; the
  workspace exclusion stays per lockfile directory).
- A name the repository defines itself and no exemption covers is never
  sent and is always counted, with the reason `local-name` (see "A name
  the repository defines is never sent to a public registry" below).
- `"online": true` on the governing config (the trust base's under
  `--trust-base`, else the config in effect) with online turned off on the
  command line makes every candidate unchecked with `online-disabled`. The
  candidates are enumerated by the steps themselves, over copies, against a
  budget already spent, so no request is made.
- `onlineUnchecked` (`"fail"`, the default, or `"note"`) is read from the
  governing config; under `--trust-base` a head change to it is a config
  proposal (`describeConfigChange`). `"note"` keeps the diagnostic and still
  reports the count.
- JSON: `run.online.unchecked` `{ count, names: [{ name, ecosystem, step,
  reason, status? }] }`, sorted, uncapped, present whenever online is on or
  the online-disabled rule applied. Text: one line after the findings,
  counting distinct names (one name two steps left unchecked is one, shown
  with both steps' reasons), ten names at most then a count; stderr carries
  the same line with its code. `count` in the JSON stays the number of
  per-step entries.
  SARIF: `invocations[0].executionSuccessful` false with one error
  notification, merged into the single invocation beside the proposal
  notes; `run.properties.onlineUnchecked`. The Action's exit-2 text names
  the cause. Conductor reads any family gate's exit 2 as could-not-run.
- Plain and audit runs keep diagnostics only, and report the names.
- Known open: publish-age's private-origin skip keys on the head-written
  resolved URL (`online/publish-age.ts`). A foreign-host entry is a high
  `lockfile-tamper` finding, so it is not a silent route, but under
  `failOn: "critical"` that name passes with publish-age unchecked.
- Known open, the other direction: the online steps run before
  `ignorePaths` is applied, so a name declared only in a manifest whose
  findings `ignorePaths` then drops (a stray fixture nothing installs) is
  still a candidate and still counts as unchecked. A pull request whose
  only new names sit in such a fixture exits 2 when the budget is spent or
  the registry does not answer, although no answer could have changed its
  verdict. Fail-closed, so not a silent pass; awaiting a ruling (found on
  eslint's `tests/fixtures`, 2026-10-18).
- Known open: the `online-disabled` reason text says "while the base config
  requires them" on a `--base` run without `--trust-base`, where the
  governing config is the one in effect, not the base's.

Tests (`scan-pypi.test.ts`, describe `an unchecked name does not pass a
pull request (0.16.0)`): `U1 a spent budget on a pull request is exit 2
with both names and the full report`, `U2 npm names queued for
registered-squat and publish-age, budget spent: exit 2 with the steps
named`, `U3 a PyPI 404 for one name and a spent budget for the other: one
critical and one unchecked name, exit 2`, `U4 every name answered, one
404: exit 1 and nothing unchecked`, `U5 every unreachable answer is
unchecked, with its status where known` (and the client half, `U5 ...
throws carrying its status` in online-pypi.test.ts), `U6 allowed,
workspace-local and internal names are never counted`, `U7 a plain run and
an audit keep the diagnostics only`, `U8 the base sets onlineUnchecked
note: exit 0, the count still reported`, `U9 only the head sets
onlineUnchecked note: exit 2, and the config proposal names the key`, `U10
twelve unchecked names: the line lists ten and a count, the JSON all
twelve`, `U12 check with --trust-base and --online, budget spent: exit 2`,
`U13 the base config requires online and the command line turned it off:
every candidate is unchecked`, `U14 a base config with online false and
--no-online is unchanged` (and absent), `U15 a budget spent before the
asymmetry step names the queued low typosquat with that step`. CLI
(`trust-base-cli.test.ts`): `U11 SARIF with a proposal: one invocation
holding the proposal note and the error`, `U11 SARIF without a proposal:
an invocation with the error alone`, `U11 JSON: run.online.unchecked and
run.couldNotRun, exit 2`, `U10 text and stderr list ten names and a
count`. Changed by this rule (scan-online.test.ts): `a fetch failure
degrades cleanly: offline findings survive, a diagnostic is added, and a
--base run exits 2`, `a registry failure leaves unknown-package exactly as
the offline scan had it` (now exit 2 with the name listed), and the
downloads mock of the describe `scan(): --online resolves unknown-package
against the registry`, which now answers every name.

Mutations, each applied alone, `scan-pypi.test.ts` and
`scan-online.test.ts` run (and `trust-base-cli.test.ts` after a build for
the rows that need the CLI), and reverted (2026-10-18):

| Mutation | Went red |
|---|---|
| Unchecked names become medium findings instead of exit 2 | U1, U2, U3, U5, U9, U10 (core and CLI), U11 (all three), U13, U15, `a fetch failure degrades cleanly: ...`, `a registry failure leaves unknown-package exactly as the offline scan had it` |
| B2 on plain and audit runs | U7, `budget exhausted mid-ecosystem: ...`, `PyPI 5xx: no finding, ...` |
| Ignore `onlineUnchecked` | U8 |
| Read `onlineUnchecked` from the head | U9 |
| A PyPI 404 recorded as unchecked | U3, U4 |
| Only 5xx and 429 count as unreachable | U5, the same two scan-online tests |
| No allow and no internal filter on the unchecked set | U6 |
| No allow filter on the unchecked set | U6 |
| Collect only the PyPI step | U2, U5, U12, U15, the same two scan-online tests |
| Drop registered-squat's names / publish-age's / unknown-package's / the asymmetry step's | U2 and U12 / U2 / U5 and `a registry failure ...` / U15 |
| Ignore `--no-online` when the base config says online true | U13 |
| The online-disabled rule without the base requiring online | U14 (both), and five scan-online tests that run with online off on a `--base` run |
| Each notification in its own invocation | U11 SARIF with a proposal |
| Drop the proposal notes beside the error | U11 SARIF with a proposal |
| `executionSuccessful` left true | U11 SARIF with a proposal, U11 SARIF without a proposal |

U6 does not go red under the first row, which the design's table expected:
that mutation turns the counted names into findings, and U6's names are
never counted, so it is pinned by the two filter rows instead. Removing
only the internal-name filter from the unchecked set survives: every step
already skips internal names before it reports one, so that filter is a
second guard with no distinguishable behaviour. The workspace-local half of
"count allowed or workspace-local names" was not mutated on its own: the
exclusion lives in the steps' own candidate filters (`candidates.ts`,
publish-age's `workspaceLocalNames`), which the offline checks share, so a
mutation there moves offline findings too.

## A name the repository defines is never sent to a public registry (0.21.0)

Found in review: in ordinary mode `--online` sent an npm workspace
sibling's name to registry.npmjs.org whenever no read npm lockfile
confirmed the link (unknown-package resolution and registered-squat), and
sent to pypi.org a Python name that a `[tool.uv.sources]` path, editable or
workspace source names but this side could not confirm, a project name
another manifest depends on, a lockfile name recorded from an index no
trusted declaration covers, a name mapped onto an index no file declares,
and on `--trust-base` every name under an index only the head declares.
A private monorepo's package names are confidential.

- **Sending and exempting are separate decisions.** The exemptions are
  unchanged: a sibling is exempt only when a read npm lockfile confirms the
  link (`confirmWorkspaceLocalNames` in `git-source.ts`, `isWorkspaceLocal`
  in `checks/candidates.ts`), and a Python name only through a confirmed uv
  source (`applyUvSources` in `python-sources.ts`) or a trusted index
  declaration (`PythonIndexRule`). A manifest that claims a name is local
  still exempts nothing. What changed is that such a claim, and any other
  sign that the repository defines the name, stops the name from being
  SENT (`online/local-names.ts`, `npmLocalReason` and `pypiLocalReason`).
- **What counts as local**, read from the judged side: the `name` of any
  package.json the run read; the project name of any pyproject.toml; the
  `[metadata]` `name` of any listed setup.cfg and the string literal any
  listed setup.py passes as `name=` to a `setup(` call (0.22.1, see
  the setup.cfg and setup.py entries below; 0.21.0 and 0.22.0 read neither
  file); any
  name a uv path, editable or workspace source names, confirmed or not;
  any Python lockfile entry installed from a local directory or file; any
  name mapped onto a named index that is not PyPI or that no file
  declares; any name the judged side's own index declarations skip; and a
  lockfile name recorded from an index other than PyPI.
- **Withheld is unchecked, never cleared.** Every online step that would
  have sent the name (unknown-package resolution, PyPI existence, the
  typosquat asymmetry step, registered-squat, publish-age) records it
  through the one sink with the reason `local-name` and raises
  `online-local-name-not-sent` naming it (`withholdLocalName`). The
  offline findings about it are untouched: an npm unknown-package finding
  keeps its offline severity, with `details.onlineResolution`
  `local-name`. On a `--base` or `--trust-base` run the name is a
  could-not-run (exit 2) unless `onlineUnchecked` is `"note"`, and the
  could-not-run message says what does remedy it, since no budget or retry
  can. A PyPI name withheld is counted in
  `run.ecosystems.pypi.notChecked.localName`. Plain and audit runs report
  it, as for every other unchecked name.
- **A head-only claim cannot downgrade a check (round 2).** On a `--base`
  or `--trust-base` run `localNameReason` sorts a withheld name: confirmed
  by trusted data (a read npm lockfile that confirms the workspace link,
  `RepoState.workspaceLocalNames`; a Python lockfile entry resolving to a
  local directory or file; or the reference side, `CheckContext.
  localReference`, the trust base else the `--base` side, defining it by
  the same rules) it stays `local-name`; otherwise it is
  `local-name-unconfirmed`. npm registered-squat and publish-age accept the
  lockfile confirmation only. `settleOnlineUnchecked` makes any
  `local-name-unconfirmed` entry a could-not-run with code
  `online-local-name-unconfirmed` and `unconfirmedLocalMessage`, before and
  regardless of `onlineUnchecked`. Plain runs never set `localReference`,
  so every withheld name there is `local-name`.
- **What confirms, narrowly (round 3).** `npmLinkConfirmed` finds the
  manifest line's own lockfile and asks `workspaceLocalNamesByDir` for that
  directory only, as `isWorkspaceLocal` does; a lockfile-only name is never
  confirmed. publish-age withholds a name linked in the entry's own
  lockfile directory (no longer a silent skip on the union), and confirms
  it only when the reference side's `npmLinksByDir`
  (`RepoState.workspaceLocalNamesByDir` of the trusted side) already links
  it in that directory: the entry is a registry install and is never
  evidence by itself (N1).
  `pythonLockfileConfirms` needs a lockfile in the anchor's directory that
  governs it (`GOVERNED`: uv, poetry and pdm locks for `pyproject.toml`,
  `Pipfile.lock` for `Pipfile`, or the anchor is the lockfile), an entry
  whose `localTarget` stays inside the repository, and the same entry in
  the reference side's copy of that lockfile. The reference side's own
  lockfiles add no names to the reference map. `localReference` is the
  trust base whenever controls are in force (`loadRefState` on a
  `--staged` run, where `trustState` is null), else the `--base` side on a
  `--base` run, else empty.
- **What withholds, widely (round 3).** `listLocalNameManifests` in
  `git-source.ts` reads every `package.json`, `pyproject.toml`,
  `setup.cfg` and `setup.py` (`LOCAL_NAME_FILES`; the last two since 0.22.1)
  that `git ls-files --cached --others --exclude-standard` lists at the git
  root, whatever the scan prefix and `SKIP_DIR_NAMES`
  (`node_modules` excepted), into `CheckContext.localListing`. It feeds
  `localNamesOf` only: never a check, never the reference side, never a
  confirmation. Since 0.22.1 the listing is the one the scan's own working
  tree uses (`listWorkingTreeFiles`): tracked files and untracked files git
  does not ignore. Through 0.22.0 it was `--cached` alone, so a
  `package.json` or `pyproject.toml` not yet added was covered only where
  the scan itself read it, and a new `setup.py` would not have been
  covered at all. A listed path that is not in the working tree (a tracked
  file deleted there) defines nothing and is not reported.
- **setup.cfg and setup.py are read for a name, statically (0.22.1;
  audit 2026-12-08, M1).** 0.21.0 and 0.22.0 read a Python project name
  from pyproject.toml only, so a project named in setup.cfg or setup.py
  and depended on from a requirements file was still requested from
  pypi.org, with no diagnostic. The files read for local names are now
  exactly four: `package.json`, `pyproject.toml`, `setup.cfg`, `setup.py`.
  Neither new file is a dependency manifest (`install_requires` is not
  read) and Python is never run (`python-setup-files.ts`).
  `readSetupCfgName` reads the `name` of the `[metadata]` section by
  configparser's rules: `=` or `:` delimits, the key is case-insensitive
  and the section name is not, a line starting with `#` or `;` is a
  comment, and quotes and a trailing comment are part of the value. Lines
  end at `\r\n`, a lone `\r` or `\n` (Python's universal newlines; a
  CR-only file read as one line was a silent miss), and whitespace is the
  set Python's `str.strip()` removes (`PYTHON_WHITESPACE`: U+001C to
  U+001F and U+0085 included, U+FEFF not), never JavaScript's `trim()`.
  `readSetupPyName` reads a `name=` keyword at the top level of a call to
  `setup(`, `setuptools.setup(` or `core.setup(` whose value is exactly one
  plain string literal (single, double or triple quoted, `u` or `r` prefix
  allowed); comments, other strings and nested calls are skipped by a
  tokenizer, not a regular expression over the file. It is one pass over
  the tokens with a stack of open brackets, so nested `setup(` calls cost
  nothing extra, and a file of more than `MAX_PYTHON_TOKENS` (100,000)
  tokens is unread. A name read either
  way is validated and normalised exactly as a pyproject.toml project name
  is (`isValidPythonName`, `normalizePypiName`: case folded, runs of `-`,
  `_` and `.` one hyphen).
- **A name that cannot be read statically is not guessed (0.22.1).**
  Unread in setup.cfg: an `attr:` or `file:` directive, a value continued
  on an indented line, a value that is not a valid project name (a quoted
  one, one with a trailing comment, `%(...)s`), two different `[metadata]`
  names, a `[DEFAULT]` name a nameless `[metadata]` would inherit. Unread
  in setup.py: a `name=` that is a variable, a call, an f-string, bytes, a
  concatenation, adjacent literals or a parenthesised literal; a literal
  that is not a valid name; `**` arguments with no literal `name=`; calls
  that do not agree on one name; a string or call that never closes;
  brackets that do not balance; a `lambda` directly among a `setup(`
  call's arguments (its parameter list holds commas and `name=...`
  defaults that are not the call's keywords); any non-ASCII or control
  character outside a string or comment (Python normalises identifiers, so
  a fullwidth `name` is `name`); an f-string whose replacement field does
  not close inside the token (since Python 3.12 a field may hold the quote
  that opened the string, which would end this reader's token early); and
  no `name=` at all, unless a setup.cfg or pyproject.toml in the same
  directory declares the name (the `setup()` shim) or is itself reported.
  A `name` under any other setup.cfg section, and a setup.cfg with no
  `[metadata]` name, define nothing and are not reported.
- **Unread is a diagnostic, never silence and never a could-not-run
  (0.22.1; audit 2026-12-08, M1 and L8).** Every file in the listing
  that contributes no name because it is not a regular file (a symlink the
  fallback walk passes over is handed to the reader for this, so it is
  reported outside a repository as it is inside one), is over 1
  MiB, cannot be read, does not parse (package.json, pyproject.toml), or
  has an unread name as above is named with its reason in one
  `local-name-file-unread` diagnostic (ten files, then a count), which
  says the name is not withheld and points at `internalPrefixes`. When
  `git ls-files` itself fails, the same four file names are found by the
  directory walk the working tree already falls back to outside a
  repository (`walkFiles`: no `node_modules`, no `.git`, no symlinks);
  before, a failed listing returned nothing and said nothing. A directory
  that is not a repository is the ordinary case of that, the walk is the
  complete answer there, and nothing is reported.
  `local-name-listing-unread` is raised only when there is a gap: the
  directory is a repository (`git rev-parse --show-toplevel` answers) and
  its listing failed anyway, or the walk could not read a directory, which
  it names. Neither diagnostic sets `run.couldNotRun`, on any kind of
  run. The existing outcomes for a name the run could not vouch for
  (`local-name`, `local-name-unconfirmed`, exit 2) are entries in a
  per-name list, and here there is no name to enter; and the gap is the
  opposite of an unchecked name: the name is sent and checked, so no
  verdict rests on a check that did not run. What is lost is
  confidentiality, which is what the diagnostic states, by the rule in
  "Diagnostics never change the exit code" that a coverage gap owes a
  code. The precedent mirrored is `manifest-unparsed` for a file under
  `ignorePaths`, and `python-lockfile-unreadable`.
- **The reference side reads the same two files from the trusted ref
  (0.22.1).** A setup.cfg or setup.py is not a manifest of the scan, so
  `RepoState.manifests` of the reference side does not hold their names.
  When the judged listing found such a name on a `--base` or
  `--trust-base` run, `scan` appends `listSetupFileNamesAtRef` to
  `localReference.manifests`: the setup.cfg and setup.py names at the trust
  base (else the `--base` ref), read through git, under the scan prefix and
  outside `SKIP_DIR_NAMES`, which is where that side's pyproject.toml
  files are read. A symlink there is not followed, and a file that cannot
  be read or whose name is unread adds nothing. So a setup.cfg or setup.py
  name the base already defines stays `local-name`, and one only the head
  defines (a file it adds, or a name it changes) is
  `local-name-unconfirmed` and exits 2 under `"onlineUnchecked": "note"`,
  exactly as for a pyproject.toml project name. A ref that cannot be
  listed confirms nothing and raises `local-name-listing-unread`.
- **Per name, not per anchor.** One local anchor withholds a Python name
  for every anchor it has, since the request would carry the same name.
- **Cost, accepted.** A public package that shares a local name (a fixture
  package.json named after a real package, a vendored wheel) is withheld
  too and is unchecked online. No file says which of the two a name is,
  and sending on a guess costs a private name whenever the guess is wrong.
- **Not covered.** `dep-guard check <name>` has no repository side
  (`checkSingle` builds no judged side), so a name typed there is sent as
  before. A Python project whose name only running code can produce (a
  dynamic setup.py `name=`, a setup.cfg `attr:` or `file:` directive) is
  sent when a manifest depends on it; `local-name-file-unread` names the
  file, and a `pypi:` entry in `internalPrefixes` keeps the name off the
  wire. No other file is read for a name: not a `PKG-INFO`, an
  `*.egg-info` directory, a conda recipe, or a package inside a git
  submodule (one entry in the listing).

Tests (`online-local-names.test.ts`): `L1 audit: the sibling name is sent
nowhere, and is unchecked with the reason local-name`, `L2 pull request:
the sibling is not sent and the run does not pass (exit 2)`, `L3 a name
only a package.json outside any workspace defines is withheld too`, `L4
control: a sibling a read npm lockfile confirms is exempt, sent nowhere
and not counted`, `L5 a uv path source whose target this side cannot
confirm is not sent to PyPI`, `L6 a uv workspace source whose member is not
covered is not sent to PyPI`, `L7 a project name a pyproject.toml in the
repository declares is not sent from another manifest`, `L8 a lockfile
name recorded from an index no manifest declares is not sent to PyPI`, `L9
a per-name mapping onto an index no file declares is not sent to PyPI`,
`L10 an index only the head declares, --trust-base: not sent, and the run
does not pass`, `L11 control: an ordinary PyPI name is still looked up and
a 404 is still a critical`, and (describe `a head-only local claim cannot
downgrade an online check`) `R1` to `R6`, one per head-claim path (npm
package.json, pyproject name, unconfirmed uv path source, undeclared index
mapping, head-only index declaration, undeclared lockfile origin), each
exit 2 with `online-local-name-unconfirmed` under a base
`"onlineUnchecked": "note"`, and controls `C1` to `C4` (a base-defined
Python project, the same without "note", a Python lockfile directory
entry, a lockfile-confirmed npm sibling) that keep `local-name` and stay
downgradable. Changed by this rule (`scan-pypi.test.ts`):
every test that asserted such a name was looked up now asserts it was not
sent and is unchecked with `local-name`, and the exemption tests still
assert the name stays a candidate.

setup.cfg and setup.py tests (describe `a Python project name declared in
setup.cfg or setup.py`, same file): `P1 a setup.cfg [metadata] name is not
sent from a requirements file elsewhere`, `P2 a setup.py string literal
name is not sent, compared by its normalised form`, `P3 a setup.cfg
outside the scan prefix and one under a skipped directory name still
withhold`, `P4 a dynamic setup.py name is not guessed: nothing is withheld
for it, and a diagnostic names the file`, `P5 a setup.cfg attr: directive
and a setup.py with no name beside nothing are each named once`, `P6 pull
request, a setup.cfg only the head adds under the name of a requirement it
adds: exit 2 under "note"`, `P7 pull request, a setup.py only the head
adds: exit 2 under "note"`, `P8 pull request, a base setup.cfg the head
renames to a requirement it adds confirms nothing`, `P9 control: a
setup.cfg project the base already defines is withheld, and "note"
downgrades it`, `P10 control: the same for a base setup.py, and without
"note" it is the ordinary online-names-unchecked`, `P11 a tracked
package.json that is not JSON is named instead of silently contributing
nothing`, `P12 a directory that is not a repository: the name is withheld
from a directory walk, with no listing note`, `P12b a repository whose
tracked listing cannot be read says so, and still withholds what the walk
finds`, `P12c outside a repository, a directory the walk cannot read is a
gap and is named`, `P13 control: a repository with no such file raises
neither diagnostic`, `P14 an untracked, not ignored setup.py is read like
an untracked pyproject.toml: its name is withheld`, `P15 a tracked file
deleted from the working tree defines nothing there and is not reported`,
`P16 a symlinked setup.cfg is reported as not a regular file inside a
repository and outside one`. The two readers are pinned case by case in
`python-setup-files.test.ts`. An unlistable reference ref is pinned in
`online-local-names-ref-unlisted.test.ts`, which calls the real
`listSetupFileNamesAtRef` with a ref that does not exist: `U1 the reader
itself: no name is confirmed, and the note names the ref` and `U2 a
setup.cfg name the base defines too is then local-name-unconfirmed: exit 2
under "note"`. Mutation, applied
alone and reverted: `LOCAL_NAME_FILES` without `setup.cfg` and `setup.py`
(the 0.22.0 behaviour) turns every P test red except P11 and P13 (run
before P12b and P12c were added).

Mutation, applied alone and reverted: `npmLocalReason` and
`pypiLocalReason` returning null (the pre-fix behaviour) turns L1 to L3
and L5 to L10 red, every one on the name reaching a client mock. Making
the hard stop downgradable (the `unconfirmed` test in
`settleOnlineUnchecked` forced false) turns L2 and R1 to R6 red.

Round 3 tests (describe `round 3: what may confirm a local name, and what
is read to withhold one`): `F1 a head-added uv.lock in another directory,
pointing outside the repository, does not confirm a requirements line`,
`F1b a governing uv.lock directory entry only the head adds does not
confirm`, `F1 control: without the uv.lock the 404 is a critical, exit 1`,
`F2 a head-forged workspace link in another directory does not downgrade
publish-age`, `F2 control: with no local claim, publish-age looks dayjs up
and flags the fresh version`, `S1 --staged with --trust-base: a project
HEAD defines but the trust base does not confirms nothing`, `A1 a scan of
one workspace package does not send a sibling defined outside the scan
prefix`, `A2 names defined under vendor/ and build/ (directories the scan
skips) are not sent`, `A3 a name only the tracked listing defines never
confirms: exit 2 under "note"`. Changed: C3 is now a governing, in-repo,
base-recorded uv.lock entry (still `local-name`, exit 0), and C4 asserts
that a link in another directory confirms nothing (exit 2). Mutations,
each alone and reverted: any judged lockfile entry confirming turns F1 and
F1b red; the union of links turns C4 and F2 red; the reference side falling
back to HEAD on `--staged` turns S1 red; no tracked listing turns A1 to A3
red. N1 tests: `N1 a head-forged link beside a registry-resolved nested
entry does not confirm publish-age (base has no lockfile)`, `N1b the same
when the base already has the lockfile without that link`, `N1 control: a
link the trusted base already has in that directory keeps publish-age
local-name`, and `L1 the could-not-run message does not claim only the
change defines a name the base already has`. Mutation: publish-age passing
the link as confirmed again turns N1 and N1b red.

## A target under node_modules is read (0.17.0)

Audit 2026-10-27, M1 (merge-blocking), S1 and N5. Pre-existing since at
least 0.15.0, not a 0.16 regression.

- **A target an input names explicitly is read wherever it sits.** The
  package.json of the directory a `file:`, `link:` or `portal:` specifier
  (or a bare local path) resolves to, and of the resolved directory of an
  npm lockfile `"link": true` entry, followed through symlinked
  directories, is a project with its rule-5 position and promotion even
  under `node_modules` (`mark(..., named)` in `classifySide`,
  `git-source.ts`). It is read for names, and one that does not parse
  stops the scan whatever `ignorePaths` says. Before, `mark` returned for
  any path with a `node_modules` segment, so `"helper":
  "file:tools/node_modules/helper"` declaring a known-malicious name
  exited 0 in every mode while npm 11 installed that name at the root.
- **A target is matched against the listed manifests, and one that
  matches none fails closed (fix round 2).** The resolved target's
  package.json is taken exactly when it is listed, else without regard to
  case when exactly one listed package.json matches that way
  (`listedManifestFor`): npm on a case-insensitive file system (macOS)
  installs `file:tools/NODE_MODULES/helper` and `file:Build/helper` from
  `tools/node_modules/helper` and `build/helper`. A target that matches no
  listed manifest, or several that differ only in case, fails closed as an
  unplaceable target does (next bullet but one). Before, the reason went
  on a path nothing lists, nothing was read, and the case-folded spelling
  exited 0 with no note. Judgment call: a case-insensitive match always,
  not only when git's `core.ignorecase` is set, because the install that
  matters may run on another machine; and the fail-closed stand-in rather
  than could-not-run for a target that matches nothing, because a target
  missing from the listing (an untracked build output, say) is a stand-in
  read, not a reason to refuse the run.
- **Its own local specifiers are followed.** A package.json under
  `node_modules` that a target, a symlinked member or a stand-in promotes
  is read and parsed as a classification input once, and its `file:`,
  `link:`, `portal:` and bare-path dependencies are marked in turn, until
  no new one is promoted. A package.json outside `node_modules` was always
  followed this way, project or not.
- **A target that cannot be placed stands in under `node_modules` too.**
  A rule-5 target that leaves the repository (including one that comes
  back in through the checkout directory's own name) puts its reason and
  its stand-in on every listed package.json, now including those under
  `node_modules`; so does a symlinked workspace member walk that fails
  closed (a link it cannot place, a cycle, either visit limit), and a
  target that matches no listed manifest. In a repository that commits
  `node_modules`, that reads every committed `node_modules` manifest (a
  reviewer saw 12 low findings on a 95-manifest tree). The
  subdirectory read gate's stand-in (`standsInForPrefix`) still covers
  nothing under `node_modules`, as `SD1n` pins.
- **A symlinked member whose real directory is under `node_modules` is a
  member (S1).** The npm member walk's candidates are every listed
  package.json, so a member link `packages/a -> ../node_modules/evil`
  marks `node_modules/evil/package.json` on a git side (`--staged`, a
  ref) as the working tree's walk always did. The coverage test is on the
  path the package manager sees, which never contains `node_modules`.
- **What stays unread.** A committed `node_modules` package nothing names
  is not a project: not as a root, a member, an install root, its member,
  or beside a lockfile, and a workspace pattern never expands into
  `node_modules`. Its manifest is not read for names.
  OPEN LIMIT (recorded 2026-10-27, not fixed): with NO lockfile, a
  force-added `node_modules/x/package.json` with an extra dependency IS
  installed by `npm install` (verified with real npm by the independent
  review of 0.17.0), and dep-guard does not read it. With a lockfile, npm installs what the
  lockfile records, and the lockfile's entries are name-checked (below).
- **The note says what the scan did.** `workspace-link-unconfirmed` says
  `this scan read no package.json named "x" at <dir>`, not "was found":
  the old wording claimed a file in the tree was absent.
- **An added lockfile entry no manifest declares is name-checked (N5).**
  SUPERSEDED IN PART 2026-10-28: "not declared" below was decided by name
  against any manifest line of any protocol, including ignored strays, and
  two bypasses passed through it (B1, B2 in the 2026-10-28 section at the
  end of this file, which states the rule as it now stands; the function
  is now `lockEntryNames`). As written for 0.17.0:
  `undeclaredLockEntryNames` (`checks/candidates.ts`) adds every ADDED npm
  or pnpm lock entry change that is not declared, not an accepted
  transitive alias, and installs from a registry (no resolved URL, or one
  whose `resolutionKindOf` is `registry`) to the npm name candidates as an
  added registry dependency named by the lockfile key and anchored on the
  lockfile. The only entry skipped by its version text is a pnpm one with
  no tarball whose version starts `file:`, `link:`, `portal:` or
  `workspace:` (a local directory). Fix round B1, merge-blocking: the
  first version skipped every version containing `:`, for npm too, and
  npm records a dependency asked for by tarball URL with the URL as its
  `version` and installs it (`npm ci --ignore-scripts` installed
  `crossenv` that way while the scan exited 0 in every mode); a pnpm key
  with a URL version and a registry tarball had the same hole. existence
  and typosquat judge every such name. The online registered-squat step
  judges it too, except a name from a lockfile that is wholly new in this
  change (`DependencyDelta.whollyNewLockfiles`, per lockfile, the
  `isWhollyNewLockfile` test) or from any lockfile on a run with no
  comparison base (`NewName.freshLockfile`): a fresh lockfile adds
  hundreds of transitive names and would spend the online budget a
  pull-request run then refuses on. Fix round 1: the first version skipped
  every lockfile-only name, so a fresh two-download name reached only
  through a lockfile edge exited 0 under `--online --base --trust-base`
  while the same name declared in the manifest exited 1. An entry npm
  marks `inBundle` ships inside its parent's tarball; an unknown one is
  still a high unknown-package finding, worded as bundled rather than
  "may be hallucinated" (`LockEntry.inBundle`, `DepChange.bundled`,
  `checks/existence.ts`). Offline, a transitive name published after the
  corpus was built is an unknown-package high, as a declared one always
  was. A changed entry is not re-checked, as a changed manifest
  dependency is not (narrowed 2026-11-01, MB1: only a same-path entry
  whose base installed the key's own package from a registry; see
  "Lockfile names are new by path"). On the
  public bench with the 0.16.1 shipped corpus this added five low
  typosquat findings (vitejs/vite: `@yuku-codegen/binding-linux-arm-gnu`,
  `@yuku-parser/binding-linux-arm-gnu`, `markdown-title`, `millify`;
  sveltejs/kit: `semiver`) and no unknown-package finding; with the
  fifty-three-name fixture corpus the bench baseline moved by about a
  thousand unknown-package findings per large repository, which is that
  corpus's size, not the rule (F14).

Tests (`audit-2026-10-27.test.ts`, each in plain, `--base`, `--base
--trust-base`, `--staged` and `--staged --trust-base` unless named):
`M1 file:tools/node_modules/helper, the lockfile records no entry for the
name`, `M1b the same with the lockfile npm 11 writes, and no false "was
found" note`, `M1 pnpm link:tools/node_modules/helper`, `M1
portal:tools/node_modules/helper`, `M1 file: through a symlinked directory
into tools/node_modules/helper`, `M1 file:node_modules/helper at the root`,
`M1 an npm lockfile link entry alone names the target`, `M1n a link entry
whose target was not read says the scan read none there` (base, staged),
`M1 a chain of file: targets under node_modules is followed to its end`,
`M1 an unplaceable target stands in for a manifest under node_modules
too`, `M1p an explicitly named target under node_modules that does not
parse stops the scan` (audit, base, staged), control `M1c a committed
node_modules manifest no reference names is still not read`; `S1 packages/a
-> ../node_modules/evil`, `S1 packages/b -> ../tools/node_modules/evil`,
`S1 an unplaceable member link stands in for a manifest under node_modules
too` (the four delta modes); `N5 a new node_modules/lodahs registry entry in
package-lock.json`, `N5 a nested node_modules/x/node_modules/lodahs entry
with no resolved field`, `N5 a new lodahs entry in pnpm-lock.yaml`,
controls `N5c a same-path bump of a registry entry of its key, and a git
or file entry, are not name-checked` (retitled 2026-11-01, MB1; it was
"an entry that is not a new registry name is not name-checked"), `N5c a
pnpm directory dependency entry is not
name-checked`, `N5a an accepted transitive alias is judged by its target,
not its key`, `N5 a declared entry is still anchored on its manifest,
once`, `N5d a declared name the base already had is not re-checked when
its lock entry first appears`, `N5 codes stay quiet for an unchanged
lockfile`. Fix round (all five modes unless named): `N5u an npm entry
whose version is a registry tarball URL is name-checked`, `N5u a pnpm
entry whose version is a registry tarball URL is name-checked`, `N5b an
unknown bundled entry is reported as bundled, not as possibly
hallucinated` (base, staged), `M1f a target spelled %s in another case is
read at its listed path` (`file:tools/NODE_MODULES/helper`,
`file:Build/helper`), `M1f a case-folded target is placed, not stood in
for` (loadStates), `M1f a target that names no listed manifest fails
closed`, `S1 a fan-out past the visit limit stands in for a manifest under
node_modules` (staged). In scan-online.test.ts: `N5o a name only a wholly
new lockfile records is not sent to registered-squat`, `N5o a lockfile-only
name on an audit run, with no comparison base, is not sent to
registered-squat`, `N5o a name a change adds to an existing lockfile is
sent to registered-squat (trust base %s)` (false, true). Changed by this rule
(scan.test.ts): `a flagged dependency in an audited repo is a low, and does
not fail the run` now uses a transitive name the fixture corpus knows.

Mutations, each applied alone, the cited file run, and reverted
(2026-10-27):

| Mutation | Went red |
|---|---|
| `mark` skips every `node_modules` path again, named or not | M1, M1b, M1 link:, M1 portal:, M1 through a symlinked directory, M1 at the root, M1 link entry alone, M1 chain, M1p, S1 packages/a, S1 packages/b |
| A rule-5 target is marked unnamed | the same nine M1 tests |
| The rule-5 fail-closed branch stands in on `packageJsons` only | M1 unplaceable |
| No follow-up of local specifiers under `node_modules` | M1 chain |
| The npm member walk's candidates exclude `node_modules` | all three S1 tests |
| A symlinked member is marked unnamed | S1 packages/a, S1 packages/b |
| The member walk's fail-closed stand-in is unnamed | S1 unplaceable |
| The old "was found" wording | M1n |
| `undeclaredLockEntryNames` returns nothing | the three N5 positive tests |
| The non-registry resolution filter is dropped | N5c not a new registry name |
| The pnpm local-version filter is dropped | N5c pnpm directory |
| Declared entries are not skipped | N5d |
| Accepted transitive aliases are not skipped | N5a |
| Fix round: any version containing `:` is skipped, npm and pnpm (the shipped bug) | both N5u tests |
| Fix round: a version containing `:` is skipped for pnpm only (the narrower split) | N5u pnpm |
| Fix round: registered-squat skips every lockfile-only name (the first rule) | both N5o existing-lockfile tests |
| Fix round: registered-squat never skips a lockfile-only name | N5o wholly new, N5o audit |
| Fix round: no-comparison-base half of `freshLockfile` dropped | N5o audit |
| Fix round: no case-insensitive match (exact only) | M1f placed, not stood in for |
| Fix round: the fan-out branch's stand-in is unnamed (the earlier survivor) | S1 fan-out |
| Fix round: bundled wording dropped | N5b |

Still not mutated on its own: the `resolvedUrl === undefined` half of the
pnpm local-version filter (pinned 2026-10-28 by `N-b`, see below), and the
case-fold ambiguity rule (two listed manifests that
differ only in case, which a case-insensitive checkout cannot hold). The
case-insensitive match alone does not change a verdict: without it the
fail-closed stand-in still reads the manifest, so only the reason and the
parse fatality (position) differ, which is what the placed test pins.

## Lockfile names: nothing exempts an entry, and which name it installs (2026-10-28)

Audit 2026-10-28, B1 and B2 (merge-blocking), N-a to N-d. Both blockers
were pre-existing in 0.16.1 and made the 0.17.0 N5 claim above false: a
known-malicious package that real `npm ci --ignore-scripts` (npm 10.9.8)
installed scanned clean with exit 0, through conductor 0.15.0 in
`--trust-base` mode too.

- **No manifest line exempts a lockfile entry (B1, review R1, R2, N-2).**
  `lockEntryNames` (`checks/candidates.ts`) turns every ADDED npm or pnpm
  lock entry change that installs from a registry (and is not an accepted
  transitive alias, a non-registry resolution, or a pnpm directory
  version without a tarball) into a name candidate, whatever any manifest
  declares, anchored on the LOCKFILE. Which names are new is decided by
  install location, not by name: see "Lockfile names are new by path"
  below (2026-11-01, MB1), which corrects the rule this bullet stated
  until then (a changed entry's key was never checked, because "npm
  installed it there on the comparison side already"; false for an entry
  at a new path and for an alias). A lockfile name is never dropped
  as workspace-local in `npmNames`: a workspace package is a `link` entry,
  which never reaches the entry list. History: 0.17.0 skipped any entry
  some manifest line of any protocol named (B1); a fix that exempted only
  registry lines in kept manifests or projects still missed three shapes
  found by review (R1: an ignored stray on the base made a project by one
  `file:` line; R2: a `file:` line switched to a registry spec of the
  same name; N-2: a base line in a stray npm never installed from), each
  installing crossenv with real `npm ci` at exit 0. The exemption only
  ever avoided a duplicate report, so it is gone and the duplicate is
  handled in output.
- **One package, one rule, one lockfile: one finding.**
  `mergeLockfileNameFindings` (`scan.ts`, called from `applyPathFilters`)
  drops a lockfile-anchored typosquat, unknown-package or
  registered-squat finding when a manifest finding of the same rule and
  package survives ignorePaths and that manifest's lockfile
  (`DepChange.lockfilePath`) is the lockfile anchoring it; the manifest
  finding then carries the lockfile as `lockfilePath`, its second anchor
  (not part of a fingerprint). It runs after the ignorePaths decision, so
  a manifest finding the filter dropped (an ignored stray, an ignored
  project's standing choice, any ignored path on an audit) leaves the
  lockfile finding standing; and after the baseline, so a baselined
  manifest finding never takes a new lockfile install with it (re-review
  RB1, test `RB1 a baselined manifest finding does not swallow a new
  lockfile install`; mutation "baseline applied after the merge" killed by
  it). The merged finding carries the lockfile finding's own fingerprint
  as `details.lockfileFingerprint`; each is suppressed only by its own
  baseline entry, so baselining a declared name takes both (trust-base
  test `with no flag a head-side baseline entry still suppresses, exactly
  as before` now baselines both and counts two suppressed). Behaviour
  change: the lock entries an
  ignored project installs are judged on their own (nested-manifests H3,
  H10, H11 now expect a finding anchored on package-lock.json).
- **A line nothing judged before is judged as new (review R1, R2).**
  `computeDelta` (`delta.ts`) gives `kind: 'added'` to a manifest line
  whose protocol moves into registry or alias from any other
  (`newlyRegistryLine`), and to every line of a manifest that is a
  project on the judged side and was read but not a project on the
  comparison side (`madeProjectNow`); such a line is not skipped as
  unchanged either. Every manifest-side check (names, confusion,
  hygiene) then judges it as the new install it is.
- **An npm entry's `name` field is name-checked (B2).** With no
  `resolved`, npm installs the package the entry's `name` field names at
  its version. `LockEntry.nameField` carries the field verbatim, vouched
  or not; it is never identity (`packageName` stays the key or the
  declaring manifest's registry name). `installedNames` and
  `lockEntryNames` check the field in addition to the key, instead of it
  only when an `npm:<field>@` alias edge (`aliasTargets`) or a manifest
  alias line under the key (the entry's `packageName` is then the field)
  asks for it; unless the comparison side's entry at the same install
  location installed that same name from a registry (2026-11-01, and its
  review B2; until then the field was skipped when the one counterpart
  `pickCounterpart` chose by name, or any surviving candidate when that
  pick was ambiguous, carried the same field, from any source).
  `resolutionIdentity` (`delta.ts`) includes the field, so an entry whose
  only change is its name field is changed, not unchanged.
  `unvouchedNameFinding` (`checks/tamper.ts`) raises a medium
  lockfile-tamper `name-field-unvouched:<name>` for an npm entry with no
  usable `resolved` (absent, empty, which npm treats as absent (review
  N-1), or unparseable), not `inBundle`, whose field differs from its key
  and its packageName, with no alias edge asking for it and no earlier
  candidate carrying it. pnpm entries carry no such field
  (`lockfiles/pnpm.ts` never sets it). The review checked real pnpm: an
  added `supports-color@9.4.0` entry with `name: crossenv` made pnpm fetch
  supports-color (the name comes from the key, so no name-check hole), at
  the entry's `version` field rather than the key's version, a version
  substitution this scan does not report (review N-3, pnpm 10).
- **The diagnostics say what happens.** `npm-lockfile-unverifiable-name`
  says the unvouched name is name-checked, not "ignored";
  `workspace-link-unconfirmed` says the name is not treated as a
  workspace package, not that it "is name-checked like any registry
  dependency" (false for a `file:` line of it, N-a). Text output names a
  lockfile anchor once (N-d).
- **A published same-scope look-alike is not a typosquat (N-c).**
  `matchName` (`checks/typosquat.ts`) passes over a resemblance match
  whose target shares the candidate's npm scope when the corpus knows the
  candidate: only the scope's owner can publish under a scope. An
  unpublished same-scope name still matches (and is unknown-package
  besides). Each rule is tried in turn, so a skipped sibling can still
  match an unscoped target through a later rule. Other resemblance lows on
  real packages (`flru`, `markdown-title`, `millify` on vitest) are a known
  false-positive class with no principled rule (docs/ecosystem-coverage.md).

Tests added by the review round (`audit-2026-10-28.test.ts`): `R a manifest
line and its lock entry give one finding per rule, listing both anchors`
(delta), `R1 an ignored stray this change makes a project has its old
lines judged` (delta), `R2 a line whose protocol moves from file: to
registry is judged as added` (all five), `R2 a line whose protocol moves
from workspace: to registry is judged as added (pnpm)` (all five), `R-N2 a
base line in a stray npm does not install from does not exempt a new
install` (delta), `R a base line in an ignored project does not exempt a
new lock entry` (delta), `R-N1 an empty resolved is no resolved for
name-field-unvouched` (delta). Changed by this rule
(`audit-2026-10-27.test.ts`): `N5d a declared name the base already had is
checked when its lock entry first appears` (was "not re-checked"); in
nested-manifests.test.ts H3, H10 (staged against HEAD) and H11 now expect
the lock entry's finding anchored on package-lock.json.

Tests (`audit-2026-10-28.test.ts`, modes named): `B1 a file: declaration
beside a nested registry entry of the same name (npm)` (all five), `B1 a
link: declaration beside a registry entry of the same name (pnpm)` (all
five), `B1 a declaration in a manifest ignorePaths covers does not exempt
the lock entry` (all five), `B1 an ignored declaration already on the base
does not exempt the lock entry` (all five), `B1 an npm workspace member
does not exempt a registry entry of the same name` (the four delta modes),
`B1 a registry-looking line for an npm workspace package does not exempt a
registry entry` (delta), `B1 an alias declaration does not exempt a nested
entry that installs the key name` (delta), control `B1 a nested entry of a
name a kept registry declaration judges is not checked twice` (delta);
`N-b a "file:" version carrying a registry tarball is name-checked` (all
five); `B2 an added entry with a name field, an alias edge and no
resolved` (all five), `B2 a name field with no alias edge is checked, and
is lockfile tampering` (all five), `B2 a changed entry whose name field now
names another package` (delta), `B2 an entry whose only change is its name
field` (delta), controls `B2 a resolved URL naming another package is
blocked, declared or not` (delta), `B2 a declared alias entry is judged by
its target at the manifest, once` (delta). The titles that say "does not
exempt" date from the narrower rule; each now pins that the entry is
checked. In
check-typosquat.test.ts: `a published name under the same scope as its
look-alike is not reported`. In cli output-text.test.ts: `names a lockfile
anchor once, and a manifest anchor with its lockfile`.

Mutations, each applied alone, the cited file run, and reverted
(2026-10-28):

| Mutation | Went red |
|---|---|
| A declared entry is exempt again (the 0.17.0 skip) | six B1 tests, R one finding per rule, R1, R-N2, R base line in an ignored project, N5d |
| The merge never drops a lockfile finding | R one finding per rule, R1, R2 (both), B1 not checked twice, B2 declared alias, N5 declared entry anchored once, H1 |
| The merge runs before ignorePaths | B1 ignorePaths covers, B1 ignored already on the base, H3, H10, H11 |
| A changed entry's key is checked too | N5c, the three scan-online cacheHits tests |
| A protocol move into registry is not an added line | R2 file:, R2 workspace: |
| A promoted manifest's lines are not added lines | R1 |
| `npmNames` drops lockfile names as workspace-local again | B1 workspace member, B1 registry-looking line |
| Lockfile names anchored on the declaring manifest | six B1 tests, R one finding per rule, R1, R-N2, R ignored project, H3, H10, H11 |
| The name field is never checked | B2 alias edge, no alias edge, changed, name-field-only, declared alias |
| An alias edge does not make the key a folder name | B2 alias edge |
| An alias line (packageName) does not make the key a folder name | B2 declared alias |
| A changed entry's name field is never checked | B2 changed, B2 name-field-only |
| The name field is left out of resolution identity | B2 name-field-only |
| `name-field-unvouched` never reported | B2 no alias edge |
| `name-field-unvouched` ignores the alias edge | B2 alias edge |
| An empty `resolved` counts as present | R-N1 |
| The pnpm local-version skip ignores the tarball (N-b) | N-b |
| The same-scope typosquat skip never applies | same-scope look-alike |
| Text output prints both paths whatever they are | lockfile anchor once |

The name-field, alias-edge, resolution-identity, unvouched-finding, N-b,
same-scope and text-output rows were measured before the review round
on code those rows' targets did not change in it; the others were
measured on the final code.

Against real npm (2026-10-28, npm 10.9.8, the audit's own fixtures): on
`h4` (a `file:` line named crossenv, crossenv nested under ms) and `h5b`
(`node_modules/supports-color` with `"name": "crossenv"` and no
`resolved`), `npm ci --ignore-scripts` installed crossenv 0.0.2-security
at `node_modules/ms/node_modules/crossenv` and at
`node_modules/supports-color`; with `--base main --trust-base main`
0.17.0 exited 0 on both and this rule exits 1 with a critical crossenv
typosquat anchored on package-lock.json. `h1` (ignored stray, added) and
`h3` (ignored stray, on the base) move the same way. On the review's
fixtures, `npm ci --ignore-scripts` installed crossenv 0.0.2-security at
`node_modules/crossenv` on `ra` (R1) and `ph` (R2); this rule exits 1 on
both with a critical crossenv typosquat, listed as `docs/example/package.json,
package-lock.json` on `ra` and `package.json, package-lock.json` on `ph`;
`sh` (N-2) exits 1 anchored on package-lock.json, and `rr2` (N-1) gives
the medium `name-field-unvouched:is-number`.

## Lockfile names are new by path (2026-11-01)

Audit 2026-11-01, MB1 (merge-blocking, pre-existing in 0.17.0 and
0.18.0). The 2026-10-28 rule above said a changed entry's key is not
re-checked because npm "installed it there on the comparison side
already". That was false twice: entries were paired by installed name
across every `node_modules` depth, so an entry at a brand-new path was
"changed" whenever the name sat at any other path; and the earlier entry
need not have installed the key's package at all, since an npm alias
installs its name field's package under the key. With an alias in the
base (`node_modules/crossenv` with `"name": "cross-env"`), a lockfile-only
head adding `node_modules/which/node_modules/crossenv` from the registry
scanned clean, exit 0, through conductor 0.16.0 in `--trust-base` mode,
while `npm ci --ignore-scripts` installed the security holding package
there.

- **Every npm lock entry keeps its packages-map path.**
  `entryFromPackageValue` (`lockfiles/npm.ts:174`) sets
  `LockEntry.lockPath` to the packages-map key. It is never identity and
  is not part of `resolutionIdentity`, so an entry that only moved is
  still unchanged. pnpm entries carry none: a pnpm key is the registry
  name, and an alias lives in the dependent's own block.
- **The name checks pair by path.** `diffLockEntries` (`delta.ts:769`,
  `delta.ts:815`, `entriesByPath` at `delta.ts:874`) sets
  `LockEntryChange.atPathBefore` to the comparison side's entry at the
  same path, or null when that path is new. `kind`, `before` and
  `beforeCandidates` still pair by name: they feed the tamper comparisons,
  which ask what the name resolved to before (so `host-changed` still fires
  for a new registry entry beside a base git or `file:` entry of the name).
  The install-script comparison pairs by path where the path existed: see
  "Install scripts are not only a flag" below.
- **A bundled entry is its own resolution.** `resolutionIdentity`
  (`delta.ts:541`) includes `inBundle`, so an unresolved entry fetched by
  name is not dropped as unchanged against a bundled entry of the same
  version at another path (review of this fix, B1, fixture ib3: it was
  dropped before any check ran, `--online` included).
- **A name is new unless the same install location installed it from a
  registry.** `lockEntryNames` (`checks/candidates.ts:357` to `:361`)
  asks `installedFromRegistry` (`checks/candidates.ts:285`) of every entry
  from `earlierAtSameInstall` (`checks/candidates.ts:260`; for npm the
  entry at the same path, for pnpm the earlier candidates under the key).
  An earlier entry installed a name from a registry when its name field,
  or its key when it has none, is that name; it is not bundled; and it has
  either no resolved URL (not a pnpm `file:`/`link:`/`portal:`/`workspace:`
  version) or a registry-kind URL whose tarball path names exactly that
  name. The key is checked unless an earlier entry installed the key that
  way; the name field is checked unless an earlier entry installed the
  field that way. One test serves both rules (review B2, fixture fl: a git
  entry carrying the same field had exempted the field once it moved to a
  registry tarball, where 0.18.0 reported a high unknown-package). So: a
  new path is added for the name checks whatever other paths carry the
  name; a same-path bump of a registry entry of the key is not re-checked;
  a same-path entry whose base was an alias, bundled (review B1, fixture
  ib2), a name field with no resolved, a tarball of another package, or a
  git, file or directory source has its key checked. Accepted transitive
  aliases are unchanged. For the alias-edge or alias-line folder-name rule, see
  "When a lock entry's key is a folder name" below.
- **Online cost.** A name at a new path goes to registered-squat like any
  added name (publish-age already looked up every added or changed
  entry). Measured with `--online`, published 0.18.0 against this rule,
  same trees: nestjs/nest 95dd6b0 `--base HEAD~29` (npm) needs 63 lookups
  where it needed 62, findings unchanged (33 online, 0 offline);
  vitest-dev/vitest a57b4d8 `--base HEAD~30` (pnpm) 53 and 53, 0 findings.
  The extra lookups are one per name new at its path in the change, not
  one per bump. Two kinds of bump do count as new: a bump that npm
  re-hoists to a different path, and every bump on a registry whose
  tarball URLs `registryTarballPackageName` cannot parse (GitHub Packages
  download URLs, percent-encoded scopes), whose earlier entry therefore
  never proves the key. Both are stricter, never looser; the second can
  also raise unknown-package on a bump of a name the corpus does not
  know, a false-positive class recorded as a follow-up (review N-b).

Tests (`audit-2026-11-01.test.ts`, modes named): `MB1 t1 a nested
registry entry beside a transitive alias of the same key is name-checked`
(all five), `MB1 a registry entry at a new path is name-checked even when
another path installs the same package` (delta), `MB1 a1 dropping a
declared alias and adding a nested registry entry of its key is
name-checked` (delta), `MB1 a same-path entry whose base installed an
alias target is name-checked by its key` (delta), `MB1 a same-path entry
whose base had a name field and no resolved is name-checked by its key`
(delta), `MB1 a same-path entry whose base tarball named another package
is name-checked by its key` (delta), `MB1 a same-path entry that moves
from git to the registry is name-checked by its key` (delta); from the
review of the fix, `MB1 ib2 a same-path entry whose base was bundled is
name-checked by its key` (delta), `MB1 ib3 an unresolved entry at a new
path beside a bundled one of the same version is name-checked` (delta),
`MB1 fl a same-path name field the base installed from git is
name-checked when it moves to the registry` (delta); controls
`MB1 a2 a kept alias declaration still raises tarball identity on a nested
entry of its key` (delta), `MB1 g1 git a base entry from another origin
still raises host-changed beside the name check` and `MB1 f1 file: tarball
a base entry from another origin still raises host-changed beside the name
check` (delta), `MB1 a same-path bump of a registry entry of the key is
not name-checked again` (delta). In scan-online.test.ts: `cold cache: a
name at a new nested path goes to registered-squat as well as
publish-age`. Retitled in audit-2026-10-27.test.ts: `N5c a same-path bump
of a registry entry of its key, and a git or file entry, are not
name-checked` (same assertions; it pinned the old exemption only in the
sense that it never had a new-path case). The three scan-online
`cacheHits` tests bump entries at their own paths and keep their counts.

Mutations, each applied alone to the targeted files
(audit-2026-11-01, -10-27, -10-28, scan-online) and reverted:

| Mutation | Went red |
|---|---|
| No `atPathBefore` (pair by name, the narrowed exemption kept) | MB1 new path beside the same package, the scan-online new nested path test |
| Any earlier entry at the same path exempts the key (path pairing kept) | MB1 same-path alias target, name field and no resolved, ib2 bundled, tarball of another package, git to registry |
| Both: the 0.18.0 key rule | the nine MB1 positive tests other than fl, including t1, a1, ib2 and ib3, g1 and f1 (their name check), the scan-online new nested path test |
| `installedFromRegistry` ignores the tarball name | MB1 same-path tarball of another package |
| `installedFromRegistry` ignores the name field when asked about the key | MB1 same-path name field and no resolved |
| `installedFromRegistry` counts a bundled entry as a registry install | MB1 ib2 |
| `inBundle` left out of `resolutionIdentity` | MB1 ib3 |
| The field is exempt when the same-path entry merely carried it | MB1 fl |

t1 and a1 go red only when both halves are undone: each half closes them
on its own (path pairing makes the nested entry new; the narrowed
exemption refuses an alias as the earlier entry). The table was re-measured
after the review fixes, with the ib2, ib3 and fl tests present.

Against real npm (2026-11-01, npm 10.9.9, the audit's own x1 and x2
fixtures, shipped 0.18.0 corpus): `npm ci --ignore-scripts` installs the
crossenv security holding package at
`node_modules/which/node_modules/crossenv` on `t1` and at
`node_modules/ms/node_modules/crossenv` on `a1`; this rule exits 1 on both
(`--base` and `--trust-base` the base branch) with a critical crossenv
typosquat on package-lock.json. Controls: `a2` adds that typosquat beside
its critical tarball-identity finding, `g1` and `f1` beside their critical
host-changed finding; all exit 1. On the review's fixtures, `npm ci
--ignore-scripts` installs the holding package at
`node_modules/which/node_modules/crossenv` on `ib2` and at
`node_modules/crossenv` on `ib3`; each now exits 1 with a critical crossenv
typosquat on package-lock.json (each exited 0 on the first version of this
fix). `fl` again reports the high unknown-package for
`corp-internal-utils-xyz` beside its two critical lockfile-tamper findings.

## When a lock entry's key is a folder name (2026-11-04)

The name checks judge an entry's key unless the key is only a folder name for
a package the entry installs under another name. Neither an alias edge nor an
alias line decides that alone.

- **The key is a folder name only when the field is what installs.**
  `lockEntryNames` (`checks/candidates.ts:350` to `:355`) requires an edge or a
  line naming the field, and that nothing the entry states about its location
  disagrees with the field (`LockEntry.lookupName`, `LockEntry.unreadLocation`).
  Anything else keeps the key on the list. A registry whose tarball paths this
  tool cannot read keeps the key on the list too, so a genuine alias there has
  its key checked as well: a possible false positive, never a pass.
- **Pinned by** `an added entry whose tarball names the key has the key
  checked, whatever edge and field it carries`, `the same holds for a nested
  entry`, `a base alias retargeted at the same path, field kept, has the key
  checked` and `a key the corpus does not know is an unknown package, not
  skipped`, with the controls `control: a genuine transitive alias, the tarball
  naming the field, leaves the key alone` and `control: a manifest alias line,
  the tarball naming the field, leaves the key alone`, all in
  `packages/core/tests/audit-2026-11-04.test.ts`.

## An entry's location has to be readable (2026-11-04)

The location checks read a `resolved` that parses as a URL and a plain version.
A `git+ssh` value npm-package-arg treats as scp-style is read by that test, not
as a URL: `user@host:path` with no `@` or `:` in the path becomes the same address
with a slash, so the checks read the host git would connect to
(`readableResolved`, `lockfiles/npm.ts:109`), provided the rewritten URL parses to
that host. Any other scp-style value counts as unread. Two spellings of one address
compare equal, and a slash and a colon path can differ over ssh, so a change
between them on an unpinned entry is not reported.
`unreadLocationFields` (`lockfiles/npm.ts:131`) names what they cannot read: a
`_resolved` field and a truthy `resolved` that is not a URL or a link entry's
string path on any non-root entry, and, on a `node_modules` entry with no
`resolved`, a `version` that is not plain semver. The rule fails closed and does
not depend on what npm does with any of these. A `link: true` flag excuses only
a string `resolved`; what npm does with a flagged entry's path is inferred, not
measured. The compared value holds the fields and whether a `resolved` sits
beside them as well as the values.

- **It is `lockfile-tamper`, critical** (`tamperCheck` in `checks/tamper.ts`,
  signal `lockfile-location-shape`). The finding names the fields, never their values.
  The signal carries the path and a short hash of the values, so a baseline
  accepts those values and not later ones.
- **It compares as the `scripts` key does.** `lockfileShapeFacts` (`delta.ts:828`)
  reports an entry new at its path or with changed values, over the raw
  packages-map paths, so an entry the entry diff would drop as unchanged is still
  read. A shape already present on the comparison side (the base ref, or HEAD on a
  staged run) is quiet in delta modes and stated in audit mode.
- **Such an entry never clears a name.** `LockEntry.unreadLocation` keeps the key
  on the list (`checks/candidates.ts:350`) and stops an earlier entry counting as
  a registry install (`checks/candidates.ts:286`).
- **Real-repo measurement.** Offline, over the head lockfiles of the 16 public
  repositories below: 52 npm lockfiles with a `packages` map, 34,646 non-root
  entries of which 47 workspace directories, 47 links, 521 bundled and 1,188 under
  `node_modules` with no `resolved`. None hits any of the three conditions. Head
  checkouts only; history was not walked.
- **Pinned by** the `describe` block `an entry that states its location in a form
  the tool cannot judge is lockfile tampering` in
  `packages/core/tests/audit-2026-11-04.test.ts`.

## Install scripts are not only a flag (2026-11-04)

The rule does not rely on `hasInstallScript` alone. `shrinkwrap.js`'s
`pkgMetaKeys` in npm 10.9.9's arborist does not list `scripts`, so npm never
writes that key. npm 11 was not read.

- **A `scripts` key on a non-root packages entry is `lockfile-tamper`,
  critical.** The parser records it for every key but the root, before any entry
  is skipped, so a workspace directory or a link entry counts
  (`lockfiles/npm.ts:327`). That workspace and link entries are honoured is
  inferred from the code, not run; flagging them costs nothing, since npm writes
  the key on no entry. `lockfileShapeFacts` (`delta.ts:828`) compares by
  packages-map path, new at its path or a changed value, and is deliberately not
  part of `resolutionIdentity`: that pairs by name, so a key copied from another
  path would still read as unchanged. The finding is raised by `tamperCheck`
  (`checks/tamper.ts`), outside the primary-format gate, because `allow` does
  not cover `lockfile-tamper` and a command in the lockfile is not a fact about a
  package. Its signal carries the path, so two copies are two findings, and a
  short hash of the value, so a baseline accepts that value and not a later one.
  The command text is never printed.
- **A `packages` map beside a version that is not 2 or more is `lockfile-tamper`,
  high** (signal `lockfile-version-mismatch`, raised by `tamperCheck` in
  `checks/tamper.ts` from `ParsedLockfile.packagesVersionMismatch`, which
  `parseNpmLockfile` in `lockfiles/npm.ts` sets). A number below 2,
  `null`, no field and any value that is neither a number nor a string of digits
  all qualify, whatever npm would make of it. A string of digits reads as its
  number. Audit mode states it; on a delta it is raised only when the comparison
  side (the base ref, or HEAD on a staged run) was not already in that state.
  One finding per file: it says the flags are no account of what runs, in place
  of one finding per entry.
- **The flag is read as npm reads it, by truthiness (2026-11-08).**
  `installFlagSet` in `lockfiles/npm.ts` sets `LockEntry.hasInstallScript` for
  any truthy value, so `"true"`, `"false"`, `1` and `"yes"` are judged by the
  install-script rule as `true` is, on both sides of a comparison. A falsy value
  that is not a boolean (`0`, `null`, `""`) runs nothing in npm and is not read
  as set. npm writes only `true` or no field, so every present value that is not
  a boolean, truthy or falsy, is also `lockfile-tamper`, critical (signal
  `lockfile-install-flag-shape`, raised by `tamperCheck` in `checks/tamper.ts`
  from `ParsedLockfile.installFlagShapes`). It compares as the `scripts` key
  does (`lockfileShapeFacts`), and its signal carries the path and a short hash
  of the value; `allow` does not clear it. Census at the 16 real heads: 52 npm
  lockfiles, 34,646 non-root entries, 176 flags, all `true`, 0 values that are
  not a boolean (audit census, re-run on the same clones for this change).
  Pinned by the `describe` block `an install-script flag that is not a boolean
  is read as set, and is lockfile tampering` in
  `packages/core/tests/audit-2026-11-08.test.ts`.
- **The flag comparison pairs by path where the path existed.**
  `flagComparisonEntries` (`checks/install-script.ts:157`) compares with the entry
  at the same path and no other, so a flagged copy elsewhere does not count.
  `installsSamePackage` (`checks/install-script.ts:142`) compares what each entry
  installs, `installedPackage` (`checks/install-script.ts:134`): the tarball's name
  where the URL has one, otherwise the name field or the key.
- **A new path still pairs by name, on purpose.** A new nested copy of a package
  that already ran scripts in the tree stays silent, as a bump of one does. This
  is narrower than a pure path pairing, and the difference is measured: over 80
  real commits that touch a lockfile (16 public repositories, 116 changed npm
  lockfiles, 93,786 head entries read), a pure path pairing would have added 2
  findings on one commit, and this rule adds none. The residual is that such a
  copy at a new version is judged no harder than a bump of that package. The
  manifest walk's `acquiredInstallScript` still pairs by the manifest's selected
  entries; the lockfile walk covers what it would miss.
- **Real-repo measurement.** Offline, shipped corpus, `--base` and `--trust-base`
  on those 80 commits and audit mode at 16 heads: no finding differs from published
  0.18.0, and no `scripts` key or mismatched version appears on the walked head
  side. This is not `bench/baseline.public.json`, whose run clones over the network
  and was not run for this change.
- **Not covered.** Offline, the boolean flag is this rule's only account of
  install scripts: dep-guard reads the lockfile and never a tarball. npm builds a
  package whose unpacked tarball contains a `binding.gyp` (it adds `node-gyp
  rebuild` as the install script unless the entry says `gypfile: false`) without
  consulting the flag, so such a package with the flag left off is not reported,
  with or without `--online` (measured on 0.18.2 by the 2026-11-08 audit). `npm
  ci --ignore-scripts` blocks both. With a primary pnpm lockfile,
  `delta.lockfileFormat` is `pnpm` and the install-script check does not read the
  flags of an npm lockfile below it; the tamper findings above are raised for that
  file regardless. Other entry keys npm honours (`bin` links a file and runs
  nothing) are not judged.
- **Not covered, pnpm and Yarn.** A pnpm v9 lockfile records no per-package
  build flag (`requiresBuild` exists only in older lockfiles), so the rule
  reports additions to `onlyBuiltDependencies` and cannot say from the
  lockfile whether a package will build. A `yarn.lock` and a `bun.lock` record
  no install-script field and are not parsed, so neither has install-script
  coverage.
- **Pinned by** the three `describe` blocks `a scripts key on a lock entry is
  lockfile tampering`, `a lockfileVersion that does not match a present packages
  map is lockfile tampering` and `the install-script comparison pairs by path` in
  `packages/core/tests/audit-2026-11-04.test.ts`.

## An earlier entry with no resolution metadata is unknown, not a baseline (2026-11-08)

npm writes an entry with no `resolved`, no `integrity` and no
`hasInstallScript` when it did not fetch it: an optional platform package on
another platform, or a file from a client that left resolution metadata out.
Such an entry says what was asked for, not what was fetched, so the two
comparisons that read the earlier entry stand down against it and the later
entry is judged on its own. Each stand-down is a `delta-unknown-earlier-entry`
note (`UNKNOWN_EARLIER_ENTRY_CODE` in `delta.ts`), never a finding.

- **What counts as unknown.** `earlierEntryUnknown` in `delta.ts`: an npm
  entry (it has a `lockPath`) with none of the three fields, not bundled, and
  not an unread location. `comparedOnlyWithUnknown` asks that every earlier
  candidate of a changed entry is unknown; one known candidate keeps the old
  comparison. The bundled and unread-location exclusions are pinned by the
  two `control: %s is a baseline, and its flag acquisition is reported` cases.
- **Unknown is about where, not what.** With no `resolved`, npm fetched the
  earlier entry by its name field and version from the configured registry,
  so the earlier entry still says which package was installed. Both
  stand-downs below require the later entry to be that same package.
- **Source.** `tamperCheck` in `checks/tamper.ts` runs the added entry's
  `lockEntrySource` check on a changed entry compared only with unknown
  entries, so a later entry on a git source, a URL or a host the project does
  not name is reported as `git-source` or `url-source`, flag or not.
- **Tarball identity.** `acceptedTransitiveAliasTarget` in `delta.ts` gives a
  changed entry compared only with unknown entries the alias excuse an added
  transitive entry gets (the tarball must vouch for the entry's name field and
  an `npm:` alias edge in the same lockfile must ask for it) only when every
  earlier entry's name field already named that package. An edge retargeted to
  another package swaps what code requiring the key loads, which an added key
  does not, and stays `tarball-name-mismatch`, critical. Because the same
  function feeds `acceptedAliasTargets` in `checks/candidates.ts`, an excused
  target is name-checked as an added alias.
- **Install-script flag.** In `checks/install-script.ts`, when every compared
  candidate is unknown, `sameInstallUnknown` stands the acquisition down only
  for an earlier entry of the same version that installs the same package
  (`installedPackage`), and only when the later entry is fetched from a
  registry the project names (`resolvesFromNamedRegistry` in
  `checks/tamper.ts`: no `resolved`, or a registry URL on a host
  `registryHostsOf` returns). A published version's scripts do not change; a
  tarball on another host is another install. A version bump, a tarball of
  another package or another host is still `flag-acquired`, high. The manifest
  walk's `acquiredInstallScript` applies the same test to a declared
  dependency.
- **Measured.** 667 of 34,646 real head entries under `node_modules` have this
  shape (2026-11-08 audit census). On the mediawiki regeneration
  `ccf227eca` (first walked by that audit), 3 critical `tarball-name-mismatch`
  and 1 high `flag-acquired` became 0 findings and 4 notes. The real-repo walk
  for this change is in the change's report.
- **Pinned by** the `describe` block `an earlier entry with no resolved, no
  integrity and no flag is unknown, not a baseline` in
  `packages/core/tests/audit-2026-11-08.test.ts`.

## dep-guard's git reads the objects refs name, never a replacement (2026-11-08)

Every git process dep-guard starts runs with `GIT_NO_REPLACE_OBJECTS=1`:
`gitEnv` in `packages/core/src/git-env.ts`, passed by `runGit` and
`catFileBatch` in `git-source.ts` and by `git` in `trust-base.ts`; the CLI's
`gitOutput` in `packages/cli/src/init.ts` sets the same variable. A
`refs/replace` ref would otherwise make git return another object whenever the
replaced one is read, so a ref planted for the trust base's commit made
`--trust-base` read another tree's config while the base still named the real
commit (2026-11-08 audit, measured: exit 0 with the ref, exit 1 without it or
with the variable set). A default clone does not fetch replace refs, so the
case is a local repository. Pinned by `the trust base reads the real base
commit, not the object a replace ref swaps in for it` (trust-base.ts),
`--base reads the real base commit, not a commit a replace ref swaps in for
it` (runGit) and `--base reads the real base files, not blobs a replace ref
swaps in for them` (catFileBatch), all in
`packages/core/tests/audit-2026-11-08.test.ts`.

- **A no-resolved version is plain semver to its end.** `PLAIN_SEMVER` in
  `lockfiles/npm.ts` is anchored at both ends, so `1.2.3x` and `1.2.3 || 2` are
  unread locations. Pinned by the `describe` block `a version with no resolved
  must be plain semver to its end` in the same file.

## A pnpm entry pnpm can fetch is an entry, whatever its key or tarball spelling (2026-11-08)

pnpm installs a packages entry from its resolution, and every spelling of
that entry pnpm installs is read here and reaches the rules:

- **A key that carries a registry host.** Below v9, pnpm 8 keeps the registry
  host in front of a package from a registry other than the configured one
  (`registry.npmjs.org/is-positive/3.1.0` in v5,
  `registry.npmjs.org/is-positive@3.1.0` in v6). `parseHostPrefixedKey` in
  `lockfiles/pnpm.ts` reads it as pnpm 8 does (the v6 `@` to `/` conversion in
  `convertLockfileV6DepPathToV5DepPath`, then dependency-path `parse`: drop the
  host segment, take the name and a semver-valid version, at 8.15.9), and the
  entry is an ordinary registry entry of that name and version, judged as a
  plain key is. A git key has no valid version there and is read as below.
- **A key that names a source, not a package.** Lockfile versions before 9 key
  a git or remote-tarball dependency by where it comes from
  (`github.com/<owner>/<repo>/<commit>`, `@<host>/<path>`, or a git URL with its
  scheme cut off), and record the package's name and version beside it.
  `unsplitEntry` in `lockfiles/pnpm.ts` reads such an entry whenever its
  resolution has a tarball or a git repository, under the entry's own `name`
  field when that is a package name and under the key otherwise. The
  `pnpm-lockfile-invalid-entry` note is for an entry with no readable location,
  or a key that splits in none of these ways. The name is never what selects
  the bytes: the resolution is, and `lockEntrySource` and the tarball-identity
  rule in `checks/tamper.ts` read it as they read an npm entry's. As for an npm
  entry, the name is author text: `allow` never clears `lockfile-tamper`, and the
  name-based install-script allowlist applies to it as it does to an npm entry
  keyed by folder name.
- **A tarball written as a path.** pnpm resolves a `resolution.tarball` that is
  not a full URL against the scope's registry, else the default registry, with a
  `/` appended (`pkgSnapshotToResolution`, pnpm 8.15.9, 9.15.9 and 10.29.3).
  `resolvePnpmRelativeTarballs` in `lockfiles/pnpm.ts` does the same, called
  from `loadState` in `git-source.ts` with the `.npmrc` of the side the
  lockfile was read from, so every later reader (the delta's pairing, the
  source rules, the tarball-name rule, the confusion rule) sees the URL that
  side would fetch. The host it lands on is then judged against the registries
  the project names, which under `--trust-base` come from the trust base, so a
  pull request that adds a `registry=` line and a path tarball is `url-source`.
  A full URL is unchanged, as for pnpm; an empty value is left as written.
  Below v9 the registry comes from the entry's own `name` field when it has
  one (pnpm 8 `nameVerFromPkgSnapshot`), kept as `LockEntry.pnpmSnapshotName`,
  which nothing else reads; from v9 on it comes from the key. That holds for
  an entry with no tarball too: pnpm 8 builds its URL from the key's name and
  version at the registry the name field picks (`getTarball` in
  `pkgSnapshotToResolution`, via get-npm-tarball-url 2.1.0), so where that
  registry differs from the one the key's name picks, the built URL is
  recorded and judged by the source rules. Where both pick the same registry
  the entry is the registry install it always was.
- **`.npmrc` is read as ini reads it.** `parseNpmrcPins` and
  `parseNpmrcDefaultRegistry` in `state.ts` decode keys and values with ini
  1.3.8 `unsafe` (quotes stripped, inline `;` and `#` comments cut) and stop at
  the first `[section]` line, after which ini nests every key (ini 1.3.8
  `decode`, which pnpm reaches through config-chain and `@pnpm/npm-conf`). A
  registry value with a `${VAR}` in its host, which pnpm expands from the
  environment, is not expanded here: such a path tarball is left unresolved
  and reads as no location.
- **Pinned by** the `describe` blocks `pnpm packages keys that do not split
  into a name and version`, `pnpm resolution.tarball written as a path`, `pnpm
  keys below v9 that carry a registry host`, `.npmrc registries are read as ini
  reads them`, `a tarball path below v9 is read against the registry of the
  name field` and `an entry below v9 with no tarball is fetched from the
  registry of its name field` in `packages/core/tests/pnpm-unsplit-keys.test.ts`.

## A git entry from a repository no earlier entry of its name came from is a git source (2026-11-08)

In `checks/tamper.ts`, a changed entry whose after side is a git source and
whose every earlier candidate is a git source of another repository
(`gitRepositoryMoved`) gets the added entry's source check, so it is a
`git-source` finding. Repository identity is `canonicalRepo`, host and path
without the commit, so a commit bump within one repository is not a move. This
holds for an npm entry repointed to another owner on the same host, a pre-v9
pnpm git key replaced, and a second git entry of the same name from another
repository in v6 and v9. Pinned by the `describe` block `a git entry from
another repository than every earlier entry of its name` in
`packages/core/tests/pnpm-unsplit-keys.test.ts`.

## A deny list judges the whole tree, and nothing the head writes clears it (0.20.0)

The `deny` config key (issue 137) is the one rule that judges every entry on
the judged side rather than what the change moved. `denyFindings` in
`checks/deny.ts` reads `CheckContext.judged`, which `judgedSideOf` in
`scan.ts` builds from the whole side under judgment (`lockfilesOf` gives every
npm and pnpm lockfile, extras and further pnpm documents included), and reads
`ctx.delta` only to set `details.kind`. A ban added on the base branch
therefore fails every pull request until the package is gone, in audit,
`--base`, `--staged`, `--trust-base` and `check`. Each claim below was checked
against a mutation that the cited test kills.

- **Identity is a union, and it fails closed.** An entry matches when any
  name in a package's identity set matches: the lockfile key; the npm `name`
  field; the pnpm entry's own `name` field at every lockfile version
  (`LockEntry.pnpmNameField`, kept apart from `pnpmSnapshotName`, which picks
  a registry and is never matched); the name-shaped parts of a pnpm key no
  parser splits (`LockEntry.pnpmRawKey`, and `ParsedLockfile.skippedEntries`
  for an entry the parser skipped); the tarball name, read by
  `registryTarballIdentity` with the `.npmrc` base paths
  (`registryBasePathsOf`), and again from the fully percent-decoded,
  lower-cased path (`tarballFacts`; `registryTarballPackageName` is not read,
  since on any name a deny entry can match it gives nothing the decoded
  read does not); npm `link`
  entries (`workspaceLinks`); every manifest line under its key and its alias
  target, and a URL specifier under its tarball name; and Python names under
  PEP 503, including the name a wheel or sdist file name carries
  (`archiveDistributionName`). A forged name can only add a name to the set.
  Alias edges and `LockEntry.lookupName` are not in it: `recordAliasEdges`
  keys edges by dependency name across the whole lockfile, so an edge's target
  lands on every same-named entry (measured in mattermost: an edge asking for
  `@redocly/ajv` under `ajv` attached to 4 real ajv entries), and an alias that
  really installs its target already carries the target as its name field or
  tarball name (0 of 59 bench edge keys were the only identity of such an
  entry). Pinned by the `describe` blocks `identity: every name an entry
  carries is matched` and `identity: Python` in
  `packages/core/tests/check-deny.test.ts`, tests `18 an alias edge alone does
  not match (ajv shape)` and `26b a pnpm pre-v9 git key the parser carries
  from its resolution, with no name field, matches on its key segment`
  among them.
- **A pnpm relative tarball is resolved before the deny list reads it.**
  `resolvePnpmRelativeTarballs` runs in `loadState` (git-source.ts) over
  every lockfile of the side before any rule, so the deny list reads the URL
  pnpm fetches. Pinned by test `R1 a
  pnpm relative tarball is resolved against the registry before the deny list
  reads it`.
- **The version set is a union too.** A versioned entry matches when any of
  the recorded version, the tarball file-name version, or the pnpm key
  version (`LockEntry.keyVersion`, set when the key and the recorded version
  differ) is listed, build metadata stripped on both sides, a prerelease only
  when listed exactly. pnpm 8.15.9 and 9.15.9 build the fetch URL from the
  key's version and 10.29.3 from the snapshot version (`getTarball` in
  `pkgSnapshotToResolution`, read at each tag), so the set holds what each of
  them fetches. When no version backs what installs, the match is by name
  alone with `versionUnread`: no readable version, an unread location, a git,
  file or url source, a host the project does not name, or a registry tarball
  whose file name carries no version (`lockEntryVersions`). Pinned by the
  `describe` block `versions`, test `39 a pnpm key version differing from the
  snapshot version: either one listed matches (0.7.29)` among them.
- **Where the list comes from.** On a `--trust-base` run, the trust base's
  list only (`loadTrustedControls`); `describeDenyChange` in `trust-base.ts`
  names a head lift and counts a head addition, and names a
  `denyUnreadAcknowledged` entry the head adds. On `--base` without a trust
  base, `applyComparisonDenyList` in `scan.ts` applies the union of the base
  ref's list (`loadConfigAtRef`, read on every such run) and the working
  tree's; on `--staged`, the union of HEAD's list, read leniently by
  `readDenyLeniently` with a `deny-head-config-invalid` diagnostic, and the
  working tree's. In the union the comparison side's entry wins wholesale
  (`unionDenyLists`), and `deny-entry-kept-from-comparison-side` names what
  the judged tree dropped. `denyUnreadLockfiles` takes the stricter side
  (`stricterDenyUnread`). Pinned by the `describe` block `which list a run
  applies, in each mode`.
- **ignorePaths drops a deny finding only where nothing installs, on either
  side.** `applyPathFilters` keeps a deny finding under an ignorePaths entry
  when its anchor is a project on the judged side or on the reference side,
  or when the project beside the lockfile the entry lives in is
  (`anchorOf(lockfilePath)`), with `ignoreOverride.position` "a denied
  package on an installed path"; it never takes the general path's excuse
  for a project the reference already installs. A lockfile entry is anchored
  only on a declaring manifest the judged side makes a project
  (`manifestsByLockfile` in `checks/deny.ts`), so a nested package.json no
  rule makes a project, a test fixture say, cannot take a root lockfile's
  entry onto an ignored path. Pinned by tests `54 ignorePaths on a fixture
  nothing installs on either side drops the finding`, `55 ignorePaths on a
  path the change makes a project keeps it`, `56 ignorePaths on a project the
  base already installs keeps it`, `56b ignorePaths on a path only the
  reference side installs keeps it`, `56c a pnpm v9 transitive ban stays when
  an ignored non-project fixture declares the name`, `56d an npm nested
  transitive ban stays when an ignored non-project fixture declares the name`
  and `56f the filter keeps a deny finding on a non-project anchor when its
  lockfile has a project beside it`.
- **The baseline and allow never clear it.** `applyPathFilters` skips the
  baseline test for `denied-package` and counts what it would have matched in
  `deny-kept-over-baseline`; `checks/deny.ts` never calls `allowClears`, and
  `deny-overrides-allow` names a package both lists cover. Pinned by test `53
  allow and a baseline holding the fingerprint each leave the finding, from
  base and head`.
- **reviewBy fails closed.** A passed `reviewBy` keeps the ban, adds a
  sentence to the message, sets `details.reviewOverdue`, and raises
  `deny-review-overdue` on every run, with or without a match. The clock
  never moves an exit code. Pinned by test `58 a passed reviewBy still blocks
  and raises deny-review-overdue, also with no match`.
- **An install the list cannot read is a could-not-run on a pull-request
  run.** `denyCoverage` lists unread lockfiles a project installs from (one
  with a project manifest beside it, or the nearest lockfile directory of a
  project on either side) and projects with declared dependencies and no
  lockfile dep-guard reads; npm-family gaps count only when the list has an
  npm entry, and Python gaps only when it has a `pypi:` entry.
  `settleDenyCoverage` in `scan.ts` makes that `run.couldNotRun`
  `deny-lockfile-unread` (exit 2) on a `--base` or `--trust-base` run unless
  `denyUnreadLockfiles` is "note", and a diagnostic otherwise; when the online
  could-not-run already holds the run, the deny one is a diagnostic (test `76
  an online could-not-run holds the run and the deny gap is still said, as a
  diagnostic` in `packages/core/tests/scan-online.test.ts`). An unread
  install lockfile whose `PATH:BLOBID` the comparison side's
  `denyUnreadAcknowledged` lists is left out of the gap and named in
  `deny-lockfile-acknowledged` on every run; the judged tree's own entries
  never count (`applyComparisonDenyList`), a null blob id is never accepted,
  and changed lockfile bytes are a gap again. The acknowledgement also holds
  only while every package.json project that installs from that lockfile
  (`installersOn` in `denyCoverage`, by nearest lockfile directory) is the
  same set of paths on the judged and the reference side with the same
  SHA-256 of its text (`RepoState.manifestDigests` against the file read at
  the comparison ref, `brokenAcknowledgement` in `scan.ts`); a changed,
  added or removed installing manifest is a gap again, named in the
  message. Pinned by tests `77 an acknowledgement breaks when the
  package.json beside the lockfile changes`, `78 an acknowledgement of a
  root yarn.lock breaks when a workspace member is added` and `79 an
  acknowledgement holds when only an unrelated file changes, in every
  pull-request mode`. A tree with nothing that can install
  raises `deny-nothing-to-judge` and passes. Pinned by the `describe` block
  `lockfiles the deny list cannot read`.
- **Fingerprints.** One finding per entry, package and install root; the
  signal is `denySignal`, and duplicates are refused at load, so no two
  entries share a fingerprint. Pinned by tests `67 fingerprint unchanged
  across a version bump and a hoisting move` and `68 two entries for one name
  with different versions give distinct fingerprints`.

What this does not establish: every name and version above is text the
change's author writes. The tarball-identity and source rules back npm
entries with a URL; nothing backs a pnpm entry with no tarball beyond its
integrity hash, nor a Python lockfile's names. dep-guard reads files and does
not run at install time. docs/deny-list.md, "What the deny list cannot see",
has the limits per format.

## One slipped keystroke from a top name is medium (0.22.0)

Issue 176. Until 0.22.0 every resemblance below the alias list was low, so
the textbook typosquat passed a default run: `loadsh` for `lodash` was
reported and exit was 0. `slipMatch` in `checks/typosquat.ts` raises one
narrow class to medium, which the default `failOn` blocks (`isBlocking` in
`gate.ts`; nothing in the gate changed).

- **The class.** A newly added npm name that `topNameSlip` says is exactly
  one of two shapes: two adjacent characters swapped, or one letter typed
  twice, measured against a name in the first `TOP_NAME_SLIP_MAX_RANK` (500)
  entries of the shipped popularity list (`corpus.topNames`, the verified
  weekly-download order of `scripts/data/top-packages.txt`). No new list
  ships and nothing is read at run time beyond the corpus.
- **A letter left out is not in the class.** `topNameSlip` returns null for
  a name shorter than its target, so an omission falls through to the older
  rules and is reported as it was before 0.22.0: same rule, same target,
  low, no `details.slip`, the low message. The reason is the measurement
  below. A substitution, an insertion of a different character and anything
  two edits away are not slips either.
- **The bounds.** The target is at least `MIN_TOP_NAME_SLIP_TARGET_LENGTH`
  (5) characters, scope included. A doubled character is a lowercase letter,
  so a doubled separator or digit (`json55`) is not a slip. A pair under one
  scope (`sameScopeTails`) is never a slip, whether or not the corpus knows
  the name. Each of these is a severity bound only: a name they exclude is
  still matched by the older rules and reported low exactly as before.
- **A swap has no character bound.** Any two adjacent, different characters
  count, a letter traded with the hyphen, digit or scope slash beside it
  included (`reac-tdom`, `pars5e`, `@babelc/ore`): it is the same
  keystroke slip, and no name on the popularity list is a swap of any kind
  of a top-500 name, so the bound would buy nothing measured. Pinned by the
  `the transposition %s of %s is medium` cases.
- **Order.** The slip is the first rule after the alias list and the
  popularity exemption, ahead of the transforms, because it is the only
  rule that sets a severity: a name it covers must not be claimed by a
  later rule against another target and stay low (test `the slip is
  reported even where an earlier rule would have named another target`).
  On the shipped list, of every generated swap and doubled letter of a
  top-500 name, two change target this way: `kluer` was reported against
  `kuler` and is now against `kleur`, and `cluii` was against `clui` and is
  now against `cliui`. Within the rule the list is walked in rank order, so
  the most popular target wins. An alias still wins and is critical, a
  name on the popularity list is never matched at all, and `allowClears`
  still runs after `matchName`, silencing and recording a raised finding
  like any other.
- **What the finding carries.** `details.matchedBy` keeps the value the
  same edit always had (`character-transposition` or
  `character-repetition`); `details.slip` is new and names the slip, and
  the message says why it is medium. None of it enters the fingerprint, and
  severity never has, so a baseline that accepted the finding at low still
  suppresses it at medium.
- **How the name arrived (issue 163).** A finding on a name no manifest
  declares carries `details.arrivedVia: "lockfile"` and says so in its
  message. When the npm packages-map path nests the name under a parent,
  `details.lockfileParents` names it. That path is a key the author of the
  lockfile wrote, so a parent is named only when it is shaped like an npm
  package name (`isNpmPackageNameShape` in `config.ts`, the rule the deny
  list reads a name with); any other parent is dropped and the finding is
  still reported. At most three parents are named, in name order, and the
  message counts the rest as "and N more". A hoisted entry, a workspace
  folder above `node_modules` and a pnpm entry have no parent to name. None
  of it enters the fingerprint or changes a severity.
- **The alias key (issue 202).** A finding on an npm alias says which
  dependency aliased the name. That dependency's name is a `package.json`
  key or a lockfile key, and nothing upstream checks its shape or length:
  the manifest reader keeps any string key, and the npm lockfile reader
  takes whatever follows the last `node_modules/` of a packages-map key. So
  the typosquat, unknown-package and dependency-confusion messages quote it
  only when it passes `isNpmPackageNameShape`, the same rule as a lockfile
  parent (`aliasedByClause` in `checks/candidates.ts`, the one place the
  clause is written). Any other key is described as "a dependency whose
  name is not shaped like an npm package name" and the finding is reported
  unchanged: same rule, severity, package name, details and fingerprint.
  The `manifest-alias-empty` note prints the key, and the specifier after
  `npm:`, the way the manifest reader's own notes do (`npmNameFragment` in
  `manifest.ts`), and is still raised.
- **The other values a message quotes (issue 209).** `quoting.ts` decides how
  a finding message or a diagnostic prints a package name, a scope, a
  lockfile key, a specifier, a version, a URL origin, a package index, a
  `packageManager` value or a workspace pattern taken from a manifest or a
  lockfile. `isWellShaped` holds one rule and one length cap per kind
  (`QuotedKind`). A package name is held to the npm or Python name shape.
  Every other value prints as written when it is one line, within its cap,
  with none of the characters `sanitizeText` removes and no workflow command
  marker; in the kinds that are not paths, the `](` of a markdown link is
  refused as well. No grammar is held against it, because package managers
  accept more forms than one here would, so a version, a specifier or a path
  can still read as a phrase. A pnpm key that stands in for a name follows
  this looser rule, with no blank character in it unless it is a local path
  (`file:../my app/ui.tgz`). What does not print as written prints as the
  fragment `npmNameFragment` or `invalidNameFragment` gives, followed by "(not
  shaped like an npm package name)" or the same words for its kind. A registry
  error's text names the URL it asked, so `boundedErrorText` does the same to
  the name inside it. A new message that prints such a value goes through this
  file and gets a row in `quoting-sites.ts`. The text report's name column
  prints a finding's name by `shownPackageName`. It is not told what kind of
  name it prints, and when it cannot tell it falls back to the rule for a
  pnpm key with no blank character. Repeated entries are still grouped by the
  raw name. In JSON and SARIF, `packageName` and `details` are the raw
  values: they are fingerprint inputs, or data for a consumer. Repository
  paths (`manifestPath`, `lockfilePath`) are outside this rule and print as
  before. Tests: `bounded quoting: every site that prints a manifest or
  lockfile value`, `bounded quoting: the fingerprint of a finding on a hostile
  value` and `quoting: what counts as well shaped` in
  `bounded-quoting.test.ts`, and `two names cut to the same fragment stay two
  entries` in `output-text.test.ts`.
- **Online.** `isOfflineResemblanceSeverity` in `online/asymmetry.ts` is the
  one statement of which typosquat severities the asymmetry step may raise
  to high (low and medium), read by its three filters and by the budget gate
  in `scan.ts`. Left as a comparison with low, the step would have stopped
  escalating exactly the names this rule raises. The step still never
  lowers a severity, and a medium finding whose name is internal, privately
  pinned or defined by the repository is withheld from it like a low one.
- **Python.** Unchanged: `checks/python-typosquat.ts` has no popularity
  list to rank against and reports low.

What was measured, on the shipped corpus of 0.21.0 (popularity list of 25509
names) and the commits pinned in `bench/repos.public.json`:

- **Real lockfiles raise nothing.** Every npm name in every `package.json`,
  `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock` of the sixteen
  pinned repositories that carry any, the three the scanner refuses
  included, treated as though each were newly added: 7137 distinct names,
  5918 on the popularity list and so exempt, 1219 not. Raised to medium:
  none, with omission in the rule or out of it.
- **The registry does not agree, for omission.** Lockfiles of well kept
  repositories are the wrong sample for names nobody there uses. A sweep of
  the registry over every slip that can be generated from the top 500
  names, 11,227 unscoped candidates not on the list, across swap, doubled letter and missing letter,
  found 266 that are registered packages off the popularity list, 27 of
  them with two thousand or more downloads a week, nearly all a missing
  letter: `inherit` beside `inherits` (about 67,000 a week), `schedule`
  beside `scheduler`, `accept` beside `accepts`, `byte` beside `bytes`,
  `exec` beside `execa`, `mkdir` beside `mkdirp`, `readdir` beside
  `readdirp`, `mime-type` beside `mime-types`. A rule that blocks those is
  wrong often enough to be overridden, so omission is not raised until a
  list refresh can run that sweep and exempt what it finds.
- **The list exemption is load-bearing, and a refresh can move a verdict.**
  Generating every swap and every doubled letter of the 464 names in the
  first 500 that have five or more characters gives 5616 swaps and 5439
  doubled letters. None of the swaps is on the popularity list; one doubled
  letter is, `ttypescript` beside `typescript`, a real package that is
  silent only because it is listed. Were it dropped from the list it would
  be blocked. With omission in the rule that count would have been sixteen
  (`axios` beside `gaxios`, `xtend` beside `extend`, `global` beside
  `globals` among them).
- **What each bound is worth on the bench names.** With omission in the
  rule, a floor of four or three characters raised one real package (`dep`,
  one letter short of `depd`); with it out, the bench names give the floor
  nothing to decide, and it rests on the popularity list's own short pairs
  (`uid` beside `uuid`). Moving the rank to 1000 or 2000 raises nothing more
  on these names.
- Scanning the sixteen repositories the scanner does read, against the
  fifty-name fixture corpus the recorded baseline uses, gives the severity
  counts already in `bench/baseline.public.json`; the baseline is unchanged.

What this does not establish. The bench is well maintained repositories, so
it measures false positives only: it contains no squat, and the rule's true
positives are the constructed names in its tests. A swap or a doubled letter
of a top-500 name can be a real package that is not on the popularity list;
it is blocked until it is added to `allow`, and the registry sweep, not the
bench, is the measure of how often. The rank is by downloads, which
transitive dependencies dominate, so names people type that sit below 500
(`webpack`, `moment`, `mongoose` at the time of writing) are not covered and
their slips stay low; `--online` is what prices those, and omissions.

Tests: `packages/core/tests/typosquat-top-name-slip.test.ts` (the two
slips, omission and the other edits that stay low, differing tails, the
floor, the rank boundary, separators and digits, scopes, alias and allow),
`typosquatCheck: severity by confidence` in `check-typosquat.test.ts`,
`escalates a medium top-name slip below the floor to high` and the three
withholding tests beside it in `online-asymmetry.test.ts`, `--online
escalates a confirmed-unpopular low typosquat match to high` in
`scan-online.test.ts`, and `U15` and `U15b` in `scan-pypi.test.ts` for the
budget gate at low and at medium.

## A source a manifest declares has a rule of its own (issue 216)

A git or url source written in a `package.json` or a Python file is
`non-registry-source`. The same two signal strings raised from a lockfile
entry's resolved URL stay `lockfile-tamper`. Before this both were
`lockfile-tamper`, so a repository with no lockfile was told its lockfile had
been tampered with.

- **The walk decides the id, never the presence of a lockfile.** The manifest
  walk in `tamperCheck` (`checks/tamper.ts`) reports
  `NON_REGISTRY_SOURCE_RULE`; everything else in that check reports
  `lockfile-tamper`. The author of a change controls whether a lockfile
  exists, so an id keyed on that would flip on demand. Pinned by `one source
  seen by both walks is one finding, and adding a lockfile does not change its
  id or severity` in `packages/core/tests/scan.test.ts`.
- **One predicate says which findings those are.** `isManifestDeclaredSource`
  in `source-rules.ts`, read by `baselineAccepts` in `baseline.ts`, and
  `isSourceOfBytesFinding` beside it, which is that test or `lockfile-tamper`,
  read by `applyPathFilters` in `scan.ts`. A protection written as a literal
  `lockfile-tamper` would have stopped covering these findings when the id
  moved. Pinned by `H3u a non-registry-source finding on a project the base
  installs is never dropped` in `packages/core/tests/nested-manifests.test.ts`.
- **`allow` clears neither rule.** `tamperCheck` never consults it. Pinned by
  `an allow entry does not clear it` in `packages/core/tests/scan.test.ts`.
- **One severity moved, and only with no comparison base and no trust
  base.** An unpinned declared source is `high` there instead of `critical`.
  Every other cell is what it was, and the table in
  `packages/core/tests/check-tamper.test.ts` holds each one. A run that
  names `--trust-base` and no `--base` has no comparison base
  (`hasComparisonBase` is false, the mode stays `audit`) but is a
  pull-request run: the head may be what rewrote the dependency, so the
  source keeps `critical`, as in 0.23.1. `scan` hands `tamperCheck` the fact
  as `trustBaseGiven` on the `CheckContext`, from the same `controls !== null`
  the test-path advice reads; `sourceSwapReport` reads it for the unpinned
  manifest cell only, so a pinned source there is `low` as before. Pinned by
  the `describe` block `tamperCheck: a run that names a trust base keeps an
  unpinned manifest source critical` in
  `packages/core/tests/check-tamper.test.ts`, by `a run that names a trust
  base and no base keeps an unpinned source critical (%s)` in
  `packages/core/tests/scan.test.ts`, and at the CLI by `--trust-base HEAD~1
  --fail-on critical: critical, exit 1` in
  `packages/cli/tests/trust-base-cli.test.ts`.
- **`lockfilePath` on such a finding is context, not evidence.** When the
  project has a lockfile the finding names it in `lockfilePath`; the rule
  reads the manifest only and never that file. The field is not in the
  fingerprint. It is in tamper's dedupe key and in the text report's
  location, which is why it stays.
- **An entry recorded under the old id still accepts the finding.**
  `baselineAccepts` looks up the finding's own fingerprint and then, for
  `non-registry-source` alone, the fingerprint the same finding had under
  `lockfile-tamper`: same package, same manifest, same signal. It is one way.
  It reads the one set the scan loaded, which with a trust base is the base
  ref's. Pinned by the `describe` block `baselineAccepts` in
  `packages/core/tests/fingerprint.test.ts` and by `an old lockfile-tamper
  entry accepts a declared git source from the base baseline and never from
  the head` in `packages/core/tests/trust-base.test.ts`. The second lookup is
  removed at 1.0.0.
- **What an entry covers is coarse, as it was.** The signal holds the host and
  nothing more, and for a shorthand such as `github:owner/repo` it holds no
  host. So an entry, old or new, accepts any repository and any commit of
  that package on that host. Pinned as a known limit by `an old entry covers
  another commit and another repository on the same host, as it did before` in
  `packages/core/tests/scan.test.ts`.
- **The two rules never share a finding.** The rule id is part of tamper's
  dedupe key, so a lockfile entry from another repository on the declared
  source's host is reported beside it rather than folded into it.

## A test or fixture path is counted, and never judged differently (issue 216)

A manifest under `test/` can be installed by the project's own test job, with
its install scripts, and whoever opens a pull request chooses the path. So no
severity, finding or exit depends on one: a lower severity there would be a
place to hide. The text report and one JSON field say how many blocking
findings are under such a path, and nothing else reads that fact.

- **The list.** `TEST_PATH_SEGMENTS` in `test-paths.ts` holds eleven whole
  directory names, compared in ASCII lower case against each directory of the
  finding's `manifestPath` (`testDirectoryOf`). The file name never counts.
  `spec`, `e2e`, `example(s)`, `sample(s)`, `demo`, `playground` and
  `templates` are left out because people install in them.
- **What is counted.** Findings `isBlocking` accepts at the run's `failOn`,
  over the run's own `blockingMatches`. A finding below the threshold is not.
- **One number in JSON, never the advice.** `buildResult` sets
  `run.testPathFindings` on every run, `check` included, at zero too:
  `blocking` is the count above, from `countTestPathFindings`. The text line
  reads that field and `run.blockingMatches` for its "N of M" and counts
  nothing itself (`testPathReport`), so the two outputs cannot disagree; a
  result without the field gets no line. The entries are held beside the result
  (`recordTestPathExclusions`), not on it, since the JSON output is the
  result object as it is. For the same tree under `test/` and elsewhere, the
  path and what is hashed from it aside, the JSON differs by that one field
  and the SARIF not at all: SARIF does not carry the count.
- **Advice only with no comparison side.** `scan` records entries only when
  the mode is `audit` and there is no trust base. Neither half is enough:
  `--trust-base` alone keeps the mode `audit`, and a staged run with no
  committed `HEAD` has no reference side. On a change, an entry printed
  beside a manifest the change adds would invite accepting it.
- **No advice while a manifest is not judged.** A full scan that left a
  manifest out because it does not parse (`run.manifests.notJudged`, exit 2)
  records no entries, so the text prints the count line alone; both numbers
  are for the judged manifests. The file that does not parse comes first, and
  the refusal's own message says how to clear it.
- **What gets an entry** (`testPathExclusions`). A manifest that is not in
  `RepoState.projects`, has no `denied-package` finding, has no lockfile entry
  reported against it, and that `writableAsExactEntry` can name. The entry is
  printed by `ignorePathsEntry`, both the ones the `manifest-parse` refusal
  uses, and stands last on its line. Everything else is counted in one
  sentence. When a subdirectory scan could not read an input that decides the
  projects, nothing gets one.
- **An entry is not a judgment that nothing installs the manifest.** A
  `tests/package.json` with no lockfile beside it, which a test job installs,
  passes every condition above. So the line before the JSON says that
  dep-guard cannot tell whether anything installs from these manifests, and
  that excluding one stops every check on it.
- **Why a lockfile entry rules a manifest out.** `attributeLockNames` in
  `delta.ts` reports a lockfile entry against the first manifest that declares
  its name, which can be a fixture. On an audit `ignorePaths` drops that
  finding with the fixture, so an entry for the fixture would clear a finding
  about what the root lockfile installs. A finding that stands for a merged
  lockfile one (`details.lockfileFingerprint`) rules its manifest out too.
- **Directories.** With more than ten manifests, the shortest test directory
  of each is offered instead, only when there are at most ten of them and
  every path the scan knows of under each (manifests, ones that did not parse
  whether `ignorePaths` covers them (`notParsed`) or not (`notJudged`),
  lockfiles, projects) is a manifest that gets an entry itself. Otherwise the
  first ten manifests and the count. Never on a subdirectory scan, which does
  not know what else the directory holds.

Known open. A manifest installed in a way that is not a project reason (a
Python path source, an `overrides` `file:` target) can be suggested. A
`.dep-guard.local.json` that sets `ignorePaths` replaces the list the advice
says to edit. An entry a reader adds also covers what is put there later; on a
comparison run a path the change wires into the install is still kept (see
"ignorePaths cannot cover a path the change wires into the install").

Tests: `packages/core/tests/test-paths.test.ts`, `renderText: blocking
findings under test and fixture paths` in `output-text.test.ts`, and
`blocking findings under test and fixture paths are counted, and nothing else
changes (issue 216)` in `cli.test.ts`, which writes the JSON shown back and
scans again.

## Grouping in the text report never changes machine output or a verdict (issue 217)

A real package that resembles a listed name is reported once per manifest
that declares it, which in a workspace is the same sentence many times over.
The text report prints such a repeat as one entry. Nothing else does.

- **Text only.** `groupRepeated` and `renderGroup` in
  `packages/cli/src/output-text.ts` read the findings and never write to
  them. JSON and SARIF print every finding, one by one, with its own
  fingerprint and path, and the section count, the summary count,
  `blocking=` and the exit code count findings, not entries. A baseline
  entry therefore still accepts one name in one manifest. One finding per
  name was rejected for the report's data: the fingerprint includes the
  manifest path, so it would need either an identity that accepts the name
  in every future manifest or one that brings an accepted finding back when
  a manifest is added.
- **What is grouped.** Only `typosquat` findings that name a target
  (`resemblanceKey`), and only when severity, name, resembled name and
  message are all equal. Severity is kept apart by grouping inside one
  severity section, so a medium is never shown in a low entry. The message
  is part of the key because an entry prints one message: "It arrived only
  through the lockfile" is not said of a manifest that declares the name.
  The values are compared raw, so two names that look alike only once
  `sanitizeText` has cleaned them stay two entries.
- **What an entry says.** The usual finding line, ending in how many
  findings it stands for and in how many manifests, then its paths in
  code-unit order, then a count of the rest and the option that lists them
  all (`--format json`). It lists up to `MAX_LISTED_GROUP_LOCATIONS` (5)
  paths, or up to `MAX_LISTED_BLOCKING_GROUP_LOCATIONS` (50) when the
  findings block, because the hook and a CI log are text and whoever is
  blocked needs every path from that run. Blocking is `isBlocking` at
  `run.failOn`, the gate's own answer, never the severity alone. A lockfile
  a finding is anchored on counts as a manifest there, as it does in the
  finding's own `manifestPath`. A finding that repeats nowhere prints the
  line it always did. An entry stands where its first finding stood.
- **A path cannot write the report's own lines.** Names, messages and paths
  go through `sanitizeText`, so none of them starts a line. Each listed path
  has a line of its own behind a dash, which the overflow line does not
  have, and the count is always the end of the entry line, after everything
  the repository wrote.
- **The low message says what it is worth.** A low resemblance, npm or
  Python, carries `RESEMBLANCE_ONLY_NOTE` (`checks/typosquat.ts`): "This is
  a resemblance only. dep-guard has no usage data for this name offline."
  It is in the finding's message, so all three formats carry it. No medium
  or critical message has it. When `applyTyposquatAsymmetry` writes the
  registry's answer into a finding it takes out the second sentence, which
  would contradict it, and out of one it raises to high the first as well.
  Both write the end of the message from `resemblanceEnding`
  (`checks/typosquat.ts`), and the step replaces only that ending, so the
  same words inside a quoted name are never the ones it takes out. A finding
  the registry gave no answer for keeps both. The message does not enter
  the fingerprint.

Being a published package is not a reason a name is not reported. The corpus
records that a name existed on the day it was built and nothing more, and an
attacker's published package is in it too.

Tests: `repeated resemblance findings are grouped` in `output-text.test.ts`,
both caps and both sides of the threshold included;
`repeated resemblances are one text entry, while JSON, SARIF, the verdict and
every fingerprint stay per manifest` in `cli.test.ts`, whose fingerprints were
recorded before the change; `a medium slip does not call itself a resemblance
only` in `typosquat-top-name-slip.test.ts`; `a finding left at low keeps "a
resemblance only" and drops "no usage data"; one raised to high drops both`
and `holding the two sentences prints whole, raised or left at low` in
`online-asymmetry.test.ts`; `flask declared and flaks added` in
`scan-pypi.test.ts`.
