# Configuration

`.dep-guard.json` at the repo root, overlaid by an optional
`.dep-guard.local.json`:

```json
{
  "failOn": "medium",
  "online": false,
  "allow": ["some-package", "@acme/*", "pypi:some-python-project"],
  "internalScopes": ["@acme"],
  "internalPrefixes": ["acme-", "pypi:acme-"],
  "extraAliases": { "unused-imports": ["eslint-plugin-unused-imports"] },
  "ignorePaths": ["fixtures"],
  "minAgeDays": 7,
  "minAgeAllow": ["some-package@1.2.3"],
  "onlineBudgetMs": 20000,
  "onlineUnchecked": "fail",
  "acknowledgedLockfiles": ["yarn.lock:3b18e512dba79e4c8300dd08aeb37f8e728b8dad"],
  "deny": [{ "name": "event-stream", "reason": "compromised in 2018" }],
  "denyUnreadLockfiles": "fail"
}
```

Two things worth knowing before you use them. `allow` means "ignore this
package everywhere" -- it silences every rule except the deny list and the
two about where bytes come from rather than about the package:
`lockfile-tamper`, and `non-registry-source` for a git or url source a
manifest declares. To accept one of those, put its fingerprint in
`.dep-guard.baseline.json`. And `ignorePaths` drops findings before the gate sees them, so a pattern
broad enough to match everything would switch the tool off; patterns made
only of wildcards are rejected for that reason.

`ignorePaths` drops findings only for paths nothing installs, or that the
base branch already installs the same way. A change that wires an ignored
path into the install -- a `file:`, `link:` or `portal:` dependency on it,
a `workspaces` glob widened over it, a lockfile added beside it, a
requirements file that includes it with `-r` or `-c` -- keeps its findings
there, says so in an `ignore-path-project-kept` note, and under
`--trust-base` is reported as a proposal, since the entry no longer covers
an installed path. The comparison is the base's own: the trust base on a
`--trust-base` run, otherwise the `--base` ref, or `HEAD` for `--staged`;
an audit has none and drops as before. `lockfile-tamper` and
`non-registry-source` are never dropped on a path the base installs, including an entry that names a lockfile
itself. The residual: a directory the base branch already installs under
an ignored path keeps every other finding dropped, so any pull request can
add a malicious dependency there and pass, with only the
`ignore-path-dropped` note saying how many dropped findings were on
installed projects. Which manifests count as projects is the list under
[Lockfile support](lockfile-support.md). Known open: `overrides` and `resolutions`
`file:` targets, and Python path sources (`[tool.uv.sources]` path
entries, poetry path dependencies, pip local paths and `-e`), are not
project reasons, so a change that wires one in is not kept by this rule.

A finding on a manifest under a test or fixture directory has the same
severity as one anywhere else, and blocks the same way: a project's own test
job may install that manifest, and whoever opens a pull request chooses the
path. When a blocking finding is under one, the text report counts them:

```
71 of 73 blocking findings are under test or fixture paths.
```

A directory counts when its whole name, in any ASCII case, is one of `test`,
`tests`, `__tests__`, `fixture`, `fixtures`, `__fixtures__`, `testdata`,
`test-data`, `test_data`, `testfixtures` or `__mocks__`. The list decides
this count and its advice, and nothing else. On a full scan (no `--base`, `--staged` or
`--trust-base`) the report also shows `ignorePaths` JSON that would exclude
them: one entry per manifest, up to ten, or, for more than ten, the test
directories that hold only those manifests. dep-guard cannot tell whether
anything installs from these manifests (a test job may install from a
`tests/package.json` with no lockfile beside it), and excluding one stops
every check on it. The report says so above the JSON. It suggests no
entry for a project, for a manifest a denied package or a lockfile entry is
reported against, or for a path an entry cannot name exactly, and says how
many findings that leaves. Read the entries before adding them. The Python
path sources and `overrides` targets listed above as known open are not
recognised as projects here either, and an entry also drops whatever is found
under that path later. On a run that compares two sides, or that left out a
manifest that does not parse, only the count prints. The JSON output carries
the first number, on every run and at zero too, as `run.testPathFindings`:
`{ "blocking": 71 }`. The second, every blocking finding of the run, is
`run.blockingMatches`. The JSON never carries the suggested entries. The
SARIF output carries neither the count nor the entries.

`onlineUnchecked` decides what a `--base` or `--trust-base` run does with
a candidate name no online step could check: `"fail"`, the default, exits
2 listing the names; `"note"` keeps a diagnostic. It has no command-line
flag, because an opt-out is a control, and under `--trust-base` it is read
from the trust base like every other key.

Python names take a `pypi:` prefix in `allow` and in `internalPrefixes`:
`"pypi:reqeusts"` clears a Python finding for that project and
`"pypi:acme-"` keeps every Python name starting `acme-` off the wire, both
compared in PEP 503 normalised form (`pypi:Acme_` and `pypi:acme-` are the
same prefix). A bare entry stays npm-only: existing lists were written and
reviewed about npm names, and extending what a reviewed entry means to a
second ecosystem would be a change nobody reviewed.

`minAgeDays` and `minAgeAllow` configure the minimum-publish-age online
check (see [Online checks](online-checks.md)); they have no
effect without `--online` or `"online": true`. `minAgeDays` defaults to 7
and accepts `0` (only future-dated publishes are refused). `minAgeAllow`
takes exact `name@version` strings, never a bare name -- allowing a bare
name would silence every future version of it too, the same much-bigger
door `allow` is for, not a one-release exception.

`onlineBudgetMs` sets the per-run online wall-clock budget (see
[Online checks](online-checks.md)); it too has no effect without `--online` or `"online":
true`. Unset, the budget defaults to 20000 for a plain run or 300000 for a
`--base`/`--trust-base` run -- setting this key picks one number for every
invocation regardless of shape, the same way `--online-budget-ms` picks one
for a single run.

`acknowledgedLockfiles` lets one reviewed lockfile change through the
lockfile downgrade rule (see [Lockfile support](lockfile-support.md)). Each entry is
`LOCKFILE:BLOBID`: a root lockfile name and the full lowercase git blob id
of the exact bytes being acknowledged, so an entry never covers any other
version of the file. The refusal message prints the entries to add. They
are read only from the comparison side (the trust base, else the `--base`
ref, else HEAD for `--staged`), so they land on the base branch first, in
their own reviewed pull request. An acknowledgement affects that rule only:
every finding and every check still applies, and a run that uses one says
so in the `lockfile-downgrade-acknowledged` diagnostic. On a staged scan
(the pre-commit hook) the entries are read from HEAD, so they are committed
first, in a commit of their own. A lockfile path that is a symlink has no
identity to acknowledge. dep-guard 0.10.0 and earlier refuse a config that
contains this key, so it needs 0.10.1 or later.

`deny` lists packages this repository refuses, by name, scope or exact
version, each with a reason, and `denyUnreadLockfiles` decides whether a
pull-request run with a non-empty list exits 2 when it cannot read what a
project installs. `denyUnreadAcknowledged` lists `PATH:BLOBID` entries, each
accepting the exact bytes of one unread lockfile so that file alone no
longer exits 2 while every package.json that installs from it is unchanged
against the comparison side; it is read from the comparison side only, like
`acknowledgedLockfiles`, and is a separate key because it names any
lockfile path, not only a root one, and affects the deny list only. Unlike every other key, the deny list judges the whole
tree on every run, and nothing a change writes clears a deny finding:
`allow` and the baseline never do, and `ignorePaths` does only where nothing
installs. Which side's list a run applies differs by mode: a `--base` or
`--staged` run applies the union of the comparison side's list and the
working tree's, so a `--base` run reads the base ref's config on every run.
See [Deny list](deny-list.md) for the entry shape, what is matched, and what
the list cannot see.

Every key here, the baseline file beside it, and the scope pins in
`.npmrc`, are **control inputs**: they decide what dep-guard reports rather
than what dep-guard is looking at. On a pull-request run they are read from
the base ref, not from the branch under judgment, so a pull request cannot
loosen the gate in the commit the gate is weighing. See
[Pull-request mode](pull-request-mode.md).
