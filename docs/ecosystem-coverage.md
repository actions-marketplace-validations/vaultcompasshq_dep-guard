# Ecosystem coverage

| Ecosystem | Files read | Name checks | Lockfile checks |
|---|---|---|---|
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` (`yarn.lock`, `bun.lock` noted, not parsed) | unknown-package against the shipped corpus, and the registry with `--online`; typosquat against the shipped popularity list; registered-squat and asymmetry with `--online`. Judged: every added registry or alias manifest dependency (a line whose protocol moves into registry counts as added), and every added npm or pnpm lockfile entry that installs from a registry, whatever any manifest declares, anchored on its lockfile (0.17.0 claimed this but left out any entry whose name some manifest line carried, a `file:` or ignored one included; fixed after 0.17.0). "Added" is by install location: an npm entry at a packages-map path the comparison side did not have is added whatever other paths carry its name, and a changed entry's key is skipped only when the comparison side's entry at that same path installed the key's own package from a registry (pnpm, keyed by registry name, applies the same test to the earlier entries of the name). 0.18.0 paired entries by name and so left out a new nested registry entry beside an alias of the same key; fixed after 0.18.0. A manifest finding and a lockfile finding of one package under one rule are reported once, with both paths. For npm the name an entry installs is its key and, when it differs, its own `name` field (pnpm takes it from the key); the key is left out for that field only when an alias asks for it and nothing the entry states about its location disagrees; registered-squat does not send a lockfile-only name from a lockfile wholly new in the change, or on a run with no comparison side | tamper, install-script, publish-age (`--online`) |
| Python (PyPI) | requirements files, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` | unknown-package with `--online` only (PyPI existence; no corpus ships); typosquat against the repository's own Python names only | none: Python lockfiles are read for names; their hashes and sources are not judged. A git or url requirement is a `non-registry-source` finding, as for npm. Requirements pinned exactly are not a lockfile dep-guard compares |
| Go | none: `go.mod` and `go.sum` are not read by dep-guard | none | none |

Known false-positive class: typosquat lows on real, established packages
whose names sit one or two edits from a popular one. A lockfile carries
hundreds of transitive names, so judging them (0.17.0) surfaces more of
these: on vitest-dev/vitest, `flru`, `markdown-title` and `millify` are
real packages reported as low typosquats. Resemblance alone cannot tell a
sibling from a squat, which is why a resemblance match is low and outside
the default gate; `allow` silences a reviewed name. The one resemblance that
is medium and blocks by default is a single slipped keystroke (a swap of
neighbours or a doubled letter; not a missing letter) from one of the 500
most downloaded names, five characters or longer: none of the three vitest
names above is one, and across the pinned bench repositories no name was. A
real package that is such a slip and is not on the popularity list is
blocked until it is allowed. One sub-class
has a principled answer and is not reported: a published name under the
same npm scope as the name it resembles (`@unocss/preset-wind4` beside
`@unocss/preset-wind3`), since only the scope's owner can publish there.

In a workspace the same resemblance is found in every manifest that declares
the name. The text report prints it once, with the number of findings it
stands for, up to five of the paths (up to 50 when the findings block at the
run's `failOn`), and a count of the rest:

    LOW (7)
      typesync  [low]  typosquat  "typesync" is a near-miss of "typeson" (rank 15988). This is a resemblance only. dep-guard has no usage data for this name offline. Confirm the name is the package you meant to install. (7 findings in 7 manifests)
        - package.json
        - packages/a/package.json
        - packages/b/package.json
        - packages/c/package.json
        - packages/d/package.json
        and 2 more (--format json lists every finding)

Findings share an entry only when the severity, the name, the name it
resembles and the message are all the same. JSON and SARIF list every
finding with its own path and fingerprint, and the totals, the exit code and
the baseline count findings, not entries.

Every run that saw an ecosystem prints a `coverage:` block under the summary
(and under the `names:` line when there is one): per ecosystem, read or not
read, which checks ran, and which did not and why.

    coverage:
      npm: read, with a lockfile. Ran: unknown-package, typosquat, version-hygiene, dependency-confusion, non-registry-source, lockfile-tamper, install-script. Did not run: registered-squat and publish-age (they need --online).
      pypi: read (2 manifests, 0 lockfiles). Ran: typosquat against this repository's own Python names, non-registry-source. Did not run: unknown-package (it needs --online; no PyPI corpus ships), lockfile-tamper comparison and install-script (dep-guard reads npm and pnpm lockfiles only; Python lockfiles are read for names). All 9 requirements are pinned exactly; pinned requirements are not a lockfile dep-guard compares.
      go: not read. go.mod and go.sum are not read by dep-guard (2 files seen).

`lockfile-missing` is a note printed only for a `package.json` with no npm or
pnpm lockfile; a Python or Go repository is described by the block above
instead.

Every run that read a Python file prints a `names:` line under its summary,
and the JSON result carries the same counts under `run.ecosystems`:

    names: npm 3 checked (corpus, registry); pypi 5 of 7 checked for existence (PyPI); 2 not checked: 1 online budget spent, 1 PyPI unreachable; resemblance checked against this repository's own Python names; 1 url, path or vcs requirement excluded

An offline run with Python names also raises `pypi-names-not-checked`, which
says that only the offline name checks ran for them because online checks
were off for this run, names why (`--online` was not given and the config
does not set `"online": true`, or `--no-online` was given), and says what
turns the PyPI existence check on for that cause. On a `--trust-base` run it
advises `--online` only, since the config is read from the trust base. The
`names:` line under the summary says that only offline name checks ran. It is
a note: the exit code and the findings are unchanged.

Which Python files are read: `requirements.txt` and any `.txt` whose name
starts with `requirements` or ends in `requirements.txt`
(`requirements-dev.txt`, `dev-requirements.txt`), any `.txt` directly in a
directory named `requirements`, `requirements.in`, every file a `-r` or
`--requirement` line names (relative to the including file and resolved as
the operating system opens it: each symlinked directory on the path is
followed, and a `..` after one climbs out of the link's target; the result
must stay inside the repository; a file that is itself a symlink is noted and
not read, although pip would read it; at most eight includes deep, each file
once), `pyproject.toml` (`project.dependencies` and optional dependencies,
`build-system.requires`, `[dependency-groups]`, the poetry tables, the uv
and pdm dev tables, `[tool.uv.sources]`), `Pipfile`, a repository `uv.toml`
(index settings only), and the four Python lockfiles, read for names only.
A file named by `-c` is read, and its names are counted as constraints,
never checked: a constraint never installs a name by itself.

How a requirements line is read follows pip: a `name @ url` reference or a
line starting with a URL scheme pip accepts (`https:`, `http:`, `ftp:`,
`file:`, `git+`, `svn`, `hg+`, `bzr+`, `ssh:`) is a url or git dependency,
which the tamper check judges and the name checks exclude; then an archive
(`.whl`, `.zip`, `.tar.gz` and the rest of pip's list, case-insensitively)
or a path is excluded as `file`; `reqeusts.zip==1.0` is the PyPI project
`reqeusts-zip`, because a version specifier makes it a name. Every option
spelling pip accepts is read (`-r x`, `-rx`, `--requirement=x`, any unique
abbreviation of a long option), and a line that is neither a dependency nor
a recognised option, including one with an unexpanded `${VAR}`, is counted
and named in `requirements-line-unread` rather than dropped. A requirements
file that no pattern matches and no `-r` line reaches (one a workflow runs
as `pip install -r deps.txt`) is not read.

A `[tool.uv.sources]` entry applies only to the project that declares it
and, from a uv workspace root, to that root's `members`, read from the
trust base on a `--trust-base` run. As in uv, a project's own entry for a
name takes precedence over its workspace root's. A `path` or `editable`
source exempts a name only when its target is a project of that name this
run parsed, or an archive that exists in the tree and whose file name
carries that distribution name; a `workspace` source only when a member of
that name exists. A `git` or `url` source
makes the dependency a tamper subject. Even a confirmed exemption covers uv
only: `pip install .`, `uv build --no-sources` and every consumer of a
published package resolve the name from PyPI.

The deny list (see [Deny list](deny-list.md)) covers both ecosystems: a
bare entry is an npm name, and a `pypi:` entry a Python name in PEP 503
form, matched in every Python manifest and lockfile dep-guard reads and
against the distribution name a wheel or sdist file name carries. Python
entries are by name only; a `pypi:` entry takes no `versions`. A Python
manifest with requirements and no Python lockfile in its directory or above
counts as an install the list cannot read when the list has a `pypi:` entry
(`deny-lockfile-unread`, exit 2 on every pull-request run unless
`denyUnreadLockfiles` is `"note"`), and that includes a `requirements.txt`
pinned with hashes, which is not read as a lockfile. Go modules are not read.
