# Contributing to dep-guard

## Public repository hygiene

This repo is **public**. Never commit names, paths, or context from other
Vault & Compass products, private monorepos, or internal portfolio work.

**Do not put in committed files** (including tests, fixtures, docs, and
comments):

- Other product or venture names, or internal-only names for this one
- Absolute paths like `/Users/<name>/Projects/<other-app>/...`
- Session handoffs, planning notes, or other working-session artefacts
- Em dashes or en dashes. Prose and commit messages here are plain ASCII;
  write "note -- like this" with two hyphens instead.

**Use instead:** generic placeholders (`example-app`, `my-service`,
`acme-corp`) and describe the pattern, not the source.

Working notes stay in gitignored paths: `TODO.local.md`, `.local/`, and
anything else already listed in `.gitignore`. If a note needs a new local
home, add the pattern to `.gitignore` before writing the file, not after.

### What the guard checks

`pnpm lint` runs `scripts/check-public-hygiene.mjs` over every tracked file.
Before opening a PR, also read your own diff once for anything the guard
cannot see (below). The guard fails on four things:

- a token whose SHA-256 matches an entry in the blocklist. The blocklist
  holds hashes only. The plaintext it stands for is never written down in
  this repository, which is the point: a plaintext blocklist leaks exactly
  the names it exists to hide.
- an absolute home-directory path that runs through a `projects` directory,
  which is a local machine layout and has no business in a public tree.
- any other absolute path rooted somewhere per-machine: a home directory on
  either platform (`/Users`, `/home`), or a temporary directory
  (`/var/folders`, `/private`), such as a captured fixture carrying the path
  it was made in. Every one of the four roots takes the same rule: two or
  more segments under the root is a finding, one is not, so naming a root in
  prose is fine. The path is found only when a start of line, whitespace, an
  equals sign, a quote, an opening `[` or `(`, or a colon comes before the
  leading slash, or when it follows the `file://` of a file URL with an empty
  host, as in a Node stack trace. So an ordinary URL path is not a finding,
  because its slash follows a host name or a port, but a home-style path
  after `=`, `:`, `(` or `[` inside a URL is flagged; reword it. A Markdown
  link to a site path that begins with one of the four roots counts too;
  write the whole URL instead. Not found: a path whose first directory or
  user name under the root contains `:`, `)` or `]`.
- an em dash or an en dash.

A name written as two or three words is found from one entry, its words
joined with nothing: an entry for `madeup` finds "Made Up", `made-up`,
`made_up`, `madeUp` and `theMadeUpClient`. Not found: a name split across
two lines, a name of four or more words, one whose words are joined by an
escape (`Made%20Up`), one with other letters or digits fused to either side
where no change of case parts them, uppercase included (`MadeUp2`,
`madeups`, `xmadeup`, `XMadeUp`, `MADEUPX`; a capital after a lowercase
letter or a digit does part them, so `xMadeUp` is found), a name with inner
capitals buried in a longer camel-case identifier when the split breaks it
into more words than a run joins (an entry for `madeupco` misses
`theMaDeUpCoClient`), a one-word name that starts with a digit, and anything
in a file that is not UTF-8 or ASCII text. Two ordinary words that happen to
join into a blocked name are a finding too; reword or rename them.

A tracked symbolic link is read as its target path. A tracked file that
cannot be read (deleted in the working tree but still in the index, for
example) is an error, exit 2: a commit would still publish it.

Two files are allowlisted from the path checks (an internal workspace path, a
machine-specific absolute path), this one and the guard script itself, because
both have to show example paths. The allowlist never covers the blocked-token
scan or the dash rule: those run on every tracked file, this one included, and
a file's name is scanned too, since a file path is visible on a public tree
whether or not its contents are scanned.

### Commit messages and pull request text

A commit message and a pull request description are as public as a file, and
neither is a tracked file. Two more modes hold them to the same rules:

```
pnpm lint:commits                                        # commits on this branch that your origin/main does not have
node scripts/check-public-hygiene.mjs --commits <range>  # any git range; a single ref means all its history
node scripts/check-public-hygiene.mjs --text <file>      # any text file
```

`--commits` reads each commit's message and the name and address of its
author and committer. In a finding, line 1 is the author, line 2 the
committer, and the message starts at line 3. `pnpm lint:commits` is not part
of `pnpm lint`, and CI runs neither mode. Before you push, run `git fetch`
and then `pnpm lint:commits`, and reword a flagged commit before it is
pushed, because a pushed commit stays readable after it is replaced. Branch
names, tag messages and the message GitHub writes for a squash merge are not
read by any mode.

Write a pull request's title to one file and its description to another, run
`--text` on both before you open the pull request, and pass the description
with `gh pr create --body-file <file>`. A description is checked before it
is posted because an edited description keeps its earlier revisions. Do not
name a repository, an organisation or a product that is not public in
either, whether or not the blocklist knows it: the blocklist is a net, not
the rule.

Each command exits 0 when clean and 1 on a finding. It exits 2 when its
arguments, the range or the file cannot be read, and when a range names no
commits, so `pnpm lint:commits` exits 2 on a branch that adds nothing to
`origin/main`.

### Adding a blocklist entry without writing the plaintext

The guard's blocklist stores SHA-256 hashes of lowercased tokens, never the
plaintext, so a name can be blocked without the repository containing it.
For a name of two or three words, hash the words joined with nothing. To add
one:

```
node -e "const c=require('crypto');const t=process.argv[1];console.log(c.createHash('sha256').update(t.toLowerCase()).digest('hex'))" '<token>'
```

Paste the resulting hash into `BANNED_HASHES` in
`scripts/check-public-hygiene.mjs`, on its own line, alongside a comment
saying only that it is a hash and why -- never the token that produced it,
not even in the commit message. Add it to every repository in the family in
the same change: a blocklist that differs per repository protects the
intersection and advertises the difference, which is the same as not
protecting it at all.

The blocklist is not a secret. Each entry is a plain SHA-256 of a short
name, with nothing added to it, so anyone can hash a list of likely names
and see which ones match. What the hashes do is keep the names themselves
out of the text, so that reading or searching the repository does not show
them. Do not count on a hash to hide a name from someone who is guessing,
and do not write down anywhere public what an entry stands for.

### What the guard cannot check

Two things stay a human's job:

- **Whether prose reads as written by a person.** The guard checks
  characters and hashes, not voice. Read what you are about to commit.
- **Whether the repository narrates future product plans.** README,
  ARCHITECTURE, and code comments describe what dep-guard does today, not
  what it might become. Roadmap and planning material belongs in the
  gitignored local files above, not in tracked docs.

## Branches and merging

`main` is protected and requires a pull request; there is no direct push.
Work on a feature branch, open a PR, and let CI and review gate the merge.

## Local gates (the merge bar)

Run these before every commit, and all of them before opening a PR:

```
pnpm build
pnpm typecheck
pnpm test
pnpm lint
```

`pnpm lint` runs the public-repo hygiene guard above; it fails when it finds
a blocked token, a machine path, or a non-ASCII dash, and names the file and
line of each (the first path in a file, and one blocked-token finding a
line). It also runs `scripts/check-doc-citations.mjs`, which fails when a
doc that cites code by symbol (docs/pull-request-mode.md) cites a line
number instead. It does not check that a cited symbol exists.

## Nominating a name for the popularity list

`scripts/data/top-packages.txt` exempts every name in it from resemblance
findings, for good. Nothing is added to it by hand. When one of our own
recorded runs reports an established package as a near-miss of another, the
name can be nominated:

1. Add a line to `scripts/data/popularity-nominations.txt`: the npm name, a
   space, then the recorded run that reported it. Only a run on a repository
   this project picked can nominate a name. A request from a package's
   author, or from anybody on their behalf, cannot.
2. Run `node scripts/refresh-top-list.mjs --check-nominations` (after
   `pnpm build`). It prints one line per nomination, writes nothing, and
   exits 1 if any is refused. Under those lines it prints a `note` for each
   accepted name: whether the name is on the list already, and which listed
   names it is one edit or one swap of neighbouring characters away from. A
   note is information for the reviewer. It never refuses a name, since a
   nominated name is a near-miss of a listed one by definition.
3. Put that output in the pull request, notes included.

A nomination grants nothing. The name is accepted only if all of these hold:

- npm's downloads API reports at least 10,000 downloads in its last full
  week. `--floor` cannot lower this for a nomination. The week has to be
  seven days long and its last day no more than 10 days back, counted from
  00:00 UTC on that day: a figure for a week years ago is refused.
- It has been on npm for over 366 days, counted in UTC from both the
  registry's creation date and its oldest version that can still be
  installed. An age of exactly 366 days is refused.
- It is not on the alias list, was not unpublished, and is not a name npm
  holds for security reasons.
- At least one version that can still be installed is not deprecated. A
  deprecation notice that is not text refuses the name; an empty one counts
  as none, which is how npm withdraws a notice.

A missing figure or date, a date in the future, a failed request, a redirect
or an answer about another name refuses the nomination and says why. So does
a version entry that is not an object, and a version that can still be
installed with no usable date. When the
list itself is rebuilt with `--verify`, an accepted name also has to be in
the registry walk, and the accepted lines are written into the list's header.

A refused nomination stops `--verify`. The nominations are judged before
anything else in the run, and if any is refused the run exits 1 having
written nothing: no list, no candidates file, no measurement cache. It names
each refused nomination and the reason on stderr. A request that failed is a
reason to run it again; any other refusal stands until the line is taken out
of the nominations file in a reviewed change. `--verify` prints the same
`note` lines as `--check-nominations`, on stderr.

Taking the line out is not always the end of it. The ordinary ranking holds
a name to the registry walk and the floor, not to the age check. When a
refused name is also in the candidates file or on the list as it stands,
both modes print a `warning` line for it: with the nomination gone, the
next rebuild could list the name with no age check at all. Judge that name
yourself before the list is rebuilt. The comparison is with those two files
as they are on disk when the nominations are judged, which is before any
candidates are gathered, so a name only a fresh ranking would propose gets
no warning.

A nomination comes as its own pull request, apart from the rebuilt list.

### Reviewing a nomination

Check that the run is one we recorded and that the finding was wrong. Then
ask npm the same two questions, with a scoped name written as `@scope%2Fname`:

```
https://api.npmjs.org/downloads/point/last-week/<name>
https://registry.npmjs.org/<name>
```

The first gives the figure and the week it covers. The second gives
`time.created` and the date of each version. Then read the package itself:
who publishes it, what its repository is, and which popular name it is close
to.

That last step matters because the checks are a bar, not a proof. They do not
stop:

- a squat that has been up for over a year with bought downloads, or with
  real ones from people who mistyped the name
- an established package that somebody else takes over later. A listed name
  is never reported as a resemblance again, even then
- a young package that the ranking or the search sweep proposes. The age
  check applies to nominations only
- a parked name. Somebody published a placeholder such as `0.0.1` years ago
  and the first real version days ago. It is accepted, because the oldest
  version that can still be installed is old. Look at the dates of the
  versions, not only the oldest
- a package whose maintainers changed recently while its old versions are
  still up. Nothing here reads who publishes a name

The last two are yours to judge. No check here stands in for reading the
version history and the maintainers. The `note` lines say which listed names
the nominated one is close to, which is where to start: a name close to a
popular one that also looks parked or newly handed over is the case to turn
down.

## Findings log

[FINDINGS.md](./FINDINGS.md) is a durable, append-by-PR record of what
dep-guard actually did when run against real dependency changes, including
runs that caught nothing. Open a PR to append a row after you run it
against real code, your own or someone else's.
