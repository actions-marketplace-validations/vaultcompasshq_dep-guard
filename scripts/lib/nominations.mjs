// Nominations: names a reviewed file puts forward for the popularity list,
// because dep-guard's own recorded runs reported them wrongly.
//
// A name on that list is never reported as a resemblance again, so getting
// a squat nominated would be a way to hide it. A nomination therefore grants
// nothing. On top of the two checks every candidate passes (the registry
// walk saw it, and it clears the download floor), a nominated name has to
// have been on npm for over a year, and anything the registry leaves out or
// answers oddly refuses the name. There is no "unknown, so accept" here.
//
// What this does not stop: a squat older than a year with bought or real
// downloads, a name parked years ago under a placeholder version that only
// lately got real code, a package whose maintainers changed last week while
// its old versions stayed up, and an established package taken over after
// it is listed. Review of the nomination is the only thing in the way of
// the first three, and nothing here is in the way of the last.
// renderReviewerNotes gives the reviewer a start: the listed names an
// accepted one is close to. That is information and never a refusal, since
// a nominated name is a near-miss of a listed one by definition.

// The built core's own distance and slip, the ones the typosquat rule uses,
// so a hint here and a finding there are measured the same way.
import { topNameSlip } from '../../packages/core/dist/checks/typosquat.js';
import { bandedDistance } from '../../packages/core/dist/levenshtein.js';

import { fetchJson } from './registry.mjs';
import { DEFAULT_DOWNLOAD_FLOOR } from './top-list.mjs';

const DAY_MS = 24 * 60 * 60 * 1000;

// "Over a year" is over 366 whole days, counted in UTC milliseconds. 365
// would accept a name a day early whenever the year holds a leap day.
export const NOMINATION_MIN_AGE_DAYS = 366;

// How long ago the measured week may have ended. The API's last week ends a
// day or two back; a week older than this is an answer about another time,
// and a figure from 2019 says nothing about who installs the name now.
// Counted from 00:00 UTC on the week's last day, the only instant its
// date-only form gives.
export const MAX_DOWNLOAD_WEEK_AGE_DAYS = 10;

// The grammar npm holds a new package name to. Upper case is out: a few old
// packages have it, and they have to reach the list from another source.
const NOMINABLE_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const MAX_NAME_LENGTH = 214;

export function isNominableName(name) {
  return typeof name === 'string' && name.length <= MAX_NAME_LENGTH && NOMINABLE_NAME.test(name);
}

function isUsableRun(run) {
  return typeof run === 'string' && /^[\x20-\x7e]{1,200}$/.test(run);
}

// One nomination a line: the name, white space, then the recorded run it
// came from. A name written twice stops the run, because the evidence holds
// one record per name and picking one of two would hide the other.
export function parseNominations(text) {
  const nominations = new Map();
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    const [, name, run] = /^(\S+)\s*(.*)$/.exec(line) ?? [null, line, ''];
    if (nominations.has(name)) {
      throw new Error(`${quote(name)} is nominated twice; keep one line for it`);
    }
    nominations.set(name, { name, run });
  }
  return [...nominations.values()];
}

// The registry writes every date as 2012-04-23T16:37:11.912Z. Only that form
// is read, and it has to survive a round trip: Date.parse takes a date with
// no zone as local time and rolls 30 February over into March.
export function parseRegistryInstant(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
    return null;
  }
  const ms = Date.parse(value);
  return Number.isNaN(ms) || new Date(ms).toISOString() !== value ? null : ms;
}

function own(object, key) {
  return object !== null && typeof object === 'object' && Object.hasOwn(object, key)
    ? object[key]
    : undefined;
}

class Refusal extends Error {}

// Redirects are not followed, so the answer always comes from the host that
// was asked. The status is all that is kept of a failure: the full message
// carries retry detail that would differ between two identical runs.
async function ask(service, url, fetchOptions) {
  try {
    return await fetchJson(url, { ...fetchOptions, redirect: 'manual' });
  } catch (err) {
    const why = typeof err?.status === 'number' ? `status ${err.status}` : 'no usable answer';
    throw new Refusal(`the ${service} request failed (${why})`);
  }
}

function readDownloads(payload, name, now) {
  if (own(payload, 'package') !== name) {
    throw new Refusal('the downloads answer is not about the name that was asked for');
  }
  const downloads = own(payload, 'downloads');
  if (!Number.isSafeInteger(downloads) || downloads < 0) {
    throw new Refusal('the downloads answer has no usable figure');
  }
  const windowStart = own(payload, 'start');
  const windowEnd = own(payload, 'end');
  const start = parseRegistryInstant(`${windowStart}T00:00:00.000Z`);
  const end = parseRegistryInstant(`${windowEnd}T00:00:00.000Z`);
  // Both ends are inclusive, so a week is six days from start to end.
  if (start === null || end === null || end - start !== 6 * DAY_MS || end > now) {
    throw new Refusal('the downloads answer does not cover one past week');
  }
  if (now - end > MAX_DOWNLOAD_WEEK_AGE_DAYS * DAY_MS) {
    throw new Refusal(
      `the downloads answer covers a week ending ${windowEnd}, over ${MAX_DOWNLOAD_WEEK_AGE_DAYS} days ago`
    );
  }
  return { downloads, windowStart, windowEnd };
}

// npm's placeholder for a name it seized after a malware or squat report. It
// keeps the original creation date, so age alone would let it through.
function isSecurityHolder(payload) {
  const latest = own(own(payload, 'dist-tags'), 'latest');
  const descriptions = [
    own(payload, 'description'),
    own(own(own(payload, 'versions'), latest), 'description'),
  ];
  return (
    (typeof latest === 'string' && latest.endsWith('-security')) ||
    descriptions.some(
      (text) => typeof text === 'string' && text.trim().toLowerCase() === 'security holding package'
    )
  );
}

function readAge(payload, name, now) {
  if (own(payload, 'name') !== name || own(payload, '_id') !== name) {
    throw new Refusal('the registry answer is not about the name that was asked for');
  }
  const time = own(payload, 'time');
  if (own(time, 'unpublished') !== undefined) {
    throw new Refusal('the package was unpublished');
  }
  if (isSecurityHolder(payload)) {
    throw new Refusal('npm holds this name for security reasons');
  }

  const created = own(time, 'created');
  const createdMs = parseRegistryInstant(created);
  if (createdMs === null) {
    throw new Refusal('the registry gives no usable creation date');
  }
  if (createdMs > now) {
    throw new Refusal('the registry gives a creation date in the future');
  }
  const isOldEnough = (ms) => now - ms > NOMINATION_MIN_AGE_DAYS * DAY_MS;
  if (!isOldEnough(createdMs)) {
    throw new Refusal(`first published ${created}, not over ${NOMINATION_MIN_AGE_DAYS} days ago`);
  }

  // `created`, and the dates of removed versions, outlive the versions
  // themselves. A name emptied and published again by somebody else would
  // pass on the first owner's age, so something installable has to be old.
  let oldest = null;
  let installable = 0;
  let deprecated = 0;
  const versions = own(payload, 'versions');
  for (const version of Object.keys(versions ?? {})) {
    // The registry describes each version with an object. Anything else in
    // its place is an answer this cannot read, and one such entry refuses
    // the name whatever the entries beside it say.
    const entry = own(versions, version);
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Refusal('the registry gives a version entry that is not an object');
    }
    // A deprecation notice is text, and npm withdraws one by setting it to
    // the empty string. Any other value is an answer this cannot read.
    const notice = own(entry, 'deprecated');
    if (notice !== undefined && typeof notice !== 'string') {
      throw new Refusal('the registry gives a deprecation notice that is not text');
    }
    installable += 1;
    deprecated += notice === undefined || notice === '' ? 0 : 1;
    // Every version that can still be installed needs a date. One without
    // is not taken for an old one: counted as live with no age, it would
    // let a version nobody can date keep a name from being all deprecated.
    const published = own(time, version);
    const ms = parseRegistryInstant(published);
    if (ms === null) {
      throw new Refusal('the registry gives no usable date for a version that can still be installed');
    }
    if (oldest === null || ms < oldest.ms) {
      oldest = { ms, published };
    }
  }
  if (oldest === null) {
    throw new Refusal('the registry gives no dated version that can still be installed');
  }
  if (!isOldEnough(oldest.ms)) {
    throw new Refusal(
      `oldest version still published ${oldest.published}, not over ${NOMINATION_MIN_AGE_DAYS} days ago`
    );
  }
  // A name its own maintainers tell everybody to stop installing is not one
  // to exempt for good. One version left without a notice is enough to pass:
  // which versions a project deprecates is for the reviewer to read.
  if (deprecated === installable) {
    throw new Refusal('all versions that can still be installed are deprecated');
  }
  return { created, oldestLiveVersion: oldest.published };
}

function byName(left, right) {
  const [a, b] = [String(left.name), String(right.name)];
  return a < b ? -1 : a > b ? 1 : 0;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Asks the registry about each nomination and returns { accepted, refused }.
// A refusal carries its reason, and one name's failure never decides
// another's. renderNominationLines does the sorting. Figures are always measured here: the download
// cache of a full pass holds bare numbers with no date and no name check.
export async function checkNominations({
  nominations,
  now,
  floor = DEFAULT_DOWNLOAD_FLOOR,
  registry,
  downloadsApi,
  aliases,
  fetchOptions,
  delayMs = 0,
}) {
  const nowMs = now.getTime();
  if (!Number.isFinite(nowMs)) {
    throw new Error('nominations need a valid clock to judge age against');
  }
  if (!Number.isFinite(floor)) {
    throw new Error('nominations need a numeric floor');
  }
  // A lower floor is a way to experiment with the ranked sources. It does
  // not reach a name somebody wrote down.
  const bar = Math.max(floor, DEFAULT_DOWNLOAD_FLOOR);

  const judge = async ({ name, run }) => {
    if (!isNominableName(name)) {
      throw new Refusal('not a name the registry accepts for a new package');
    }
    if (!isUsableRun(run)) {
      throw new Refusal('it does not say which recorded run it came from');
    }
    if (Object.hasOwn(aliases, name)) {
      throw new Refusal('it is on the alias list as a known confusion');
    }

    const path = encodeURIComponent(name);
    const downloadsUrl = `${downloadsApi}/downloads/point/last-week/${path}`;
    const usage = readDownloads(await ask('downloads', downloadsUrl, fetchOptions), name, nowMs);
    if (usage.downloads < bar) {
      throw new Refusal(`${usage.downloads} downloads in the week, under the floor of ${bar}`);
    }
    if (delayMs > 0) {
      await sleep(delayMs);
    }
    const age = readAge(await ask('registry', `${registry}/${path}`, fetchOptions), name, nowMs);
    return { name, run, ...usage, ...age };
  };

  const accepted = [];
  const refused = [];
  for (const nomination of nominations) {
    try {
      accepted.push(await judge(nomination));
    } catch (err) {
      if (!(err instanceof Refusal)) {
        throw err;
      }
      refused.push({ ...nomination, reason: err.message });
    }
    if (delayMs > 0) {
      await sleep(delayMs);
    }
  }
  return { accepted, refused };
}

// JSON quoting, with everything outside printable ASCII escaped, so a refused
// name cannot break the line it is on or pass for another name.
function quote(value) {
  return JSON.stringify(String(value ?? '')).replace(
    /[^\x20-\x7e]/g,
    (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`
  );
}

// One line per nomination, holding the figures as the registry gave them and
// the week they cover, so each can be asked for again by hand. No clock value
// is printed: the same answers give the same lines.
export function renderNominationLines({ accepted, refused }) {
  return [
    ...[...accepted]
      .sort(byName)
      .map(
        (entry) =>
          `accepted ${entry.name} downloads=${entry.downloads} ` +
          `week=${entry.windowStart}..${entry.windowEnd} created=${entry.created} ` +
          `oldest-live-version=${entry.oldestLiveVersion} run=${quote(entry.run)}`
      ),
    ...[...refused]
      .sort(byName)
      .map((entry) => `refused ${quote(entry.name)} because ${entry.reason}; run=${quote(entry.run)}`),
  ];
}

// One line per refused name that an ordinary source proposes as well.
// `sources` is a list of { label, names }: the label says where, in words
// that read after "is also". A name the ranking proposes is held to the walk
// and the floor only, so with its nomination line gone it could be listed
// with no age check at all. This says so; it refuses and accepts nothing.
export function renderRankingWarnings({ refused }, sources) {
  return [...refused].sort(byName).flatMap(({ name }) => {
    const where = sources.filter(({ names }) => names.includes(name)).map(({ label }) => label);
    return where.length === 0
      ? []
      : [
          `warning ${quote(name)} is also ${where.join(' and ')}: taking its nomination line out ` +
            'would let the ordinary ranking list it WITHOUT the age check, so a person has to ' +
            'judge this name before the list is rebuilt',
        ];
  });
}

// The names on the list that `name` is one edit away from (a character
// added, dropped or changed) or one swap of two neighbouring characters
// away from, in list order, so the most used comes first. The name itself
// is not its own neighbour. The typosquat rule knows more shapes than these
// two (separators, scopes); this is a hint for a reader, not the rule.
export function resemblingNames(name, listed) {
  return listed.filter(
    (other) =>
      other !== name &&
      (bandedDistance(name, other, 1) === 1 || topNameSlip(name, other) === 'transposition')
  );
}

// One or two lines per accepted nomination for whoever reviews it: whether
// the name is on the list already, and which listed names it is close to.
// A refused name gets no line here: its refusal is what there is to read.
// `listed` is the names of the list as shipped, or null when there is no
// list to read. Nothing here changes what is accepted.
export function renderReviewerNotes({ accepted }, listed) {
  if (accepted.length === 0) {
    return [];
  }
  if (listed === null) {
    return ['note there is no list to compare the accepted names with'];
  }
  const onList = new Set(listed);
  return [...accepted].sort(byName).flatMap(({ name }) => {
    const near = resemblingNames(name, listed);
    return [
      ...(onList.has(name) ? [`note ${name} is already on the list`] : []),
      near.length === 0
        ? `note ${name} resembles no other name on the list`
        : `note ${name} resembles ${near.length} name${near.length === 1 ? '' : 's'} on the list: ${near.join(', ')}`,
    ];
  });
}
