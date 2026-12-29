import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from '@jest/globals';

import { ALIAS_SEED } from '../lib/aliases.mjs';
import {
  MAX_DOWNLOAD_WEEK_AGE_DAYS,
  NOMINATION_MIN_AGE_DAYS,
  checkNominations,
  isNominableName,
  parseNominations,
  parseRegistryInstant,
  renderNominationLines,
  renderRankingWarnings,
  renderReviewerNotes,
  resemblingNames,
} from '../lib/nominations.mjs';
import { DEFAULT_DOWNLOAD_FLOOR } from '../lib/top-list.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const REGISTRY = 'https://registry.test';
const DOWNLOADS_API = 'https://downloads.test';
const NOW = new Date('2026-12-23T12:00:00.000Z');
const DAY_MS = 24 * 60 * 60 * 1000;
const daysBefore = (days, extraMs = 0) =>
  new Date(NOW.getTime() - days * DAY_MS + extraMs).toISOString();

const OLD = '2017-03-04T05:06:07.089Z';
const WINDOW = { start: '2026-12-16', end: '2026-12-22' };

const point = (name, over = {}) => ({ downloads: 50_000, ...WINDOW, package: name, ...over });
const doc = (name, over = {}) => ({
  _id: name,
  name,
  'dist-tags': { latest: '1.0.0' },
  versions: { '1.0.0': {} },
  time: { created: OLD, modified: OLD, '1.0.0': OLD },
  ...over,
});

function response(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: `status ${status}`,
    headers: { get: () => null },
    json: async () => body,
  };
}

// A fake fetch, one level below fetchJson, so the real status, retry and
// redirect handling runs. `downloads` and `registry` are the bodies to
// answer with, or a function returning a response or throwing.
function fakeFetch({ downloads, registry } = {}) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    const isDownloads = url.startsWith(`${DOWNLOADS_API}/`);
    const name = decodeURIComponent(url.slice(url.lastIndexOf('/') + 1));
    const answer = isDownloads ? (downloads ?? point(name)) : (registry ?? doc(name));
    return typeof answer === 'function' ? answer(name, init) : response(answer);
  };
  impl.calls = calls;
  return impl;
}

function check(nominations, fetchImpl, over = {}) {
  return checkNominations({
    nominations: nominations.map((entry) =>
      typeof entry === 'string' ? { name: entry, run: 'dogfood run 7' } : entry
    ),
    now: NOW,
    floor: DEFAULT_DOWNLOAD_FLOOR,
    registry: REGISTRY,
    downloadsApi: DOWNLOADS_API,
    aliases: {},
    fetchOptions: { attempts: 1, fetchImpl, sleepImpl: async () => {} },
    ...over,
  });
}

async function refusal(answers, name = 'some-name') {
  const { accepted, refused } = await check([name], fakeFetch(answers));
  expect(accepted).toEqual([]);
  expect(refused).toHaveLength(1);
  expect(refused[0].name).toBe(name);
  return refused[0].reason;
}

describe('a nomination needs the floor and the age, never one of them', () => {
  it('accepts a name that passes both, with the evidence', async () => {
    const { accepted, refused } = await check(['some-name'], fakeFetch());
    expect(refused).toEqual([]);
    expect(accepted).toEqual([
      {
        name: 'some-name',
        run: 'dogfood run 7',
        downloads: 50_000,
        windowStart: '2026-12-16',
        windowEnd: '2026-12-22',
        created: OLD,
        oldestLiveVersion: OLD,
      },
    ]);
  });

  it('refuses a popular name that is under a year old', async () => {
    const young = daysBefore(100);
    const reason = await refusal({
      downloads: point('some-name', { downloads: 90_000_000 }),
      registry: doc('some-name', { time: { created: young, '1.0.0': young } }),
    });
    expect(reason).toMatch(/first published .* not over 366 days/);
  });

  it('refuses an old name that is under the floor', async () => {
    expect(await refusal({ downloads: point('some-name', { downloads: 12 }) })).toBe(
      '12 downloads in the week, under the floor of 10000'
    );
  });

  it('accepts exactly the floor and refuses one download less', async () => {
    const at = await check(['some-name'], fakeFetch({ downloads: point('some-name', { downloads: 10_000 }) }));
    expect(at.accepted).toHaveLength(1);
    expect(await refusal({ downloads: point('some-name', { downloads: 9_999 }) })).toMatch(/under the floor/);
  });

  it('refuses an age of exactly the minimum and accepts one millisecond more', async () => {
    expect(NOMINATION_MIN_AGE_DAYS).toBe(366);
    const exact = daysBefore(366);
    expect(
      await refusal({ registry: doc('some-name', { time: { created: exact, '1.0.0': exact } }) })
    ).toMatch(/not over 366 days/);

    const over = daysBefore(366, -1);
    const { accepted } = await check(
      ['some-name'],
      fakeFetch({ registry: doc('some-name', { time: { created: over, '1.0.0': over } }) })
    );
    expect(accepted).toHaveLength(1);
  });

  it('never accepts less than a calendar year, whichever side the leap day is on', async () => {
    // 29 February 2024 is inside this year, so 365 days after 1 June 2023 is
    // still 31 May 2024: a 365 day rule would accept it a day early.
    const created = '2023-06-01T00:00:00.000Z';
    const answers = { registry: doc('some-name', { time: { created, '1.0.0': created } }) };
    const downloads = point('some-name', { start: '2024-05-20', end: '2024-05-26' });
    const early = await check(['some-name'], fakeFetch({ ...answers, downloads }), {
      now: new Date('2024-05-31T23:59:59.999Z'),
    });
    expect(early.accepted).toEqual([]);
    const later = await check(['some-name'], fakeFetch({ ...answers, downloads }), {
      now: new Date('2024-06-01T00:00:00.001Z'),
    });
    expect(later.accepted).toHaveLength(1);
  });

  it('judges a republished name by its oldest version that can still be installed', async () => {
    // npm keeps the original created date, and the dates of removed
    // versions, after everything under a name has been replaced.
    const recent = daysBefore(20);
    const reason = await refusal({
      registry: doc('some-name', {
        versions: { '2.0.0': {} },
        time: { created: OLD, '1.0.0': OLD, '2.0.0': recent },
      }),
    });
    expect(reason).toMatch(/oldest version still published .* not over 366 days/);
  });

  it('does not let a caller lower the floor, or run without a clock', async () => {
    const low = fakeFetch({ downloads: point('some-name', { downloads: 9_999 }) });
    expect((await check(['some-name'], low, { floor: 1 })).accepted).toEqual([]);
    await expect(check(['some-name'], fakeFetch(), { floor: Number.NaN })).rejects.toThrow(/floor/);
    await expect(check(['some-name'], fakeFetch(), { now: new Date('nonsense') })).rejects.toThrow(/clock/);
  });
});

describe('missing or odd registry data refuses the name', () => {
  it.each([
    ['absent', undefined],
    ['null', null],
    ['a string', '50000'],
    ['negative', -1],
    ['a fraction', 50_000.5],
    ['past the safe integers', 1e300],
  ])('a download figure that is %s', async (_label, downloads) => {
    expect(await refusal({ downloads: point('some-name', { downloads }) })).toBe(
      'the downloads answer has no usable figure'
    );
  });

  it.each([
    ['absent', { start: undefined, end: undefined }],
    ['not dates', { start: 'last', end: 'week' }],
    ['a month long', { start: '2026-11-22', end: '2026-12-22' }],
    ['ending in the future', { start: '2026-12-25', end: '2026-12-31' }],
  ])('a measured week that is %s', async (_label, over) => {
    expect(await refusal({ downloads: point('some-name', over) })).toBe(
      'the downloads answer does not cover one past week'
    );
  });

  it.each([
    ['absent', undefined],
    ['null', null],
    ['a number', 1_488_603_967_089],
    ['not a date', 'long ago'],
    ['without a zone', '2017-03-04T05:06:07.089'],
    ['a day that does not exist', '2017-02-30T00:00:00.000Z'],
  ])('a creation date that is %s', async (_label, created) => {
    expect(await refusal({ registry: doc('some-name', { time: { created, '1.0.0': OLD } }) })).toBe(
      'the registry gives no usable creation date'
    );
  });

  it('a creation date in the future', async () => {
    expect(
      await refusal({
        registry: doc('some-name', { time: { created: '2030-01-01T00:00:00.000Z', '1.0.0': OLD } }),
      })
    ).toBe('the registry gives a creation date in the future');
  });

  it('no time record at all', async () => {
    expect(await refusal({ registry: doc('some-name', { time: undefined }) })).toBe(
      'the registry gives no usable creation date'
    );
  });

  it.each([
    ['no versions map', { versions: undefined }],
    ['an empty versions map', { versions: {} }],
  ])('%s', async (_label, over) => {
    expect(await refusal({ registry: doc('some-name', over) })).toBe(
      'the registry gives no dated version that can still be installed'
    );
  });

  const UNDATED = 'the registry gives no usable date for a version that can still be installed';

  it.each([
    ['no date for the one version', { versions: { '3.0.0': {} } }],
    ['a date only on an inherited key', { versions: { constructor: {} } }],
    [
      'no date for one version beside a dated, deprecated one',
      { versions: { '1.0.0': { deprecated: 'x' }, '9.9.9': {} } },
    ],
    [
      'a date that is not one for one version beside a dated one',
      { versions: { '1.0.0': {}, '1.1.0': {} }, time: { created: OLD, '1.0.0': OLD, '1.1.0': 'long ago' } },
    ],
  ])('%s', async (_label, over) => {
    expect(await refusal({ registry: doc('some-name', over) })).toBe(UNDATED);
  });

  it.each([
    ['null', null],
    ['text', 'deprecated'],
    ['a number', 7],
    ['a list', []],
  ])('a version entry that is %s, not an object', async (_label, entry) => {
    expect(await refusal({ registry: doc('some-name', { versions: { '1.0.0': entry } }) })).toBe(
      'the registry gives a version entry that is not an object'
    );
    // One odd entry is enough, beside any number of ordinary ones.
    expect(
      await refusal({
        registry: doc('some-name', {
          versions: { '1.0.0': {}, '1.1.0': entry },
          time: { created: OLD, '1.0.0': OLD, '1.1.0': OLD },
        }),
      })
    ).toBe('the registry gives a version entry that is not an object');
  });

  it.each([
    ['text', '1.0.0'],
    ['a list', [{}]],
  ])('a versions map that is %s', async (_label, versions) => {
    const { accepted } = await check(['some-name'], fakeFetch({ registry: doc('some-name', { versions }) }));
    expect(accepted).toEqual([]);
  });

  it('and still accepts an ordinary answer with several dated versions', async () => {
    const later = daysBefore(20);
    const { accepted, refused } = await check(
      ['some-name'],
      fakeFetch({
        registry: doc('some-name', {
          versions: { '1.0.0': { deprecated: 'use 2' }, '2.0.0': { description: 'fine' }, '2.0.1': { deprecated: '' } },
          time: { created: OLD, modified: later, '1.0.0': OLD, '2.0.0': later, '2.0.1': later },
        }),
      })
    );
    expect(refused).toEqual([]);
    expect(accepted.map((entry) => entry.oldestLiveVersion)).toEqual([OLD]);
  });

  it('a name whose versions were all unpublished', async () => {
    const time = { created: OLD, '1.0.0': OLD, unpublished: { time: OLD } };
    expect(await refusal({ registry: doc('some-name', { time }) })).toBe('the package was unpublished');
  });

  it.each([
    ['the description', { description: 'Security holding package' }],
    ['the latest version', { 'dist-tags': { latest: '0.0.1-security' } }],
    ['the latest version description', { versions: { '1.0.0': { description: 'security holding package' } } }],
  ])('a name npm has seized, going by %s', async (_label, over) => {
    expect(await refusal({ registry: doc('some-name', over) })).toBe('npm holds this name for security reasons');
  });

  it.each([null, [], 'text', 7])('a body that is %j', async (body) => {
    const notFor = 'is not about the name that was asked for';
    expect(await refusal({ downloads: () => response(body) })).toBe(`the downloads answer ${notFor}`);
    expect(await refusal({ registry: () => response(body) })).toBe(`the registry answer ${notFor}`);
  });

  it.each([
    ['a missing name', () => response({ error: 'not found' }, 404), 'status 404'],
    ['a server fault', () => response({}, 503), 'status 503'],
    [
      'a timeout',
      () => {
        throw new DOMException('timed out', 'TimeoutError');
      },
      'no usable answer',
    ],
    [
      'a body that is not JSON',
      () => ({
        ...response(null),
        json: async () => {
          throw new SyntaxError('Unexpected token');
        },
      }),
      'no usable answer',
    ],
  ])('%s, from either service', async (_label, answer, why) => {
    expect(await refusal({ downloads: answer })).toBe(`the downloads request failed (${why})`);
    expect(await refusal({ registry: answer })).toBe(`the registry request failed (${why})`);
  });

  it('a redirect, which is never followed', async () => {
    // Answers the way fetch does: a caller that did not ask for 'manual'
    // gets the other host's body instead of the redirect itself.
    const redirecting = (body) => (_name, init) =>
      init.redirect === 'manual' ? response(null, 302) : response(body);
    expect(await refusal({ downloads: redirecting(point('some-name')) })).toBe(
      'the downloads request failed (status 302)'
    );
    expect(await refusal({ registry: redirecting(doc('some-name')) })).toBe(
      'the registry request failed (status 302)'
    );
  });

  it.each(['other-name', 'Some-Name', 'some_name', ' some-name', undefined])(
    'an answer about %j instead',
    async (other) => {
      const notFor = 'is not about the name that was asked for';
      expect(await refusal({ downloads: point(other) })).toBe(`the downloads answer ${notFor}`);
      expect(await refusal({ registry: doc('some-name', { name: other }) })).toBe(`the registry answer ${notFor}`);
      expect(await refusal({ registry: doc('some-name', { _id: other }) })).toBe(`the registry answer ${notFor}`);
    }
  );

  it('and leaves the other names to be judged on their own', async () => {
    const downloads = (name) => (name === 'broken' ? response({}, 500) : response(point(name)));
    const { accepted, refused } = await check(['broken', 'fine'], fakeFetch({ downloads }));
    expect(accepted.map((entry) => entry.name)).toEqual(['fine']);
    expect(refused.map((entry) => entry.name)).toEqual(['broken']);
  });
});

describe('a nominated name cannot steer the request', () => {
  const HOSTILE = [
    '',
    '.',
    '..',
    '../-/v1/search',
    'a/b',
    '@scope',
    '@scope/',
    '@/name',
    '@scope/a/b',
    '@scope/../other',
    '@scope/.hidden',
    'name?x=1',
    'name#x',
    'name%2f..',
    'a,b',
    'a\\b',
    '//evil.test/x',
    'https://evil.test/x',
    '@evil.test:80/x',
    'na me',
    'name\n',
    'name\r',
    'JSONStream',
    'r\u0435act',
    '_private',
    '__proto__',
    'a'.repeat(215),
    undefined,
  ];

  it.each(HOSTILE)('refuses %j before any request', async (name) => {
    expect(isNominableName(name)).toBe(false);
    const fetchImpl = fakeFetch();
    const { accepted, refused } = await check([{ name, run: 'dogfood run 7' }], fetchImpl);
    expect(accepted).toEqual([]);
    expect(refused[0].reason).toBe('not a name the registry accepts for a new package');
    expect(fetchImpl.calls).toEqual([]);
  });

  it('asks about exactly the name, with a scope slash encoded', async () => {
    const fetchImpl = fakeFetch();
    const { accepted } = await check(['@scope/na.me', 'plain'], fetchImpl);
    expect(accepted).toHaveLength(2);
    expect(fetchImpl.calls.map((call) => call.url)).toEqual([
      `${DOWNLOADS_API}/downloads/point/last-week/%40scope%2Fna.me`,
      `${REGISTRY}/%40scope%2Fna.me`,
      `${DOWNLOADS_API}/downloads/point/last-week/plain`,
      `${REGISTRY}/plain`,
    ]);
  });

  it('refuses a known confusion before any request', async () => {
    const fetchImpl = fakeFetch();
    const { accepted, refused } = await check(['crossenv'], fetchImpl, { aliases: ALIAS_SEED });
    expect(accepted).toEqual([]);
    expect(refused[0].reason).toMatch(/alias list/);
    expect(fetchImpl.calls).toEqual([]);
  });

  it.each(['', undefined, 'run \u001b[2J', 'x'.repeat(201)])(
    'refuses a nomination whose recorded run is %j',
    async (run) => {
      const fetchImpl = fakeFetch();
      const { accepted, refused } = await check([{ name: 'some-name', run }], fetchImpl);
      expect(accepted).toEqual([]);
      expect(refused[0].reason).toMatch(/recorded run/);
      expect(fetchImpl.calls).toEqual([]);
    }
  );
});

describe('the download week has to be a recent one', () => {
  it('refuses a week that ended years ago, whatever its figure', async () => {
    const reason = await refusal({
      downloads: point('some-name', { start: '2019-01-01', end: '2019-01-07', downloads: 20_000 }),
    });
    expect(reason).toBe('the downloads answer covers a week ending 2019-01-07, over 10 days ago');
  });

  it('accepts a week whose last day began exactly 10 days ago and refuses one millisecond more', async () => {
    // The API gives dates with no time, so the 10 days run from 00:00 UTC on
    // the last day of the week. The clock is what moves by a millisecond.
    expect(MAX_DOWNLOAD_WEEK_AGE_DAYS).toBe(10);
    const downloads = point('some-name', { start: '2026-12-16', end: '2026-12-22' });
    const atLimit = new Date('2027-01-01T00:00:00.000Z');
    const at = await check(['some-name'], fakeFetch({ downloads }), { now: atLimit });
    expect(at.refused).toEqual([]);
    expect(at.accepted).toHaveLength(1);

    const past = await check(['some-name'], fakeFetch({ downloads }), {
      now: new Date(atLimit.getTime() + 1),
    });
    expect(past.accepted).toEqual([]);
    expect(past.refused[0].reason).toBe(
      'the downloads answer covers a week ending 2026-12-22, over 10 days ago'
    );
  });

  it('refuses a week that runs backwards', async () => {
    expect(
      await refusal({ downloads: point('some-name', { start: '2026-12-22', end: '2026-12-16' }) })
    ).toBe('the downloads answer does not cover one past week');
  });
});

describe('a name has to have something old and something not deprecated to install', () => {
  it('refuses a name created long ago whose only installable version is 3 days old', async () => {
    const recent = daysBefore(3);
    const reason = await refusal({
      registry: doc('some-name', {
        'dist-tags': { latest: '3.0.0' },
        versions: { '3.0.0': {} },
        time: { created: OLD, '0.0.1': OLD, '1.0.0': OLD, '2.0.0': OLD, '3.0.0': recent },
      }),
    });
    expect(reason).toBe(`oldest version still published ${recent}, not over 366 days ago`);
  });

  it('accepts the same name once an old version can still be installed, and says which date counted', async () => {
    const recent = daysBefore(3);
    const { accepted, refused } = await check(
      ['some-name'],
      fakeFetch({
        registry: doc('some-name', {
          'dist-tags': { latest: '3.0.0' },
          versions: { '3.0.0': {}, '0.0.1': {} },
          time: { created: OLD, '0.0.1': OLD, '3.0.0': recent },
        }),
      })
    );
    expect(refused).toEqual([]);
    expect(accepted[0].oldestLiveVersion).toBe(OLD);
  });

  it('refuses a name whose every installable version is deprecated', async () => {
    const reason = await refusal({
      registry: doc('some-name', {
        versions: { '1.0.0': { deprecated: 'no longer maintained' }, '1.1.0': { deprecated: 'use another' } },
        time: { created: OLD, '1.0.0': OLD, '1.1.0': OLD },
      }),
    });
    expect(reason).toBe('all versions that can still be installed are deprecated');
  });

  it('accepts a name with one version that is not deprecated among deprecated ones', async () => {
    const { accepted, refused } = await check(
      ['some-name'],
      fakeFetch({
        registry: doc('some-name', {
          versions: {
            '1.0.0': { deprecated: 'no longer maintained' },
            '1.1.0': {},
            '1.2.0': { deprecated: 'broken build' },
          },
          time: { created: OLD, '1.0.0': OLD, '1.1.0': OLD, '1.2.0': OLD },
        }),
      })
    );
    expect(refused).toEqual([]);
    expect(accepted).toHaveLength(1);
  });

  it('reads an empty deprecation notice as none, which is how npm withdraws one', async () => {
    const { accepted } = await check(
      ['some-name'],
      fakeFetch({ registry: doc('some-name', { versions: { '1.0.0': { deprecated: '' } } }) })
    );
    expect(accepted).toHaveLength(1);
  });

  it.each([[false], [true], [0], [null], [{ reason: 'x' }], [['x']]])(
    'refuses a deprecation notice that is %j, not text, even beside a clean version',
    async (deprecated) => {
      const reason = await refusal({
        registry: doc('some-name', {
          versions: { '1.0.0': {}, '1.1.0': { deprecated } },
          time: { created: OLD, '1.0.0': OLD, '1.1.0': OLD },
        }),
      });
      expect(reason).toBe('the registry gives a deprecation notice that is not text');
    }
  );
});

describe('what the reviewer is told about an accepted name', () => {
  const listed = ['react', 'lodash', 'lodas', 'lodahs-extra', 'express'];

  it('finds the listed names one edit or one swap of neighbours away, in list order', () => {
    expect(resemblingNames('lodahs', listed)).toEqual(['lodash', 'lodas']);
    expect(resemblingNames('reac', listed)).toEqual(['react']);
    expect(resemblingNames('expresss', listed)).toEqual(['express']);
    expect(resemblingNames('rwact', listed)).toEqual(['react']);
  });

  it('finds none for a name with no neighbour, and never the name itself', () => {
    expect(resemblingNames('far-away-name', listed)).toEqual([]);
    expect(resemblingNames('express', listed)).toEqual([]);
    expect(resemblingNames('lodsah', ['lodahs'])).toEqual([]);
  });

  it('writes one line a name, sorted, and never turns a neighbour into a refusal', async () => {
    const result = await check(['lodahs', 'far-away-name', 'express'], fakeFetch());
    expect(result.refused).toEqual([]);
    expect(renderReviewerNotes(result, listed)).toEqual([
      'note express is already on the list',
      'note express resembles no other name on the list',
      'note far-away-name resembles no other name on the list',
      'note lodahs resembles 2 names on the list: lodash, lodas',
    ]);
  });

  it('says so when there is no list to compare with, and nothing when nothing was accepted', async () => {
    const result = await check(['lodahs'], fakeFetch());
    expect(renderReviewerNotes(result, null)).toEqual([
      'note there is no list to compare the accepted names with',
    ]);
    expect(renderReviewerNotes({ accepted: [], refused: [] }, listed)).toEqual([]);
  });

  it('gives no hint for a refused name, beside an accepted one or alone', async () => {
    // "lodas" is one edit from lodash and on the list: a hint would have a
    // lot to say about it, and a refused name gets none.
    const young = daysBefore(100);
    const result = await check(
      ['lodas', 'far-away-name'],
      fakeFetch({
        registry: (name) =>
          response(name === 'lodas' ? doc(name, { time: { created: young, '1.0.0': young } }) : doc(name)),
      })
    );
    expect(result.refused.map((entry) => entry.name)).toEqual(['lodas']);
    expect(renderReviewerNotes(result, listed)).toEqual([
      'note far-away-name resembles no other name on the list',
    ]);
    expect(renderReviewerNotes({ accepted: [], refused: result.refused }, listed)).toEqual([]);
    expect(renderReviewerNotes({ accepted: [], refused: result.refused }, null)).toEqual([]);
  });
});

describe('a refused name the ordinary sources also propose', () => {
  const refused = [
    { name: 'zeta', run: 'r', reason: 'x' },
    { name: 'alpha', run: 'r', reason: 'x' },
    { name: 'nowhere', run: 'r', reason: 'x' },
  ];
  const tail =
    'taking its nomination line out would let the ordinary ranking list it WITHOUT the age check, ' +
    'so a person has to judge this name before the list is rebuilt';

  it('is named once, sorted, with every place it was found', () => {
    const sources = [
      { label: 'in the candidates file', names: ['alpha', 'other'] },
      { label: 'on the list as it stands', names: ['zeta', 'alpha'] },
    ];
    expect(renderRankingWarnings({ accepted: [], refused }, sources)).toEqual([
      `warning "alpha" is also in the candidates file and on the list as it stands: ${tail}`,
      `warning "zeta" is also on the list as it stands: ${tail}`,
    ]);
  });

  it('says nothing when no source has the name, or there is no source, or the name was accepted', () => {
    expect(renderRankingWarnings({ accepted: [], refused }, [{ label: 'on the list', names: ['other'] }])).toEqual([]);
    expect(renderRankingWarnings({ accepted: [], refused }, [])).toEqual([]);
    expect(
      renderRankingWarnings({ accepted: [{ name: 'alpha' }], refused: [] }, [{ label: 'on the list', names: ['alpha'] }])
    ).toEqual([]);
  });

  it('keeps a hostile name on one line of plain ASCII', () => {
    const name = 'x\r\ny\u202e';
    const [line] = renderRankingWarnings({ accepted: [], refused: [{ name }] }, [{ label: 'on the list', names: [name] }]);
    expect(line.startsWith('warning "x\\r\\ny\\u202e" is also on the list: ')).toBe(true);
  });
});

describe('parseRegistryInstant', () => {
  it('reads the one form the registry writes, as UTC', () => {
    expect(parseRegistryInstant('2012-04-23T16:37:11.912Z')).toBe(Date.UTC(2012, 3, 23, 16, 37, 11, 912));
    expect(parseRegistryInstant('2012-04-23')).toBe(null);
    expect(parseRegistryInstant('2012-04-23T16:37:11.912+02:00')).toBe(null);
  });
});

describe('the nomination file', () => {
  it('reads a name and the run it came from, and skips comments', () => {
    expect(parseNominations('# header\n\nmillify  dogfood run 7, case 3\nbare\n')).toEqual([
      { name: 'millify', run: 'dogfood run 7, case 3' },
      { name: 'bare', run: '' },
    ]);
  });

  it('stops on a name written twice, so one name has one record', () => {
    expect(() => parseNominations('a run 1\nb run 1\na run 2\n')).toThrow(/"a" is nominated twice/);
  });

  it('as checked in, holds only entries that could be judged', () => {
    const text = readFileSync(path.join(REPO_ROOT, 'scripts', 'data', 'popularity-nominations.txt'), 'utf8');
    const entries = parseNominations(text);
    expect(entries.filter(({ name, run }) => !isNominableName(name) || run === '')).toEqual([]);
    expect(entries.filter(({ name }) => Object.hasOwn(ALIAS_SEED, name))).toEqual([]);
  });
});

describe('the report', () => {
  const names = ['zeta', '@b/one', 'alpha', 'Bad'];

  it('is sorted and identical whatever order the file is in', async () => {
    const first = renderNominationLines(await check(names, fakeFetch()));
    const second = renderNominationLines(await check([...names].reverse(), fakeFetch()));
    expect(second).toEqual(first);
    const evidence =
      'downloads=50000 week=2026-12-16..2026-12-22 ' +
      `created=${OLD} oldest-live-version=${OLD} run="dogfood run 7"`;
    expect(first).toEqual([
      `accepted @b/one ${evidence}`,
      `accepted alpha ${evidence}`,
      `accepted zeta ${evidence}`,
      'refused "Bad" because not a name the registry accepts for a new package; run="dogfood run 7"',
    ]);
  });

  it('keeps a hostile name on one line of plain ASCII', () => {
    const lines = renderNominationLines({
      accepted: [],
      refused: [{ name: 'x\r\ny\u202e\u0435', run: undefined, reason: 'r' }],
    });
    expect(lines).toEqual(['refused "x\\r\\ny\\u202e\\u0435" because r; run=""']);
  });
});
