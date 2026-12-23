import { describe, expect, it } from 'vitest';
import { clinicIdOf, keyPair, newCareFile, newClinic, nextFileVersion, nextVersion, sealTo, type KeyPair } from '../backbone.js';
import {
  fileStart, invitationText, isStartCheck, linkVersion, openClinicKeys, openFileKeys, readCheck, readInvitation, sealClinicKeysTo, sealToMembers, sealVersionsTo, startCheck, startMark, uncheckedOf,
  UncheckedKeyError, type SealedVersion,
} from '../key-chain.js';
import { fileRecoveryBody } from '../member-keys.js';
import { toB64, type Sodium } from '../sodium.js';
import { sodium } from './sodium.js';

/** Which versions of a key a device believes (Spine's backbone guide), against a Spine that hands out keys it made. Every name and id is invented. */
const CLINIC = 'clinic-0123456789abcdef';
const nobody = (kp: KeyPair, id = 'me') => ({ [id]: kp.publicKey });

/** A clinic with three versions of its key, all sealed to its owner as Spine gives them back. */
const threeVersions = (s: Sodium) => {
  const c = newClinic(s, 'Cabinet Exemplu');
  const CLINIC = c.clinic;
  const me = [{ id: 'me', public_key: c.me.publicKey }], paper = { publicKey: c.recovery.publicKey, kept: c.recovery.publicKey };
  const v2 = nextVersion(s, CLINIC, 2, { version: 1, key: c.k }, me, nobody(c.me), paper);
  const v3 = nextVersion(s, CLINIC, 3, { version: 2, key: v2.k }, me, nobody(c.me), paper);
  const given: SealedVersion[] = [{ version: 1, wrapped: c.body.wrapped }, ...[v2, v3].map(v => ({ version: v.body.version, wrapped: v.body.wrapped[0]!.wrapped, link: v.body.link }))];
  const forPaper: SealedVersion[] = [{ version: 1, wrapped: c.body.recovery_wrapped }, ...[v2, v3].map(v => ({ version: v.body.version, wrapped: v.body.recovery_wrapped, link: v.body.link }))];
  return { CLINIC, c, v2, v3, given, forPaper, paper, me };
};

describe('the versions of a clinic\'s key', () => {
  it('opens every version from the first, for a member by their mark and for the owner\'s new device by the paper\'s', async () => {
    const s = await sodium();
    const { CLINIC, c, v2, v3, given, forPaper } = threeVersions(s);
    const mine = openClinicKeys(s, CLINIC, c.me, given, 3, c.body.start_mark);
    expect(mine.problem).toBeNull();
    expect(mine.latest).toEqual({ version: 3, key: v3.k });
    expect([...mine.keys]).toEqual([[1, c.k], [2, v2.k], [3, v3.k]]);
    expect(openClinicKeys(s, CLINIC, c.recovery, forPaper, 3, c.body.recovery_mark).latest?.key).toEqual(v3.k);
    // The order Spine lists them in changes nothing.
    expect(openClinicKeys(s, CLINIC, c.me, [...given].reverse(), 3, c.body.start_mark).latest?.version).toBe(3);
  });

  it('refuses a version Spine made and sealed to the member, whatever proof it puts beside it', async () => {
    const s = await sodium();
    const { CLINIC, c, v2, v3, given } = threeVersions(s);
    const theirs = s.crypto_secretbox_keygen(), other = s.crypto_secretbox_keygen();
    const wrapped = sealTo(s, theirs, c.me.publicKey);
    const links = [undefined, null, given[2]!.link, given[1]!.link, linkVersion(s, { clinic: CLINIC }, 3, theirs, { version: 2, key: other }), { follows: 3, proof: given[2]!.link!.proof }, { follows: 9, proof: '' }];
    for (const link of links) {
      const opened = openClinicKeys(s, CLINIC, c.me, [given[0]!, given[1]!, { version: 3, wrapped, ...(link !== undefined ? { link } : {}) }], 3, c.body.start_mark);
      expect(opened.latest).toBeNull();
      expect(opened.problem).toEqual({ why: 'link', version: 3 });
      // What came before still reads.
      expect([...opened.keys.keys()]).toEqual([1, 2]);
    }
    // A proof is for one clinic, one version and one file: moved, it holds nothing.
    expect(openClinicKeys(s, 'another-clinic-of-the-app', c.me, given, 3, c.body.start_mark).problem).toEqual({ why: 'start', version: 1 });
    expect(openClinicKeys(s, CLINIC, c.me, [given[0]!, { version: 2, wrapped: sealTo(s, v3.k, c.me.publicKey), link: given[2]!.link }], 2, c.body.start_mark).problem).toEqual({ why: 'link', version: 2 });
    expect(v2.body.link.follows).toBe(1);
  });

  it('refuses a first version that is not the one the mark was made for, or with no mark: nothing is trusted because it came first', async () => {
    const s = await sodium();
    const { CLINIC, c, given } = threeVersions(s);
    const theirs = s.crypto_secretbox_keygen();
    const fake = [{ version: 1, wrapped: sealTo(s, theirs, c.me.publicKey) }];
    expect(openClinicKeys(s, CLINIC, c.me, fake, 1, c.body.start_mark)).toMatchObject({ latest: null, problem: { why: 'start', version: 1 } });
    for (const mark of [null, undefined, '', c.body.recovery_mark, startMark(s, keyPair(s), startCheck(s, CLINIC, theirs))]) {
      const opened = openClinicKeys(s, CLINIC, c.me, fake, 1, mark);
      expect([opened.latest, opened.keys.size, opened.problem?.why]).toEqual([null, 0, 'start']);
      expect(openClinicKeys(s, CLINIC, c.me, given, 3, mark).problem?.why).toBe('start');
    }
  });

  it('says a version is missing, not forged, when the member was not given it or the one before', async () => {
    const s = await sodium();
    const { CLINIC, c, v3, given, me, paper } = threeVersions(s);
    expect(openClinicKeys(s, CLINIC, c.me, [given[0]!, given[1]!], 3, c.body.start_mark).problem).toEqual({ why: 'missing', version: 3 });
    expect(openClinicKeys(s, CLINIC, c.me, [given[0]!, given[2]!], 3, c.body.start_mark).problem).toEqual({ why: 'missing', version: 2 });
    // However far back it is: a fourth version that follows the third is not a forgery because the second was not given.
    const v4 = nextVersion(s, CLINIC, 4, { version: 3, key: v3.k }, me, nobody(c.me), paper);
    const fourth = { version: 4, wrapped: v4.body.wrapped[0]!.wrapped, link: v4.body.link };
    expect(openClinicKeys(s, CLINIC, c.me, [given[0]!, given[2]!, fourth], 4, c.body.start_mark).problem).toEqual({ why: 'missing', version: 2 });
    // One that follows a forged version is no better than it, and the forged one is named.
    expect(openClinicKeys(s, CLINIC, c.me, [given[0]!, { ...given[1]!, link: { follows: 1, proof: 'x' } }, given[2]!, fourth], 4, c.body.start_mark).problem).toEqual({ why: 'link', version: 2 });
    expect(openClinicKeys(s, CLINIC, c.me, [given[2]!], 3, c.body.start_mark).problem).toEqual({ why: 'missing', version: 1 });
  });

  it('goes on past a version that does not hold: the next one follows the last that does', async () => {
    const s = await sodium();
    const { CLINIC, c, v2, given, me, paper } = threeVersions(s);
    const bad = { version: 3, wrapped: sealTo(s, s.crypto_secretbox_keygen(), c.me.publicKey) };
    const v4 = nextVersion(s, CLINIC, 4, { version: 2, key: v2.k }, me, nobody(c.me), paper);
    const opened = openClinicKeys(s, CLINIC, c.me, [given[0]!, given[1]!, bad, { version: 4, wrapped: v4.body.wrapped[0]!.wrapped, link: v4.body.link }], 4, c.body.start_mark);
    expect(opened.latest).toEqual({ version: 4, key: v4.k });
    expect([...opened.keys.keys()]).toEqual([1, 2, 4]);
    // Named, though the latest holds: records may be under it.
    expect(opened.without).toEqual([3]);
    expect(() => linkVersion(s, { clinic: CLINIC }, 3, v4.k, { version: 3, key: v2.k })).toThrow(/earlier/);
  });
});

describe('one clinic\'s key shown as another\'s', () => {
  it('is refused: the check code and so the mark name the clinic, whose id the owner\'s device makes itself', async () => {
    const s = await sodium();
    // Someone who works at two clinics of the app: a Spine that lied answers for the second with everything of the first, whose key someone it works with holds.
    const a = newClinic(s, 'Cabinet Unu'), b = newClinic(s, 'Cabinet Doi');
    const given = [{ version: 1, wrapped: a.body.wrapped }];
    expect(openClinicKeys(s, a.clinic, a.me, given, 1, a.body.start_mark).latest?.key).toEqual(a.k);
    expect(openClinicKeys(s, b.clinic, a.me, given, 1, a.body.start_mark)).toMatchObject({ latest: null, problem: { why: 'start', version: 1 } });
    expect(a.clinic).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(clinicIdOf(s, a.body)).toBe(a.clinic);
    // An id that could make two messages read the same is none of Spine's.
    expect(() => fileStart(s, a.clinic, 'file\n', a.k)).toThrow(/not an id/);
  });
});

describe('a new member, and one who lost their device', () => {
  it('makes their mark from the check code the invitation came with, and opens the clinic\'s keys once they are given', async () => {
    const s = await sodium();
    const { CLINIC, c, v3, given } = threeVersions(s);
    const code = 'AbCdEfGhIjKlMnOpQrStUv_-';
    const handed = readInvitation(` ${invitationText(code, c.check)}\n`);
    expect(handed).toEqual({ code, check: c.check });
    const ana = keyPair(s);
    const mark = startMark(s, ana, handed!.check);
    const keys = openClinicKeys(s, CLINIC, c.me, given, 3, c.body.start_mark).keys;
    const to = { id: 'ana', public_key: ana.publicKey };
    const bodies = sealClinicKeysTo(s, keys, to, { ana: ana.publicKey });
    expect(bodies.map(b => [b.version, b.public_key])).toEqual([1, 2, 3].map(v => [v, ana.publicKey]));
    const hers = bodies.map(b => ({ ...b, link: given.find(g => g.version === b.version)!.link }));
    expect(openClinicKeys(s, CLINIC, ana, hers, 3, mark).latest?.key).toEqual(v3.k);
    // Typed by hand, as a colleague reads it out: case, spaces and dashes aside.
    const typed = c.check.toLowerCase().replace(/-/g, ' ');
    expect(readCheck(typed)).toBe(c.check);
    expect(startMark(s, ana, typed)).toBe(mark);
    expect([isStartCheck(s, CLINIC, typed, c.k), isStartCheck(s, CLINIC, typed, v3.k)]).toEqual([true, false]);
  });

  it('refuses an invitation with no check code, or one cut short', async () => {
    const s = await sodium();
    for (const t of ['', 'AbCdEfGhIjKlMnOpQrStUv_-', 'AbCdEfGhIjKlMnOpQrStUv_-.', 'AbCdEfGhIjKlMnOpQrStUv_-.0123456789ABCDE', 'AbCdEfGhIjKlMnOpQrStUv_-.0123456789ABCDEU']) expect(readInvitation(t)).toBeNull();
    expect(() => startMark(s, keyPair(s), 'short')).toThrow(/check code/);
  });
});

describe('the versions of a care file\'s key', () => {
  it('opens from the new printed key when copies sealed to an earlier one are beside it', async () => {
    const s = await sodium();
    const ana = keyPair(s), old = keyPair(s), now = keyPair(s), at = { clinic: CLINIC, file: 'care-file-3' };
    const to = [{ id: 'ana', public_key: ana.publicKey }], checked = { ana: ana.publicKey }, paper = { publicKey: old.publicKey, kept: old.publicKey };
    const f1 = newCareFile(s, ['ana'], to, checked, paper), f2 = nextFileVersion(s, at, 2, { version: 1, key: f1.f }, to, checked, paper);
    const again = fileRecoveryBody(s, [{ version: 1, f: f1.f }, { version: 2, f: f2.f }], { publicKey: now.publicKey, kept: now.publicKey, set: 2 });
    const recovery = [
      { version: 1, wrapped: f1.body.recovery_wrapped, recovery_set: 1 }, { ...again.keys[0]!, recovery_set: 2 },
      { version: 2, wrapped: f2.body.recovery_wrapped, link: f2.body.link, recovery_set: 1 }, { ...again.keys[1]!, link: f2.body.link, recovery_set: 2 },
    ];
    for (const pair of [old, now]) expect(openFileKeys(s, at, pair, recovery, 2, fileStart(s, at.clinic, at.file, f1.f)).latest).toEqual({ version: 2, key: f2.f });
  });

  it('opens them from the start kept in the app\'s own record, and refuses a file\'s key Spine made', async () => {
    const s = await sodium();
    const ana = keyPair(s), printed = keyPair(s).publicKey, paper = { publicKey: printed, kept: printed }, file = 'care-file-1', at = { clinic: CLINIC, file };
    const to = [{ id: 'ana', public_key: ana.publicKey }], checked = { ana: ana.publicKey };
    const f1 = newCareFile(s, ['ana'], to, checked, paper);
    const start = fileStart(s, CLINIC, file, f1.f);
    const f2 = nextFileVersion(s, at, 2, { version: 1, key: f1.f }, to, checked, paper);
    const given = [{ version: 1, wrapped: f1.body.keys[0]!.wrapped }, { version: 2, wrapped: f2.body.keys[0]!.wrapped, link: f2.body.link }];
    expect(openFileKeys(s, at, ana, given, 2, start).latest).toEqual({ version: 2, key: f2.f });
    const theirs = s.crypto_secretbox_keygen();
    expect(openFileKeys(s, at, ana, [{ version: 1, wrapped: sealTo(s, theirs, ana.publicKey) }], 1, start).problem?.why).toBe('start');
    expect(openFileKeys(s, at, ana, given, 2, null).problem?.why).toBe('start');
    expect(openFileKeys(s, at, ana, [given[0]!, { version: 2, wrapped: sealTo(s, theirs, ana.publicKey), link: f2.body.link }], 2, start).problem?.why).toBe('link');
    // One patient's file in another's place: its key is not the one the record names.
    expect(openFileKeys(s, { clinic: CLINIC, file: 'care-file-2' }, ana, given, 2, start).problem?.why).toBe('start');
  });
});

describe('whom a key is sealed to', () => {
  it('seals to no recovery key but the one the clinic\'s people keep, whatever Spine shows', async () => {
    const s = await sodium();
    const c = newClinic(s, 'Cabinet Exemplu'), theirs = keyPair(s).publicKey, to = [{ id: 'me', public_key: c.me.publicKey }], follows = { version: 1, key: c.k };
    for (const recovery of [{ publicKey: theirs, kept: c.recovery.publicKey }, { publicKey: '', kept: '' }]) {
      expect(() => nextVersion(s, c.clinic, 2, follows, to, nobody(c.me), recovery)).toThrow(UncheckedKeyError);
      expect(() => newCareFile(s, ['me'], to, nobody(c.me), recovery)).toThrow(UncheckedKeyError);
      expect(() => nextFileVersion(s, { clinic: c.clinic, file: 'care-1' }, 2, follows, to, nobody(c.me), recovery)).toThrow(UncheckedKeyError);
      expect(() => fileRecoveryBody(s, [{ version: 1, f: c.k }], recovery)).toThrow(UncheckedKeyError);
    }
  });

  it('seals to a checked key only, and says whose was not', async () => {
    const s = await sodium();
    const ana = keyPair(s), bogdan = keyPair(s), theirs = keyPair(s);
    const members = [{ id: 'ana', public_key: ana.publicKey }, { id: 'bogdan', public_key: theirs.publicKey }, { id: 'toString', public_key: theirs.publicKey }];
    const checked = { ana: ana.publicKey, bogdan: bogdan.publicKey };
    expect(uncheckedOf(members, checked).map(m => m.id)).toEqual(['bogdan', 'toString']);
    const k = s.crypto_secretbox_keygen();
    try { sealToMembers(s, k, members, checked); expect.unreachable(); } catch (err) { expect(err).toBeInstanceOf(UncheckedKeyError); expect((err as UncheckedKeyError).members).toEqual(['bogdan', 'toString']); }
    expect(() => sealVersionsTo(s, new Map([[1, k]]), members[1]!, checked)).toThrow(UncheckedKeyError);
    expect(sealToMembers(s, k, [members[0]!], checked)[0]).toMatchObject({ member_id: 'ana', public_key: ana.publicKey });
  });
});

describe('the guide\'s example values', () => {
  it('are what the package makes', async () => {
    const s = await sodium();
    const of = (n: number) => new Uint8Array(32).fill(n);
    const clinic = 'clinic-example-0001', file = 'care-example-0001', follows = { version: 1, key: of(1) };
    const check = startCheck(s, clinic, of(1));
    expect(check).toBe('25WW-0KF0-EQS4-S815');
    expect(startMark(s, { publicKey: '', privateKey: toB64(s, of(3)) }, check)).toBe('WyATI-y60qWaXl4pgUfgt1P9FqUw1ZA7llNt_7nfzgc');
    expect(linkVersion(s, { clinic }, 2, of(2), follows).proof).toBe('-KafFRhl7fCoefk9d2Ygzy323xIqrou2zWzZgoy665w');
    expect(linkVersion(s, { clinic, file }, 2, of(2), follows).proof).toBe('9PFAC5TcO3WmPA75KuX-dvlVHKFONB2vXfyDa4L8Quo');
    expect(clinicIdOf(s, { public_key: 'A', wrapped: 'B', recovery_key: 'C', recovery_wrapped: 'D' })).toBe('cjds1GONin0m13HvKf0R-Q');
    expect(fileStart(s, clinic, file, of(1))).toBe('4bQHK3N2Zu17lJ1_GOLcTyeVKqKXdImAIU9q2ekUgiQ');
  });
});
