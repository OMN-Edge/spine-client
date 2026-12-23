import { describe, expect, it } from 'vitest';
import {
  fingerprint, keyPair, newCareFile, newClinic, nextVersion, openLinkAddress, openRecord, openSealedKey, recoveryFromText, recoveryPair, recoveryText, sameCode, sealRecord, sharedFileId,
} from '../backbone.js';
import { sodium } from './sodium.js';
import { fromB64, toB64 } from '../sodium.js';

/** A clinic's keys and records, as the backbone guide makes them, on invented names. */
describe('a clinic\'s keys', () => {
  it('sets a clinic up so the owner and the recovery key each open K, and nobody else', async () => {
    const s = await sodium();
    const c = newClinic(s, 'Cabinet Exemplu');
    expect(openSealedKey(s, c.body.wrapped, c.me)).toEqual(c.k);
    expect(openSealedKey(s, c.body.recovery_wrapped, recoveryPair(s, c.r))).toEqual(c.k);
    expect(openSealedKey(s, c.body.wrapped, keyPair(s))).toBeNull();
    expect(c.body.access).toBe('care_team_and_admins');
  });

  it('seals a new version of K, and a care file\'s key, to exactly those named and the recovery key', async () => {
    const s = await sodium();
    const c = newClinic(s, 'Cabinet Exemplu');
    const a = keyPair(s), b = keyPair(s);
    const checked = { a: a.publicKey, b: b.publicKey }, paper = { publicKey: c.recovery.publicKey, kept: c.recovery.publicKey };
    const v2 = nextVersion(s, 'clinic-1', 2, { version: 1, key: c.k }, [{ id: 'a', public_key: a.publicKey }], checked, paper);
    expect(v2.body.wrapped.map(w => w.member_id)).toEqual(['a']);
    expect(openSealedKey(s, v2.body.wrapped[0]!.wrapped, a)).toEqual(v2.k);
    expect(openSealedKey(s, v2.body.recovery_wrapped, c.recovery)).toEqual(v2.k);
    const f = newCareFile(s, ['a'], [{ id: 'a', public_key: a.publicKey }, { id: 'b', public_key: b.publicKey }], checked, paper);
    expect(f.body.keys.map(k => openSealedKey(s, k.wrapped, k.member_id === 'a' ? a : b))).toEqual([f.f, f.f]);
    expect(f.body.care_team).toEqual(['a']);
    expect(f.body.keys.map(k => k.public_key)).toEqual([a.publicKey, b.publicKey]);
  });

  it('writes R so it reads back, and catches a group mistyped', async () => {
    const s = await sodium();
    const r = s.randombytes_buf(32);
    const text = recoveryText(s, r);
    expect(text.split('-')).toHaveLength(14);
    expect(recoveryFromText(s, text)).toEqual(r);
    // As a person writes it back: lower case, spaces for dashes, O for zero.
    expect(recoveryFromText(s, text.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o'))).toEqual(r);
    const wrong = text.split('-');
    wrong[2] = wrong[2] === 'AAAA' ? 'BBBB' : 'AAAA';
    expect(recoveryFromText(s, wrong.join('-'))).toBeNull();
    expect(recoveryFromText(s, 'not a key')).toBeNull();
  });

  it('gives a key a code a person reads out, matched as they would type it', async () => {
    const s = await sodium();
    const k = keyPair(s);
    const code = fingerprint(s, k.publicKey);
    expect(code).toMatch(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/);
    expect(sameCode(code.toLowerCase().replace(/-/g, ' '), code)).toBe(true);
    expect(fingerprint(s, keyPair(s).publicKey)).not.toBe(code);
  });
});

describe('a record', () => {
  it('opens only as the record of that clinic and that file', async () => {
    const s = await sodium();
    const k = s.crypto_secretbox_keygen();
    const sealed = sealRecord(s, k, 'clinic-1', 'file-1', { note: 'Control peste șase luni' });
    expect(openRecord<{ note: string }>(s, k, 'clinic-1', 'file-1', sealed)?.note).toBe('Control peste șase luni');
    expect(openRecord(s, k, 'clinic-1', 'file-2', sealed)).toBeNull();
    expect(openRecord(s, k, 'clinic-2', 'file-1', sealed)).toBeNull();
    expect(openRecord(s, s.crypto_secretbox_keygen(), 'clinic-1', 'file-1', sealed)).toBeNull();
  });

  it('refuses a body that would stand in for the names sealed inside', async () => {
    const s = await sodium();
    expect(() => sealRecord(s, s.crypto_secretbox_keygen(), 'c', 'f', { file: 'other' })).toThrow(/file/);
  });

  it('names a shared file by a keyed hash that stays the same, and says nothing without the key', async () => {
    const s = await sodium();
    const k1 = s.crypto_secretbox_keygen();
    expect(sharedFileId(s, 'patient-17', k1)).toBe(sharedFileId(s, 'patient-17', k1));
    expect(sharedFileId(s, 'patient-17', k1)).not.toBe(sharedFileId(s, 'patient-17', s.crypto_secretbox_keygen()));
    expect(() => sharedFileId(s, 'patient-17', new Uint8Array(4))).toThrow();
  });
});

describe('an appointment link\'s address', () => {
  it('opens with the clinic\'s drop box key only, and only as a share of this Spine', async () => {
    const s = await sodium();
    const dropbox = keyPair(s);
    const seal = (address: string) => toB64(s, s.crypto_box_seal(s.from_string(address), fromB64(s, dropbox.publicKey)));
    expect(openLinkAddress(s, seal('https://spine.test/share/abc#key'), dropbox, 'https://spine.test/')).toBe('https://spine.test/share/abc#key');
    expect(openLinkAddress(s, seal('https://elsewhere.test/share/abc#key'), dropbox, 'https://spine.test')).toBeNull();
    expect(openLinkAddress(s, seal('https://spine.test/share/abc#key'), keyPair(s), 'https://spine.test')).toBeNull();
    expect(openLinkAddress(s, 'not sealed', dropbox, 'https://spine.test')).toBeNull();
  });
});
