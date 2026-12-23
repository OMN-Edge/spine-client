import { describe, it, expect } from 'vitest';
import { sodium } from './sodium.js';
import { toB64, fromB64 } from '../sodium.js';
import { keyPair, openSealedKey, newClinic } from '../backbone.js';
import { startCheck, startMark } from '../key-chain.js';
import { pageKeyPair } from '../patient.js';
import { memberKeySlot, openMemberKeys, memberKeyFor, rekeyBody, newRecovery, fileRecoveryBody } from '../member-keys.js';
import { startClinicSignIn, memberSealedOf } from '../page.js';

/** The member's keys kept in their Spine account, a member's new key pair, and a new recovery key (Spine's backbone guide, steps 8 and 11). Invented keys. */
describe('a member’s key kept in the account', () => {
  it('opens in the page from what Spine’s page sealed to it, and is found by the public key the clinic knows', async () => {
    const s = await sodium();
    const page = pageKeyPair(s);
    const seed = s.randombytes_buf(32);
    const slot = memberKeySlot(s);
    expect(slot).toMatch(/^[A-Za-z0-9_-]{22}$/);
    // As Spine's page seals it: the label and the 32-byte seed, to the page's key.
    const sealed = toB64(s, s.crypto_box_seal(s.from_string(JSON.stringify({ v: 1, keys: [{ slot, seed: toB64(s, seed) }] })), fromB64(s, page.publicKey)));
    const keys = openMemberKeys(s, sealed, page);
    const expected = toB64(s, s.crypto_box_seed_keypair(seed).publicKey);
    expect(keys).toEqual([{ slot, keys: { publicKey: expected, privateKey: expect.any(String) } }]);
    expect(memberKeyFor(keys, expected)).toBe(keys[0]!.keys);
    expect(memberKeyFor(keys, keyPair(s).publicKey)).toBeNull();
    expect(openMemberKeys(s, null, page)).toEqual([]);
    expect(() => openMemberKeys(s, sealed, pageKeyPair(s))).toThrow();
    // A clinic set up with it names the label and seals the clinic's key to it.
    const made = newClinic(s, 'Cabinet Cheie', 'care_team_and_admins', keys[0]);
    expect(made.body).toMatchObject({ public_key: expected, key_slot: slot });
    expect(openSealedKey(s, made.body.wrapped, keys[0]!.keys)).toEqual(made.k);
    expect(newClinic(s, 'Cabinet Fără').body).not.toHaveProperty('key_slot');
  });

  it('asks for the keys in a clinic sign-in, with the page’s key and a label for a new one', async () => {
    const { url } = await startClinicSignIn({ url: 'https://spine.example', clientId: 'CabinetCheieApp0000001', redirectUri: 'https://clinic.example/back' }, { memberKeys: { pageKey: 'A'.repeat(43), newSlot: 'B'.repeat(22) } });
    const q = new URL(url).searchParams;
    expect([q.get('page_key'), q.get('member_key'), q.get('scope')]).toEqual(['A'.repeat(43), 'B'.repeat(22), 'openid clinic']);
    // The keys come back in the fragment, beside the code.
    expect(memberSealedOf('#code=c&state=s&iss=x&member_sealed=abc_-1')).toBe('abc_-1');
    expect(memberSealedOf('#code=c&state=s')).toBeNull();
  });

  it('seals what a member holds to their new key pair, and the clinic’s keys and a care file’s to a new recovery key', async () => {
    const s = await sodium();
    const me = keyPair(s);
    const k1 = s.crypto_secretbox_keygen(), k2 = s.crypto_secretbox_keygen(), f1 = s.crypto_secretbox_keygen();
    const body = rekeyBody(s, me, startCheck(s, 'clinic-1', k1), [{ version: 1, k: k1 }, { version: 2, k: k2 }], [{ fileId: 'care-1', keys: [{ version: 1, f: f1 }] }], null);
    expect(body.key_slot).toBeNull();
    expect(body.start_mark).toBe(startMark(s, me, startCheck(s, 'clinic-1', k1)));
    expect(openSealedKey(s, body.wrapped[1]!.wrapped, me)).toEqual(k2);
    expect(openSealedKey(s, body.files[0]!.keys[0]!.wrapped, me)).toEqual(f1);
    const { r, recovery, body: rb } = newRecovery(s, startCheck(s, 'clinic-1', k1), [{ version: 1, k: k1 }, { version: 2, k: k2 }]);
    expect(r).toHaveLength(32);
    expect(rb.recovery_key).toBe(recovery.publicKey);
    expect(rb.recovery_mark).toBe(startMark(s, recovery, startCheck(s, 'clinic-1', k1)));
    expect(openSealedKey(s, rb.wrapped[0]!.wrapped, recovery)).toEqual(k1);
    const fr = fileRecoveryBody(s, [{ version: 1, f: f1 }], { publicKey: recovery.publicKey, kept: recovery.publicKey, set: 2 });
    expect(fr.recovery_set).toBe(2);
    expect(openSealedKey(s, fr.keys[0]!.wrapped, recovery)).toEqual(f1);
  });
});
