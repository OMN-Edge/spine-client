import { fromB64, toB64, type Sodium } from './sodium.js';
import { checkedRecovery, sealTo, type KeyPair, type RecoveryKey } from './backbone.js';
import { startMark } from './key-chain.js';

/**
 * A clinic member's key kept in their Spine account, a new printed recovery key, and a member's new key pair (Spine's backbone guide, steps 8 and 11). The key kept in the
 * account is made on the person's device by Spine's own page, from their account and a label the app's page chose, whenever they sign in; Spine keeps the label alone,
 * and the page gets the key sealed to a key pair it made for the sign-in. Only for an account with a second step at sign-in: whoever opens the account opens the clinic
 * on a new device with it, so say so where the person chooses it, and offer the printed paper (or the device's own key) otherwise.
 */

/** A label for a key kept in the person's Spine account: 16 random bytes. Make one for each membership whose key is kept so, and send it as `key_slot`. */
export const memberKeySlot = (s: Sodium): string => toB64(s, s.randombytes_buf(16));

/** One key kept in the account: its label and its key pair. */
export interface MemberKey { slot: string; keys: KeyPair }

/**
 * In the page: the keys Spine's page sealed to the key pair this page made for the sign-in (`memberSealedOf(location.hash)`), opened, each made into its
 * key pair. Empty when there are none (no key kept, or the account has no second step). Keep them in memory for the visit; never store or send them.
 */
export function openMemberKeys(s: Sodium, memberSealed: string | null | undefined, page: KeyPair): MemberKey[] {
  if (!memberSealed) return [];
  let opened: unknown;
  try {
    opened = JSON.parse(s.to_string(s.crypto_box_seal_open(fromB64(s, memberSealed), fromB64(s, page.publicKey), fromB64(s, page.privateKey))));
  } catch {
    throw new Error('the member’s keys do not open with this page’s key');
  }
  const o = opened as { v?: unknown; keys?: unknown };
  if (o.v !== 1 || !Array.isArray(o.keys)) throw new Error('the member’s keys are not in a form this version reads');
  return o.keys.map(k => {
    const { slot, seed } = k as { slot?: unknown; seed?: unknown };
    if (typeof slot !== 'string' || typeof seed !== 'string') throw new Error('a member’s key is not one');
    const bytes = fromB64(s, seed);
    if (bytes.length !== 32) throw new Error('a member’s key is not one');
    try {
      const pair = s.crypto_box_seed_keypair(bytes);
      return { slot, keys: { publicKey: toB64(s, pair.publicKey), privateKey: toB64(s, pair.privateKey) } };
    } finally { bytes.fill(0); }
  });
}

/** The key, of those opened, that a clinic knows the member by (`me.public_key`): null when none of them is (the member keeps theirs on a device). */
export const memberKeyFor = (keys: readonly MemberKey[], publicKey: string): KeyPair | null => keys.find(k => k.keys.publicKey === publicKey)?.keys ?? null;

/**
 * A member's new key pair (step 8): moved into their account (`keySlot`, with the key pair opened for it), back onto a device (`keySlot` null, with a new `keyPair`),
 * or the owner's after every device was lost. The clinic's key of each version this member holds, and each care file's key of each version they hold, sealed to it:
 * the body of `PUT /api/backbone/clinics/<id>/me/key`. A care file left out is sealed to them again by someone who opens it. `check`: the clinic's check code, from version 1
 * where this device holds it (`startCheck`), or as a colleague showed it to someone who lost their device.
 */
export function rekeyBody(s: Sodium, me: KeyPair, check: string, clinicKeys: ReadonlyArray<{ version: number; k: Uint8Array }>, careFiles: ReadonlyArray<{ fileId: string; keys: ReadonlyArray<{ version: number; f: Uint8Array }> }>, keySlot: string | null) {
  return {
    public_key: me.publicKey,
    start_mark: startMark(s, me, check),
    wrapped: clinicKeys.map(x => ({ version: x.version, wrapped: sealTo(s, x.k, me.publicKey) })),
    files: careFiles.map(c => ({ file_id: c.fileId, keys: c.keys.map(x => ({ version: x.version, wrapped: sealTo(s, x.f, me.publicKey) })) })),
    key_slot: keySlot,
  };
}

/**
 * A new printed recovery key (step 8), on the owner's device: `r` to show once and keep nowhere, its key pair, and the body of `PUT /api/backbone/clinics/<id>/recovery`
 * with every version of the clinic's key sealed to it, and its mark for the clinic's check code (`startCheck`). Keep `recovery.publicKey` where the app kept the first, and seal new versions to it from then on.
 */
export function newRecovery(s: Sodium, check: string, clinicKeys: ReadonlyArray<{ version: number; k: Uint8Array }>) {
  const r = s.randombytes_buf(32);
  const pair = s.crypto_box_seed_keypair(r);
  const recovery: KeyPair = { publicKey: toB64(s, pair.publicKey), privateKey: toB64(s, pair.privateKey) };
  return { r, recovery, body: { recovery_key: recovery.publicKey, recovery_mark: startMark(s, recovery, check), wrapped: clinicKeys.map(x => ({ version: x.version, wrapped: sealTo(s, x.k, recovery.publicKey) })) } };
}

/** A care file's key, every version, sealed to the clinic's present recovery key (checked as everywhere: `RecoveryKey`): the body of `PUT /api/backbone/clinics/<id>/files/<file>/recovery`. */
export const fileRecoveryBody = (s: Sodium, fileKeys: ReadonlyArray<{ version: number; f: Uint8Array }>, recovery: RecoveryKey) => {
  const to = checkedRecovery(recovery);
  return { keys: fileKeys.map(x => ({ version: x.version, wrapped: sealTo(s, x.f, to) })), ...(recovery.set !== undefined ? { recovery_set: recovery.set } : {}) };
};
