import { fromB64, toB64, type Sodium } from './sodium.js';
import { base32, openSealedKey, sameCode, sealTo, type KeyPair } from './backbone.js';

/**
 * Whether a version of a clinic's key, or of a care file's, was made by the clinic's own people (Spine's backbone guide, "Which versions a device believes"). A key sealed to a
 * member says nothing of who sealed it, so a Spine that lied could hand out a version it made itself, and what is written next would open for it. So version 1 is checked against
 * something Spine never saw, and each later version carries a proof made with an earlier one, which Spine does not hold. A device writes only under a version that holds.
 */

const sub = (s: Sodium, context: string, key: Uint8Array) => s.crypto_kdf_derive_from_key(32, 1, context, key);
const sameBytes = (a: string, b: string) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};

/** An id as Spine makes them: one with a line break in it could make two different messages read the same. */
const idOf = (id: string): string => { if (!/^[A-Za-z0-9_-]+$/.test(id)) throw new Error('not an id of Spine\'s'); return id; };

/** Where a version belongs: the clinic, and for a care file's key the file. */
export interface KeyPlace { clinic: string; file?: string }
/** What a version above 1 carries: which earlier version it follows, and the proof made with that one's key. */
export interface KeyLink { follows: number; proof: string }
/** A version as Spine gives it, sealed to this member (or to the recovery key). */
export interface SealedVersion { version: number; wrapped: string; link?: KeyLink | null }

/** The proof that whoever made `key` as this version held version `follows`. */
export function linkVersion(s: Sodium, place: KeyPlace, version: number, key: Uint8Array, follows: { version: number; key: Uint8Array }): KeyLink {
  if (!Number.isInteger(version) || !Number.isInteger(follows.version) || follows.version < 1 || follows.version >= version) throw new Error('a version follows an earlier one');
  const message = ['spine-key-link:v1', idOf(place.clinic), place.file === undefined ? '' : idOf(place.file), version, follows.version, toB64(s, key)].join('\n');
  return { follows: follows.version, proof: toB64(s, s.crypto_generichash(32, s.from_string(message), sub(s, 'SPINElnk', follows.key))) };
}

/**
 * The check code of a clinic: 80 bits made from its id and version 1 of its key, sixteen characters, so one clinic's key shown as another's of the same person does not match. Whoever invites someone hands it over with the invitation, and any member who holds the key
 * can show it again to a colleague who lost their device. Never send it to Spine.
 */
export const startCheck = (s: Sodium, clinic: string, k1: Uint8Array): string => base32(s.crypto_generichash(10, s.from_string(`spine-key-start:v1\n${idOf(clinic)}`), sub(s, 'SPINEchk', k1))).match(/.{4}/g)!.join('-');

/** An invitation as it is handed over (a message, a QR code, paper): Spine's code and the clinic's check code, in one text. */
export const invitationText = (code: string, check: string): string => `${code}.${check.replace(/-/g, '')}`;
/** The two halves of an invitation, or null. `code` goes to Spine; `check` stays on the device and makes the member's mark. */
export function readInvitation(text: string): { code: string; check: string } | null {
  const m = /^([A-Za-z0-9_-]{24})\.([0-9A-Za-z-]{16,19})$/.exec(text.trim());
  const check = m ? readCheck(m[2]) : null;
  return m && check ? { code: m[1], check } : null;
}
/** A check code as a person typed it, in its written form, or null when it is not one. */
export function readCheck(typed: string): string | null {
  const plain = typed.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return /^[0-9A-HJKMNP-TV-Z]{16}$/.test(plain) ? plain.match(/.{4}/g)!.join('-') : null;
}

/**
 * A member's mark: the check code under a key made from their own private key, which Spine keeps and cannot make for another code. Every device with that key pair can then check
 * version 1. The recovery key has one too (`recoveryPair(R)`). A new key pair needs a new mark.
 */
export function startMark(s: Sodium, keys: KeyPair, check: string): string {
  const code = readCheck(check);
  if (!code) throw new Error('not a clinic\'s check code');
  return toB64(s, s.crypto_generichash(32, s.from_string(`spine-key-mark:v1\n${code}`), sub(s, 'SPINEmrk', fromB64(s, keys.privateKey))));
}

/** What the app's own record that points to a care file keeps beside the file's id: a hash of version 1 of the file's key, which Spine never sees. */
export const fileStart = (s: Sodium, clinic: string, file: string, f1: Uint8Array): string =>
  toB64(s, s.crypto_generichash(32, s.from_string(`spine-file-start:v1\n${idOf(clinic)}\n${idOf(file)}`), sub(s, 'SPINEfil', f1)));

/**
 * The versions that hold, by number, to read with; and the latest, to write with, only when it is one of them. `problem` says why the latest is not, and `version` which one
 * is at fault: `missing` (it was not sealed to this key pair: someone who holds it gives it), `start` (version 1 is not the clinic's or the file's), or `link` (nobody of the clinic can
 * be shown to have made it).
 */
export interface OpenedVersions {
  keys: Map<number, Uint8Array>;
  latest: { version: number; key: Uint8Array } | null;
  problem: { why: 'missing' | 'start' | 'link'; version: number } | null;
  /** Every version up to the latest that is not in `keys`, also when the latest holds: one passed over may be a good one this member was not given, with records under it. Ask for it. */
  without: number[];
}

function openVersions(s: Sodium, place: KeyPlace, kp: KeyPair, sealed: readonly SealedVersion[], latest: number, begins: (first: Uint8Array) => boolean): OpenedVersions {
  const keys = new Map<number, Uint8Array>();
  const without = () => Array.from({ length: Number.isInteger(latest) && latest > 0 ? Math.min(latest, 100_000) : 0 }, (_, i) => i + 1).filter(v => !keys.has(v));
  const none = (why: 'missing' | 'start' | 'link', version: number): OpenedVersions => ({ keys, latest: null, problem: { why, version }, without: without() });
  // A version may come more than once (a care file's `recovery`, sealed to an earlier printed key and to the present one): any copy that opens will do.
  const opened = (version: number) => sealed.filter(k => k.version === version).map(k => ({ key: openSealedKey(s, k.wrapped, kp), link: k.link })).filter((k): k is { key: Uint8Array; link: SealedVersion['link'] } => k.key?.length === 32);
  const firsts = opened(1);
  if (!firsts.length) return none('missing', 1);
  const first = firsts.find(k => begins(k.key));
  if (!first) return none('start', 1);
  keys.set(1, first.key);
  // Why each version that does not hold does not, and which version is at fault: one that follows a version this member was never given is not a forgery to report,
  // however far back that is: it is that version to ask for.
  const faults = new Map<number, { why: 'missing' | 'link'; version: number }>();
  for (const version of [...new Set(sealed.map(k => k.version))].filter(v => Number.isInteger(v) && v > 1 && v <= latest).sort((a, b) => a - b)) {
    const copies = opened(version);
    if (!copies.length) { faults.set(version, { why: 'missing', version }); continue; }
    let fault: { why: 'missing' | 'link'; version: number } = { why: 'link', version };
    for (const { key, link } of copies) {
      if (!link || !Number.isInteger(link.follows) || link.follows < 1 || link.follows >= version || typeof link.proof !== 'string') continue;
      const before = keys.get(link.follows);
      if (!before) { fault = faults.get(link.follows) ?? { why: 'missing', version: link.follows }; continue; }
      if (sameBytes(link.proof, linkVersion(s, place, version, key, { version: link.follows, key: before }).proof)) { keys.set(version, key); break; }
    }
    if (!keys.has(version)) faults.set(version, fault);
  }
  const key = keys.get(latest);
  if (key) return { keys, latest: { version: latest, key }, problem: null, without: without() };
  const fault = faults.get(latest) ?? { why: 'missing' as const, version: latest };
  return none(fault.why, fault.version);
}

/**
 * The clinic's key, every version this key pair opens and that holds: a member's with their `me.start_mark`, or the owner's from `recovery` with the recovery key's pair and
 * `recovery_mark`. `latest`: the clinic's `key_version`.
 */
export const openClinicKeys = (s: Sodium, clinic: string, kp: KeyPair, sealed: readonly SealedVersion[], latest: number, mark: string | null | undefined): OpenedVersions =>
  openVersions(s, { clinic }, kp, sealed, latest, k1 => typeof mark === 'string' && sameBytes(mark, startMark(s, kp, startCheck(s, clinic, k1))));

/** A care file's key, the same, with the `fileStart` kept in the record that points to the file. `latest`: the file's `key_version`. */
export const openFileKeys = (s: Sodium, place: { clinic: string; file: string }, kp: KeyPair, sealed: readonly SealedVersion[], latest: number, start: string | null | undefined): OpenedVersions =>
  openVersions(s, place, kp, sealed, latest, f1 => typeof start === 'string' && sameBytes(start, fileStart(s, place.clinic, place.file, f1)));

/** Whether a check code a person typed is this clinic's, for a colleague who holds the key to compare. */
export const isStartCheck = (s: Sodium, clinic: string, typed: string, k1: Uint8Array): boolean => sameCode(typed, startCheck(s, clinic, k1));

// ---- Whom a key is sealed to ----

/** A member as Spine names them. */
export interface Member { id: string; public_key: string }
/**
 * The public keys the clinic's own people checked, by member id (the code read out and typed in: `fingerprint`), this member's own among them. Spine names who is in the clinic and
 * their keys, and one that lied could name a key of its own: nothing is sealed to a key that is not here.
 */
export type CheckedKeys = Readonly<Record<string, string>>;

export const uncheckedOf = <M extends Member>(members: readonly M[], checked: CheckedKeys): M[] => members.filter(m => !Object.hasOwn(checked, m.id) || checked[m.id] !== m.public_key);

/** Nothing was sealed: these members' keys were checked by nobody, or changed since. Ask a person to check them first. */
export class UncheckedKeyError extends Error {
  constructor(readonly members: string[]) { super('a member\'s public key was not checked'); this.name = 'UncheckedKeyError'; }
}
export function mustBeChecked(members: readonly Member[], checked: CheckedKeys): void {
  const not = uncheckedOf(members, checked);
  if (not.length) throw new UncheckedKeyError(not.map(m => m.id));
}

/** A key sealed to each member, with the public key each copy was sealed to: Spine refuses one that is not the member's any more (`409 changed`). */
export function sealToMembers(s: Sodium, key: Uint8Array, members: readonly Member[], checked: CheckedKeys) {
  mustBeChecked(members, checked);
  return members.map(m => ({ member_id: m.id, public_key: m.public_key, wrapped: sealTo(s, key, m.public_key) }));
}

/** Every version of a care file's key that holds, sealed to one member: the body for adding them (step 4) and, with `hours`, for giving an ask (step 5). */
export function sealVersionsTo(s: Sodium, keys: ReadonlyMap<number, Uint8Array>, member: Member, checked: CheckedKeys) {
  mustBeChecked([member], checked);
  return { public_key: member.public_key, keys: [...keys].map(([version, key]) => ({ version, wrapped: sealTo(s, key, member.public_key) })) };
}
/** Every version of the clinic's key that holds, sealed to a member who lacks some: one body for each `PUT …/members/<member>/keys` (one they have already answers `409 has_key`). */
export const sealClinicKeysTo = (s: Sodium, keys: ReadonlyMap<number, Uint8Array>, member: Member, checked: CheckedKeys) => {
  const { public_key, keys: each } = sealVersionsTo(s, keys, member, checked);
  return each.map(k => ({ ...k, public_key }));
};
