import { fromB64, toB64, type Sodium } from './sodium.js';
import { dpopProof, type PageKey } from './page.js';
import { START } from './sps2.js';
import { linkVersion, sealToMembers, startCheck, startMark, UncheckedKeyError, type CheckedKeys, type Member } from './key-chain.js';
import { openChunked, type Chunked, type ReadRange } from './chunked.js';

/**
 * A clinic's keys and records on Spine's clinic backbone, made and opened on the devices of the clinic's people, as Spine's guide says (`docs/clinic-backbone.md`, "Keys"; the
 * step numbers below are its). The clinic's key `K`, each care file's key `F`, each member's key pair and the recovery key `R` never leave those devices; Spine keeps only what
 * is sealed. Every byte string to and from Spine is base64url without padding.
 */

/** A member's key pair for the clinic, as their device keeps it. */
export interface KeyPair { publicKey: string; privateKey: string }

export function keyPair(s: Sodium): KeyPair {
  const k = s.crypto_box_keypair();
  return { publicKey: toB64(s, k.publicKey), privateKey: toB64(s, k.privateKey) };
}

/** A key sealed to someone's public key, for them alone to open: `crypto_box_seal`. */
export const sealTo = (s: Sodium, key: Uint8Array, publicKey: string) => toB64(s, s.crypto_box_seal(key, fromB64(s, publicKey)));
/** A key sealed to this key pair, opened; null when it does not open (sealed to another key). */
export function openSealedKey(s: Sodium, wrapped: string, kp: KeyPair): Uint8Array | null {
  try { return s.crypto_box_seal_open(fromB64(s, wrapped), fromB64(s, kp.publicKey), fromB64(s, kp.privateKey)); } catch { return null; }
}

/**
 * An appointment link's address (Spine's apps guide, step 5), opened on a reviewer's device with the clinic's drop box key pair of the version the reply named:
 * the address, checked to be a share of the Spine at `server`, or null.
 */
export function openLinkAddress(s: Sodium, sealedAddress: string, dropbox: KeyPair, server: string): string | null {
  let address: string;
  try { address = s.to_string(s.crypto_box_seal_open(fromB64(s, sealedAddress), fromB64(s, dropbox.publicKey), fromB64(s, dropbox.privateKey))); } catch { return null; }
  return address.startsWith(`${server.replace(/\/+$/, '')}/share/`) ? address : null;
}

/** The recovery key's own key pair, `crypto_box_seed_keypair(R)`: `R` alone brings it back on a new device. */
export function recoveryPair(s: Sodium, r: Uint8Array): KeyPair {
  const k = s.crypto_box_seed_keypair(r);
  return { publicKey: toB64(s, k.publicKey), privateKey: toB64(s, k.privateKey) };
}

/** Crockford's base32: no I, L, O or U, so what is written by hand is read back the same. */
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function base32(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) { value = (value << 8) | b; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function unbase32(text: string): Uint8Array | null {
  const out: number[] = [];
  let bits = 0, value = 0;
  for (const c of text) { const i = B32.indexOf(c); if (i < 0) return null; value = (value << 5) | i; bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
/** Text as a person writes it back: case, spaces and dashes aside, O for zero, I or L for one. */
const asWritten = (text: string) => text.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');

/**
 * `R` as the owner writes it down (the guide leaves the form to the app; this is one): 52 characters in thirteen groups of four, and a check group (the first four of its
 * hash) at the end, so a mistyped one is caught.
 */
export function recoveryText(s: Sodium, r: Uint8Array): string {
  const groups = base32(r).match(/.{1,4}/g)!;
  const check = base32(s.crypto_generichash(4, r, null)).slice(0, 4);
  return [...groups, check].join('-');
}
/** `R` read back from what the owner wrote: null when it is not one (a group mistyped, the check not matching). */
export function recoveryFromText(s: Sodium, text: string): Uint8Array | null {
  const groups = text.trim().split(/[\s-]+/).filter(Boolean).map(asWritten);
  if (groups.length !== 14) return null;
  const r = unbase32(groups.slice(0, 13).join(''));
  if (!r || r.length !== 32) return null;
  return recoveryText(s, r).split('-')[13] === groups[13] ? r : null;
}

/**
 * A public key's code, which a new member reads out and the person sealing the clinic's key to them types in first: a server that changed the key would change the code too.
 * 80 bits, sixteen characters, so a made-up key with the same code is out of reach.
 */
export const fingerprint = (s: Sodium, publicKey: string) => base32(s.crypto_generichash(10, fromB64(s, publicKey), null)).match(/.{4}/g)!.join('-');
/** Whether what was typed is this code, read the way a person writes it. */
export const sameCode = (typed: string, code: string) => asWritten(typed) === code.replace(/-/g, '');

/** Who opens a care file besides its care team: the clinic's admins too, or nobody else. Every patient has a care file of their own. */
export type Access = 'care_team_and_admins' | 'care_team';

/** The id of the clinic a set-up makes: a hash of what the owner's device made for it, which Spine works out the same way, so the marks can name the clinic before Spine answers. */
export const clinicIdOf = (s: Sodium, b: { public_key: string; wrapped: string; recovery_key: string; recovery_wrapped: string }): string =>
  toB64(s, s.crypto_generichash(64, s.from_string(['spine-clinic-id:v1', b.public_key, b.wrapped, b.recovery_key, b.recovery_wrapped].join('\n')), null).slice(0, 16));

/**
 * Everything the owner's device makes when the clinic is set up (step 2), and the body Spine takes. `clinic` is the id Spine will answer with, made from what the device made: use
 * this one, and stop if Spine's answer names another. `r` is shown to the owner once and kept nowhere; `check` goes with every
 * invitation (`invitationText`) and never to Spine. With `kept`, the owner's
 * key is the one kept in their Spine account (step 11: `openMemberKeys` for the label `memberKeySlot` made), and the body says so.
 */
export function newClinic(s: Sodium, name: string, access: Access = 'care_team_and_admins', kept?: { slot: string; keys: KeyPair }) {
  const k = s.crypto_secretbox_keygen();
  const me = kept?.keys ?? keyPair(s);
  const r = s.randombytes_buf(32);
  const recovery = recoveryPair(s, r);
  const sealed = { public_key: me.publicKey, wrapped: sealTo(s, k, me.publicKey), recovery_key: recovery.publicKey, recovery_wrapped: sealTo(s, k, recovery.publicKey) };
  const clinic = clinicIdOf(s, sealed);
  const check = startCheck(s, clinic, k);
  return {
    k, me, r, recovery, clinic, check,
    body: {
      name, ...sealed, start_mark: startMark(s, me, check), recovery_mark: startMark(s, recovery, check), access, ...(kept ? { key_slot: kept.slot } : {}),
    },
  };
}

/**
 * Which recovery key a version is sealed to: `publicKey` as Spine shows it now (`recovery_key`), `kept` as the clinic's own people keep it (in their own sealed record, from the owner's
 * page that made it), and the clinic's `recovery_set`, needed once the owner has replaced it (step 8). When the two differ, nothing is sealed: the owner replaced it, or Spine names a key
 * of its own, and only the owner can say which. Never fill `kept` from Spine's answer.
 */
export interface RecoveryKey { publicKey: string; kept: string; set?: number }
/** The recovery key's public half to seal to, only when it is the one the clinic's people keep (`UncheckedKeyError` naming `recovery` otherwise). */
export function checkedRecovery(r: RecoveryKey): string {
  if (!r.kept || r.kept !== r.publicKey) throw new UncheckedKeyError(['recovery']);
  return r.kept;
}
const toRecovery = (s: Sodium, key: Uint8Array, r: RecoveryKey) => ({ recovery_wrapped: sealTo(s, key, checkedRecovery(r)), ...(r.set !== undefined ? { recovery_set: r.set } : {}) });

/**
 * A new version of `K` after someone was removed (step 7): sealed to exactly the active members left, each by a key the clinic's people checked (`UncheckedKeyError` otherwise), and
 * to the recovery key, with the proof that whoever made it held `follows`, the latest version that holds (`openClinicKeys`).
 */
export function nextVersion(s: Sodium, clinic: string, version: number, follows: { version: number; key: Uint8Array }, members: readonly Member[], checked: CheckedKeys, recovery: RecoveryKey) {
  const k = s.crypto_secretbox_keygen();
  return { k, body: { version, link: linkVersion(s, { clinic }, version, k, follows), wrapped: sealToMembers(s, k, members, checked), ...toRecovery(s, k, recovery) } };
}

/**
 * A new care file's key, sealed to each who opens it, each by a checked key, and to the recovery key (step 4): the body Spine takes. Once Spine answered the file's id, keep
 * `fileStart(sodium, clinic, <the file's id>, f)` beside the id in the app's own sealed record: it is what every device checks version 1 with.
 */
export function newCareFile(s: Sodium, careTeam: readonly string[], openers: readonly Member[], checked: CheckedKeys, recovery: RecoveryKey) {
  const f = s.crypto_secretbox_keygen();
  return { f, body: { care_team: [...careTeam], keys: sealToMembers(s, f, openers, checked), ...toRecovery(s, f, recovery) } };
}

/** A care file's next version, after someone who held its key left it (step 4), with the proof that whoever made it held `follows` (`openFileKeys`'s `latest`). */
export function nextFileVersion(s: Sodium, place: { clinic: string; file: string }, version: number, follows: { version: number; key: Uint8Array }, openers: readonly Member[], checked: CheckedKeys, recovery: RecoveryKey) {
  const f = s.crypto_secretbox_keygen();
  return { f, body: { version, link: linkVersion(s, place, version, f, follows), keys: sealToMembers(s, f, openers, checked), ...toRecovery(s, f, recovery) } };
}

/** The id of a shared file that says nothing: a keyed hash of the app's own id for it under version 1 of `K`, so Spine sees no patient's number and the id never changes. */
export function sharedFileId(s: Sodium, ownId: string, k1: Uint8Array): string {
  // Without the key it would be a plain hash of the app's id, which Spine could work out: never.
  if (k1.length !== 32) throw new Error('a shared file\'s id needs version 1 of the clinic\'s key');
  return toB64(s, s.crypto_generichash(32, s.from_string(ownId), k1));
}

/**
 * A record: `nonce || crypto_secretbox_easy(<bytes>, nonce, key)`, with the clinic's id and the file's id put inside before sealing and checked on opening, so a record shown
 * under another file, or another clinic's, is noticed. `body` is JSON and has none of those names of its own.
 */
export function sealRecord(s: Sodium, key: Uint8Array, clinic: string, file: string, body: Record<string, unknown>): Uint8Array {
  // A body's own `file` (or `clinic`, `v`, `at`) would stand in place of the sealed one, and the record would not open as this file's: refused, never sealed so.
  const taken = ['v', 'clinic', 'file', 'at'].filter(x => x in body);
  if (taken.length) throw new Error(`a record's body cannot hold ${taken.join(', ')}`);
  const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
  const box = s.crypto_secretbox_easy(s.from_string(JSON.stringify({ v: 1, clinic, file, at: new Date().toISOString(), ...body })), nonce, key);
  const out = new Uint8Array(nonce.length + box.length);
  out.set(nonce); out.set(box, nonce.length);
  return out;
}
/** A record opened with `key`, or null: it does not open, it is not JSON, or it names another clinic or file. */
export function openRecord<T = Record<string, unknown>>(s: Sodium, key: Uint8Array, clinic: string, file: string, bytes: Uint8Array): (T & { at: string }) | null {
  try {
    const n = s.crypto_secretbox_NONCEBYTES;
    const body = JSON.parse(s.to_string(s.crypto_secretbox_open_easy(bytes.slice(n), bytes.slice(0, n), key))) as { v?: number; clinic?: string; file?: string };
    return body.v === 1 && body.clinic === clinic && body.file === file ? body as T & { at: string } : null;
  } catch { return null; }
}

/** Where a person of the clinic calls Spine from: the server, their backbone session, and the page's key it was made with (`openBackbone`), which proves every call. */
export interface BackboneAt { server: string; session: string; key: PageKey; fetch?: typeof fetch }

/** The headers that carry a session: the session, and a proof by the page's key for exactly this call. */
const proved = async (at: BackboneAt, method: string, url: string) => ({ authorization: `DPoP ${at.session}`, dpop: await dpopProof(at.key, method, url, at.session) });

/** A call to the backbone with this person's session. Spine's refusals carry a `code` to switch on, never the sentence. */
export async function backboneCall<T = Record<string, unknown>>(at: BackboneAt, method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown, headers: Record<string, string> = {}): Promise<{ ok: boolean; status: number; body: T & { code?: string }; headers: Headers }> {
  const binary = body instanceof Uint8Array;
  const url = `${at.server}/api/backbone${path}`;
  const r = await (at.fetch ?? fetch)(url, {
    method,
    headers: { ...(await proved(at, method, url)), ...(body === undefined ? {} : { 'content-type': binary ? 'application/octet-stream' : 'application/json' }), ...headers },
    body: body === undefined ? undefined : binary ? body as Uint8Array<ArrayBuffer> : JSON.stringify(body),
  });
  return { ok: r.ok, status: r.status, body: (await r.json().catch(() => ({}))) as T & { code?: string }, headers: r.headers };
}

/**
 * A record read in parts (step 3): `Range` with `If-Range` the record's id, as Spine's `ETag` quotes it, answered `206` with exactly the bytes asked for. `version()` is the key
 * version Spine says the record was sealed under, known after the first read; a read that names another fails.
 */
export function recordReader(at: BackboneAt, clinic: string, record: string): { read: ReadRange; version: () => number | null } {
  const url = `${at.server}/api/backbone/clinics/${encodeURIComponent(clinic)}/records/${encodeURIComponent(record)}`;
  let version: number | null = null;
  const read: ReadRange = async (from, to) => {
    const r = await (at.fetch ?? fetch)(url, { headers: { ...(await proved(at, 'GET', url)), range: `bytes=${from}-${to}`, 'if-range': `"${record}"` } });
    if (r.status !== 206 || !(r.headers.get('content-range') ?? '').startsWith(`bytes ${from}-${to}/`)) throw new Error(`Spine answered ${r.status} for bytes ${from}-${to}`);
    const v = Number(r.headers.get('x-key-version'));
    if (version === null) version = v; else if (v !== version) throw new Error('the record came under another key version');
    return new Uint8Array(await r.arrayBuffer());
  };
  return { read, version: () => version };
}

/**
 * A large record of a file opened a chunk at a time: its header read first, the key of the version Spine names taken from `keyOf`, then only the chunks asked for. null when it
 * does not open as that record of that file.
 */
export async function openLargeRecord(s: Sodium, at: BackboneAt, clinic: string, file: string, record: string, keyOf: (version: number) => Uint8Array | undefined): Promise<Chunked | null> {
  const reader = recordReader(at, clinic, record);
  const head = await reader.read(0, START - 1).catch(() => null);
  const v = reader.version();
  const key = head && v !== null ? keyOf(v) : undefined;
  if (!head || !key) return null;
  const reads: ReadRange = (from, to) => (from === 0 && to === START - 1 ? Promise.resolve(head) : reader.read(from, to));
  return openChunked(s, key, reads, { clinic, file, record }).catch(() => null);
}

const filePath = (clinic: string, file: string, rest = '') => `/clinics/${encodeURIComponent(clinic)}/files/${encodeURIComponent(file)}${rest}`;

/** A member's role changed in place (step 5), by the owner or an admin: the new role, or Spine's refusal (`same_role`, `not_found`, `invalid`, `changed`). */
export const setRole = (at: BackboneAt, clinic: string, member: string, role: 'admin' | 'doctor' | 'desk') =>
  backboneCall<{ ok: boolean; role: string }>(at, 'PUT', `/clinics/${encodeURIComponent(clinic)}/members/${encodeURIComponent(member)}/role`, { role });

/**
 * Deletes a file with everything in it (step 4, "Deleting a file"; the owner or an admin): its records and their bytes, its key's versions, its care team, the patients'
 * copies of it and the deposits accepted into it. For a care file whose records were copied into a new one (after its 200 key versions), or a patient the clinic no longer
 * keeps. Nothing brings it back, so a person confirms it first; a write sent to it afterwards answers `404` with `code` `deleted`.
 */
export const deleteFile = (at: BackboneAt, clinic: string, file: string) => backboneCall<{ ok: boolean; records: number }>(at, 'DELETE', filePath(clinic, file));

/** A patient's copy of a care file, sealed with `sealCopy` (step 10), by someone who writes the file: Spine makes its id. Takes an `Idempotency-Key`. */
export const makeCopy = (at: BackboneAt, clinic: string, file: string, sealed: Uint8Array, idempotencyKey?: string) =>
  backboneCall<{ copy: { id: string; file_id: string; version_id: string; size: number; created_at: string } }>(at, 'POST', filePath(clinic, file, '/copies'), sealed, idempotencyKey ? { 'idempotency-key': idempotencyKey } : {});

/** The next version of a copy, taken only if `replaces` is still its current version (`409` `changed` with the current `version_id` otherwise: read it, apply the change, save again). */
export const saveCopy = (at: BackboneAt, clinic: string, file: string, copy: string, replaces: string, sealed: Uint8Array) =>
  backboneCall<{ copy: { id: string; file_id: string; version_id: string; size: number; created_at: string }; version_id?: string }>(at, 'PUT', filePath(clinic, file, `/copies/${encodeURIComponent(copy)}`), sealed, { 'x-replaces': replaces });

/** A care file's copies, for those who open it. */
export const listCopies = (at: BackboneAt, clinic: string, file: string) => backboneCall<{ copies: Array<Record<string, unknown>> }>(at, 'GET', filePath(clinic, file, '/copies'));

/** Ends a copy with every version: its id reads nothing from then on. */
export const endCopy = (at: BackboneAt, clinic: string, file: string, copy: string) => backboneCall(at, 'DELETE', filePath(clinic, file, `/copies/${encodeURIComponent(copy)}`));
