import { fromB64, toB64, type Sodium } from './sodium.js';
import { dropboxCertified } from './dropbox-key.js';
import { backboneCall, type BackboneAt, type KeyPair } from './backbone.js';
import { sealToMembers, type CheckedKeys, type Member } from './key-chain.js';
import { SpineError } from './app.js';
import type { Upload } from './pieces.js';

/**
 * A clinic's drop box and the deposits patients send to it (Spine's backbone guide, step 9, "Deposits from patients"). The drop box's key pair is made on a reviewer's
 * device; its public half is vouched for by the app's signing key (a certificate the app's server makes, `spineApp().dropboxCertificate`), so the app's page, which knows its own
 * app's key, seals a deposit's header only to a key the app signed, and a patient's device gives an appointment link only to such a key. A deposit is followed by its own
 * secret, which its start answers once: keep it with the deposit's id, and send it with every call about the deposit after that.
 */

/**
 * A new version of the drop box's key pair (step 9, "The drop box's keys"), set from an owner's or admin's page: its private half sealed to each member who may review (`reviewers`,
 * every active one whose role may and nobody else, each by a key the clinic's people checked: `UncheckedKeyError` otherwise), its public half with the app's `certificate` of it, which the page asks the app's server for (`dropboxCertificate`). Spine
 * refuses a key without a good certificate (`400 certificate`). Keep `dropbox` nowhere: each reviewer opens their sealed copy of the private half.
 */
export async function setDropbox(s: Sodium, at: BackboneAt, clinic: string, version: number, dropbox: KeyPair, reviewers: readonly Member[], checked: CheckedKeys, certificate: string) {
  const wrapped = sealToMembers(s, fromB64(s, dropbox.privateKey), reviewers, checked);
  return backboneCall<{ ok: boolean; version: number }>(at, 'POST', `/clinics/${encodeURIComponent(clinic)}/dropbox`, { version, public_key: dropbox.publicKey, certificate, wrapped });
}

/** Where a patient's browser sends a deposit from: Spine, and the drop-box session the app's server opened for one clinic (`spineApp().depositSession`). */
export interface DepositAt { server: string; session: string; fetch?: typeof fetch }

/** The drop box's key a deposit's header is sealed to, checked to be one the app vouched for. */
export interface VouchedDropbox { readonly version: number; readonly publicKey: string; readonly vouched: true }

export interface DepositPlace {
  clinic: { id: string; name: string };
  /** Null until the clinic sets its drop box up, while it waits for a new version (a reviewer left), or when the key Spine gave is not one the app's key vouched for (`why`). */
  dropbox: VouchedDropbox | null;
  why: 'none' | 'stale' | 'not_vouched' | null;
  limits: { max_bytes: number; per_session_bytes: number; per_session_count: number; days: number };
}

const depositCall = async (at: DepositAt, method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown, headers: Record<string, string> = {}) => {
  const r = await (at.fetch ?? fetch)(`${at.server}/api/backbone/deposits${path}`, {
    method,
    headers: { authorization: `Bearer ${at.session}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const out = await r.json().catch(() => null) as Record<string, unknown> | null;
  if (!r.ok || !out) throw new SpineError(`deposit: Spine answered ${r.status}${out?.error ? ` (${String(out.error)})` : ''}`, r.status, typeof out?.code === 'string' ? out.code : undefined);
  return out;
};

/**
 * What a patient's browser seals a deposit to (step 9, point 2), with the drop box's key only when the app's own signing key (`app.signKey`, the public half it registered, which
 * the app's page holds) signed it for this clinic and version: a Spine that handed out a key of its own would need the app's signature too.
 */
export async function depositPlace(s: Sodium, at: DepositAt, clinic: string, app: { clientId: string; signKey: string }): Promise<DepositPlace> {
  const body = await depositCall(at, 'GET', `/clinics/${encodeURIComponent(clinic)}`);
  const box = body.dropbox as { version: number; public_key: string; stale: boolean; certificate?: string | null } | null;
  const place = { clinic: body.clinic as { id: string; name: string }, limits: body.limits as DepositPlace['limits'] };
  if (!box) return { ...place, dropbox: null, why: 'none' };
  if (box.stale) return { ...place, dropbox: null, why: 'stale' };
  if (!dropboxCertified(s, app.signKey, { app: app.clientId, clinic, version: box.version, publicKey: box.public_key }, box.certificate)) return { ...place, dropbox: null, why: 'not_vouched' };
  return { ...place, dropbox: { version: box.version, publicKey: box.public_key, vouched: true }, why: null };
}

/** What a deposit's header says (step 9, point 3): the file's name, type and sizes, its key `P`, the SPS2 header's record id, and the app's own id for the patient. */
export interface DepositHeader { name: string; type: string; size: number; chunks: number; key: Uint8Array; record: string; patient: string }

/** The header sealed to the drop box's key, which only a key the app vouched for (`depositPlace`) is. */
export function sealDepositHeader(s: Sodium, dropbox: VouchedDropbox, h: DepositHeader): string {
  if (dropbox.vouched !== true) throw new SpineError('the drop box\'s key was not checked against the app\'s certificate: use depositPlace');
  const plain = JSON.stringify({ v: 1, name: h.name, type: h.type, size: h.size, chunks: h.chunks, key: toB64(s, h.key), record: h.record, patient: h.patient });
  return toB64(s, s.crypto_box_seal(s.from_string(plain), fromB64(s, dropbox.publicKey)));
}

export interface Deposit { id: string; size: number; state: 'uploading' | 'pending' | 'accepted' | 'rejected' | 'expired'; created_at: string; expires_at: string; received?: number }

/**
 * Starts a deposit (point 4): the sealed file's size, the sealed header and the version it was sealed to. The answer's `secret` is told once: keep it with the deposit's id
 * (`sessionStorage`, beside the upload), since every later call about the deposit needs it and Spine keeps only its hash. Sent again with the same `idempotencyKey` (the answer
 * was lost), Spine answers the same deposit with a new secret and a new upload token; the ones before stop working.
 */
export async function startDeposit(at: DepositAt, clinic: string, o: { size: number; header: string; dropboxVersion: number }, idempotencyKey: string): Promise<{ deposit: Deposit; upload: Upload; secret: string }> {
  const body = await depositCall(at, 'POST', `/clinics/${encodeURIComponent(clinic)}/uploads`, { size: o.size, header: o.header, dropbox_version: o.dropboxVersion }, { 'idempotency-key': idempotencyKey });
  if (typeof body.secret !== 'string' || !body.deposit || !body.upload) throw new SpineError('deposit: not in the guide\'s form (no secret: is this Spine older than the deposit secrets?)');
  return { deposit: body.deposit as Deposit, upload: body.upload as Upload, secret: body.secret };
}

const followed = (secret: string) => ({ 'x-deposit-secret': secret });

/** Where a deposit stands (point 6), by its id and its secret, from any drop-box session of the same clinic. */
export async function depositState(at: DepositAt, id: string, secret: string): Promise<Deposit> {
  return (await depositCall(at, 'GET', `/${encodeURIComponent(id)}`, undefined, followed(secret))).deposit as Deposit;
}

/** Every byte is there (point 5): the deposit waits for review. A finish sent again for one that waits answers the same. */
export async function finishDeposit(at: DepositAt, id: string, secret: string): Promise<Deposit> {
  return (await depositCall(at, 'POST', `/${encodeURIComponent(id)}/finish`, undefined, followed(secret))).deposit as Deposit;
}

/** Ends a deposit that is not finished. */
export async function cancelDeposit(at: DepositAt, id: string, secret: string): Promise<void> {
  await depositCall(at, 'DELETE', `/${encodeURIComponent(id)}`, undefined, followed(secret));
}
