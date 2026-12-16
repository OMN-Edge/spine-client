import { fromB64, toB64, type Sodium } from './sodium.js';
import type { KeyPair } from './backbone.js';

/**
 * A patient's key and their copy of a care file (Spine's backbone guide, `docs/clinic-backbone.md`, steps 10 and 11): what the app's server makes for a patient who signs in
 * with no key of their own, what the care team's devices seal to it, and what the patient's browser reads with no session. Every byte string is base64url without padding.
 */

const text = (s: Sodium, x: string) => s.from_string(x);
const rootOf = (root: Uint8Array) => { if (root.length !== 32) throw new Error('the patient key root is 32 bytes'); return root; };
const versionOf = (n: number) => { if (!Number.isInteger(n) || n < 1) throw new Error('the root\'s version is a whole number from 1'); return n; };

/** The label Spine keeps its half under (step 11): it names nobody to Spine, and the app keeps nothing to find it again, since it makes it again. 43 characters. */
export const patientLabel = (s: Sodium, root: Uint8Array, n: number, patient: string) =>
  toB64(s, s.crypto_generichash(32, text(s, `spine-patient-label:v${versionOf(n)}:${patient}`), rootOf(root)));

/** The app's half of a patient's key (step 11), from its root: never sent anywhere, never kept. */
export const patientHalf = (s: Sodium, root: Uint8Array, n: number, patient: string) =>
  s.crypto_generichash(32, text(s, `spine-patient-half:v${versionOf(n)}:${patient}`), rootOf(root));

/**
 * The seed of a patient's key from the two halves (step 11), and the key pair it makes: the same every time, on every device. The app keeps the public half for the care team
 * and gives the seed to the patient's signed-in page in the answer to a request (never in an address), then forgets it.
 */
export function patientSeed(s: Sodium, half: Uint8Array, share: string): Uint8Array {
  const spine = fromB64(s, share);
  if (half.length !== 32 || spine.length !== 32) throw new Error('each half of a patient\'s key is 32 bytes');
  const both = new Uint8Array(64);
  both.set(half); both.set(spine, 32);
  return s.crypto_generichash(32, text(s, 'spine-patient-key'), both);
}
export function patientKeyPair(s: Sodium, seed: Uint8Array): KeyPair {
  const k = s.crypto_box_seed_keypair(seed);
  return { publicKey: toB64(s, k.publicKey), privateKey: toB64(s, k.privateKey) };
}

/** Where a copy is: the clinic, the care file, and the copy's id once Spine has given it (from the second version on). */
export interface CopyPlace { clinic: string; file: string; copy?: string }

/**
 * A patient's copy (step 10), sealed by a writer's device to the patient's public key: `crypto_box_seal` of JSON holding the clinic's id, the care file's id and, when known,
 * the copy's, so a copy shown under another clinic, file or copy is noticed when it is opened. Spine makes the copy's id at its first version, so that one names no copy.
 */
export function sealCopy(s: Sodium, patientPublicKey: string, place: CopyPlace, body: Record<string, unknown>): Uint8Array {
  const taken = ['v', 'clinic', 'file', 'copy', 'at'].filter(x => x in body);
  if (taken.length) throw new Error(`a copy's body cannot hold ${taken.join(', ')}`);
  const plain = { v: 1, clinic: place.clinic, file: place.file, ...(place.copy ? { copy: place.copy } : {}), at: new Date().toISOString(), ...body };
  return s.crypto_box_seal(text(s, JSON.stringify(plain)), fromB64(s, patientPublicKey));
}

/** A copy opened with the patient's key pair, or null: it does not open, is not JSON, or names another clinic, file or copy than the one it was read as. */
export function openCopy<T = Record<string, unknown>>(s: Sodium, kp: KeyPair, place: Required<CopyPlace>, bytes: Uint8Array): (T & { at: string }) | null {
  try {
    const body = JSON.parse(s.to_string(s.crypto_box_seal_open(bytes, fromB64(s, kp.publicKey), fromB64(s, kp.privateKey)))) as { v?: number; clinic?: string; file?: string; copy?: string };
    if (body.v !== 1 || body.clinic !== place.clinic || body.file !== place.file) return null;
    return body.copy === undefined || body.copy === place.copy ? body as T & { at: string } : null;
  } catch { return null; }
}

/** Where the patient's browser reads a copy from: Spine's address, with no session. */
export interface CopyAt { server: string; fetch?: typeof fetch }

const copyUrl = (at: CopyAt, copy: string, rest = '') => `${at.server}/api/backbone/copies/${encodeURIComponent(copy)}${rest}`;
const bytesOf = async (r: Response, what: string) => {
  if (!r.ok) {
    const body = await r.json().catch(() => ({})) as { code?: string };
    throw Object.assign(new Error(`${what}: Spine answered ${r.status}${body.code ? ` (${body.code})` : ''}`), { status: r.status, code: body.code });
  }
  return new Uint8Array(await r.arrayBuffer());
};

/** The current version of a copy, sealed, and the version's id (`404 not_found` for an id that is no copy, an ended one, or one whose app is not open). */
export async function readCopy(at: CopyAt, copy: string): Promise<{ bytes: Uint8Array; version: string }> {
  const r = await (at.fetch ?? fetch)(copyUrl(at, copy));
  const bytes = await bytesOf(r, 'copy');
  return { bytes, version: r.headers.get('x-copy-version') ?? '' };
}

/** A copy's versions, the current one first, 500 at a time (`before` a time for the next page). */
export async function copyVersions(at: CopyAt, copy: string, before?: string): Promise<{ current: string; versions: Array<{ id: string; size: number; created_at: string }> }> {
  const r = await (at.fetch ?? fetch)(copyUrl(at, copy, `/versions${before ? `?before=${encodeURIComponent(before)}` : ''}`));
  const body = JSON.parse(new TextDecoder().decode(await bytesOf(r, 'copy versions'))) as { current: string; versions: Array<{ id: string; size: number; created_at: string }> };
  return { current: body.current, versions: body.versions ?? [] };
}

/** One version of a copy, sealed. */
export async function readCopyVersion(at: CopyAt, copy: string, version: string): Promise<Uint8Array> {
  return bytesOf(await (at.fetch ?? fetch)(copyUrl(at, copy, `/versions/${encodeURIComponent(version)}`)), 'copy version');
}
