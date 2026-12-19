import { fromB64, toB64, type Sodium } from './sodium.js';

/**
 * The app's certificate of a version of one of its clinics' drop-box keys (Spine's backbone guide, step 9, "The drop box's keys"): the app's server signs it, Spine keeps no
 * key without it, and the app's page and a patient's device seal nothing to a key the app's own signing key did not sign.
 */

/** What the app's signing key signs to vouch for a version of one of its clinics' drop-box keys: a domain line, then the app, the clinic, the version and the key, one to a line. */
export const dropboxKeyMessage = (o: { app: string; clinic: string; version: number; publicKey: string }): string =>
  `spine-dropbox-key:v1\n${o.app}\n${o.clinic}\n${o.version}\n${o.publicKey}`;

/** The app's certificate of a drop-box key: its signature over `dropboxKeyMessage`, with its signing key's private half (base64url, libsodium's 64 bytes). */
export function signDropboxKey(s: Sodium, o: { app: string; clinic: string; version: number; publicKey: string }, signPrivate: string): string {
  return toB64(s, s.crypto_sign_detached(s.from_string(dropboxKeyMessage(o)), fromB64(s, signPrivate)));
}

/** Whether `certificate` is the app's signature, with its signing key `signKey` (the public half the app registered), over this app, clinic, version and key. */
export function dropboxCertified(s: Sodium, signKey: string, o: { app: string; clinic: string; version: number; publicKey: string }, certificate: string | null | undefined): boolean {
  if (typeof certificate !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(certificate)) return false;
  try {
    return s.crypto_sign_verify_detached(fromB64(s, certificate), s.from_string(dropboxKeyMessage(o)), fromB64(s, signKey));
  } catch {
    return false;
  }
}
