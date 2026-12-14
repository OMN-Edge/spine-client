/**
 * The libsodium functions the package uses, as libsodium-wrappers and libsodium-wrappers-sumo have them: the app passes its own loaded instance (`await sodium.ready`), so the
 * package carries no copy of libsodium and the app chooses which build it loads.
 */
export interface Sodium {
  readonly crypto_box_NONCEBYTES: number;
  readonly crypto_secretbox_NONCEBYTES: number;
  readonly base64_variants: { URLSAFE_NO_PADDING: number } & Record<string, number>;
  crypto_kdf_derive_from_key(length: number, id: number, context: string, key: Uint8Array): Uint8Array;
  crypto_secretbox_keygen(): Uint8Array;
  crypto_secretbox_easy(message: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array;
  crypto_secretbox_open_easy(box: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array;
  crypto_box_keypair(): { publicKey: Uint8Array; privateKey: Uint8Array };
  crypto_box_seed_keypair(seed: Uint8Array): { publicKey: Uint8Array; privateKey: Uint8Array };
  crypto_box_seal(message: Uint8Array, publicKey: Uint8Array): Uint8Array;
  crypto_box_seal_open(sealed: Uint8Array, publicKey: Uint8Array, privateKey: Uint8Array): Uint8Array;
  crypto_box_open_easy(box: Uint8Array, nonce: Uint8Array, publicKey: Uint8Array, privateKey: Uint8Array): Uint8Array;
  crypto_sign_keypair(): { publicKey: Uint8Array; privateKey: Uint8Array };
  crypto_sign_detached(message: Uint8Array, privateKey: Uint8Array): Uint8Array;
  crypto_sign_verify_detached(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
  crypto_generichash(length: number, message: Uint8Array, key: Uint8Array | null): Uint8Array;
  // The hash's state is libsodium's own; it is only handed back to it.
  crypto_generichash_init(key: Uint8Array | null, length: number): unknown;
  crypto_generichash_update(state: unknown, message: Uint8Array): void;
  crypto_generichash_final(state: unknown, length: number): Uint8Array;
  randombytes_buf(length: number): Uint8Array;
  from_string(text: string): Uint8Array;
  to_string(bytes: Uint8Array): string;
  from_base64(text: string, variant?: number): Uint8Array;
  to_base64(bytes: Uint8Array, variant?: number): string;
}

/** Every byte string between an app and Spine is base64url without padding. */
export const toB64 = (s: Sodium, v: Uint8Array) => s.to_base64(v, s.base64_variants.URLSAFE_NO_PADDING);
export const fromB64 = (s: Sodium, v: string) => s.from_base64(v, s.base64_variants.URLSAFE_NO_PADDING);
