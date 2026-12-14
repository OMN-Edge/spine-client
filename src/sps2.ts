import type { Sodium } from './sodium.js';

/**
 * A large record, sealed in independent chunks (Spine's clinic backbone guide, "Sealing a large record", format `SPS2`): a scan or an X-ray too big to seal whole, which a viewer
 * opens a chunk at a time and an upload sends a piece at a time, with a few megabytes in memory whatever the size. Spine reads none of it.
 *
 * The bytes: `SPS2`, a 16-byte prefix in the clear (the first 16 bytes of every nonce), the header (1,024 bytes of JSON padded with spaces, sealed: 1,040), then the chunks of
 * 4 MiB, each sealed with the nonce `<prefix> || <index, 8 bytes big-endian>`; the header's nonce ends in eight bytes of 1. The key is derived from the file's key, so one key is
 * never used by two ciphers: `crypto_kdf_derive_from_key(32, 1, "SPINEbig", <the file's key>)`.
 */
export const CHUNK = 4_194_304;
const MAGIC = [0x53, 0x50, 0x53, 0x32];
const HEADER = 1_040;
export const START = 4 + 16 + HEADER;
const SEALED_CHUNK = CHUNK + 16;

export type Sps2Header = { v: 2; name: string; type: string; chunk: number; chunks: number; size: number } & ({ clinic: string; file: string; record: string } | { inbox: string; study: string });

/** The key a large record is sealed with, from the file's key. */
export const bigKey = (s: Sodium, fileKey: Uint8Array) => s.crypto_kdf_derive_from_key(32, 1, 'SPINEbig', fileKey);
const nonce = (prefix: Uint8Array, index: bigint) => { const n = new Uint8Array(24); n.set(prefix); new DataView(n.buffer).setBigUint64(16, index, false); return n; };
/** How many chunks, and the sealed size to declare, for content of `size` bytes. */
export const chunksOf = (size: number) => Math.ceil(size / CHUNK);
export const sealedSize = (size: number) => START + size + 16 * chunksOf(size);
/** Where chunk `i` starts in the sealed bytes, and how long it is sealed. */
export const chunkRange = (size: number, i: number) => { const from = START + i * SEALED_CHUNK; const len = Math.min(CHUNK, size - i * CHUNK) + 16; return { from, to: from + len - 1 }; };

/** Where a sealed large file belongs: a record of a clinic's file, or a study sent to a patient's inbox (Spine's guide, "A large file in a visit"). The header names it. */
export type Place = { clinic: string; file: string; record: string } | { inbox: string; study: string };

/** The magic, the prefix and the sealed header: the first 1,060 bytes. The header names the place the file belongs to, and nothing else does. */
export function sealHead(s: Sodium, key: Uint8Array, prefix: Uint8Array, h: Place & { name: string; type: string; size: number }): Uint8Array {
  const at = 'inbox' in h ? { inbox: h.inbox, study: h.study } : { clinic: h.clinic, file: h.file, record: h.record };
  const json = new TextEncoder().encode(JSON.stringify({ v: 2, ...at, name: h.name, type: h.type, chunk: CHUNK, chunks: chunksOf(h.size), size: h.size }));
  if (json.length > 1024) throw new Error('the header is longer than 1,024 bytes: the name is too long');
  // Padded to 1,024 bytes, not characters: a name with ș or ă takes two bytes a letter.
  const padded = new Uint8Array(1024).fill(0x20);
  padded.set(json);
  const out = new Uint8Array(START);
  out.set(MAGIC); out.set(prefix, 4); out.set(s.crypto_secretbox_easy(padded, nonce(prefix, 0xFFFFFFFFFFFFFFFFn), key), 20);
  return out;
}
/** Chunk `i` of the content, sealed. */
export const sealChunk = (s: Sodium, key: Uint8Array, prefix: Uint8Array, i: number, bytes: Uint8Array) => s.crypto_secretbox_easy(bytes, nonce(prefix, BigInt(i)), key);

/** Whether a header names exactly this place: the clinic, the file and the record, or the inbox and the study. */
const names = (h: Record<string, unknown>, at: Place) => ('inbox' in at
  ? h.inbox === at.inbox && h.study === at.study && !('clinic' in h)
  : h.clinic === at.clinic && h.file === at.file && h.record === at.record && !('inbox' in h));

/** The header, opened and checked against the place it must belong to (a clinic's record, or a study of an inbox); null when it does not open or names another. */
export function openHead(s: Sodium, key: Uint8Array, head: Uint8Array, expect: Place): (Sps2Header & { prefix: Uint8Array }) | null {
  if (head.length < START || MAGIC.some((b, i) => head[i] !== b)) return null;
  const prefix = head.slice(4, 20);
  try {
    const h = JSON.parse(new TextDecoder().decode(s.crypto_secretbox_open_easy(head.slice(20, START), nonce(prefix, 0xFFFFFFFFFFFFFFFFn), key))) as Sps2Header;
    if (h.v !== 2 || !names(h as unknown as Record<string, unknown>, expect) || typeof h.name !== 'string' || typeof h.type !== 'string' || !Number.isSafeInteger(h.size) || h.size < 0 || h.chunk !== CHUNK || h.chunks !== chunksOf(h.size)) return null;
    return { ...h, prefix };
  } catch { return null; }
}
/** Chunk `i`, opened; null when it is not that chunk of that record. */
export function openChunk(s: Sodium, key: Uint8Array, prefix: Uint8Array, i: number, sealed: Uint8Array): Uint8Array | null {
  try { return s.crypto_secretbox_open_easy(sealed, nonce(prefix, BigInt(i)), key); } catch { return null; }
}

/**
 * The sealed bytes of `file`, made a piece at a time as an upload asks for them (the guide: "Seal one chunk, send it as part of the current piece, and let it go"): only the
 * chunks a piece overlaps are sealed, the last one kept for the next piece, so memory stays a few chunks whatever the size. Sealing is the same for the same key, prefix and
 * content, so an upload cut off by a reload goes on from where Spine holds by sealing again from there with the prefix it kept. `onChunk` sees each sealed chunk once, in order
 * (a study's hash is made from them).
 */
export function sealedSource(s: Sodium, key: Uint8Array, prefix: Uint8Array, file: Blob, h: Place & { name: string; type: string }, onChunk: (sealed: Uint8Array, i: number) => void = () => undefined) {
  const head = sealHead(s, key, prefix, { ...h, size: file.size });
  const size = sealedSize(file.size);
  let last: { i: number; bytes: Uint8Array } | null = null;
  let told = 0;
  const chunk = async (i: number) => {
    if (last?.i !== i) {
      last = { i, bytes: sealChunk(s, key, prefix, i, new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer())) };
      if (i === told) { onChunk(last.bytes, i); told++; }
    }
    return last.bytes;
  };
  return {
    size, head,
    /** Bytes `start` to `end` (not included) of the sealed record, as a Blob does. */
    async slice(start: number, end: number): Promise<Blob> {
      const parts: BlobPart[] = [];
      if (start < START) parts.push(head.slice(start, Math.min(end, START)) as Uint8Array<ArrayBuffer>);
      for (let i = Math.max(0, Math.floor((Math.max(start, START) - START) / SEALED_CHUNK)); i < chunksOf(file.size) && START + i * SEALED_CHUNK < end; i++) {
        const from = START + i * SEALED_CHUNK;
        const c = await chunk(i);
        parts.push(c.slice(Math.max(0, start - from), Math.min(c.length, end - from)) as Uint8Array<ArrayBuffer>);
      }
      return new Blob(parts);
    },
    /** Whether every chunk has been sealed once, so what `onChunk` saw is the whole record. */
    complete: () => told === chunksOf(file.size),
  };
}
export type SealedSource = ReturnType<typeof sealedSource>;

/** The most a study may be: Spine keeps up to 2 GiB for one. A study is never empty. */
export const MAX_STUDY = 2 * 1024 ** 3;
/**
 * A study sealed a piece at a time as it is sent, under a key made for it alone: `hash()` is the BLAKE2b-256 of the whole sealed object (the visit carries it), known once every
 * piece has gone, and null before.
 */
export function studySource(s: Sodium, file: Blob, h: { inbox: string; study: string; name: string; type: string }) {
  // The person's device takes no empty study: there is nothing to send as one.
  if (file.size < 1) throw new Error('a study holds at least one byte');
  const studyKey = s.randombytes_buf(32);
  const state = s.crypto_generichash_init(null, 32);
  let head = true;
  const source = sealedSource(s, bigKey(s, studyKey), s.randombytes_buf(16), file, h, c => {
    if (head) { s.crypto_generichash_update(state, source.head); head = false; }
    s.crypto_generichash_update(state, c);
  });
  let hash: Uint8Array | null = null;
  return {
    source, key: studyKey, chunks: chunksOf(file.size),
    hash: () => {
      if (!hash && source.complete()) { if (head) s.crypto_generichash_update(state, source.head); hash = s.crypto_generichash_final(state, 32); }
      return hash;
    },
  };
}

/** The BLAKE2b-256 of a file's content, read a chunk at a time: how an upload cut off knows the file picked again is the one it was sending. */
export async function contentHash(s: Sodium, file: Blob): Promise<Uint8Array> {
  const state = s.crypto_generichash_init(null, 32);
  for (let i = 0; i < chunksOf(file.size); i++) s.crypto_generichash_update(state, new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer()));
  return s.crypto_generichash_final(state, 32);
}

/** The most a file opened here may be: it is opened whole in the browser's memory (keeping one seals it a piece at a time, with no limit; opening chunk by chunk is not built). */
export const MAX_BYTES = 1024 * 1024 * 1024;

/** A whole file sealed as SPS2 at once: the reference the piece-by-piece sealing (`sealedSource`) is held to in the tests. */
export async function sealFile(s: Sodium, fileKey: Uint8Array, file: Blob, h: Place & { name: string; type: string }): Promise<Blob> {
  const key = bigKey(s, fileKey);
  const prefix = s.randombytes_buf(16);
  const parts: BlobPart[] = [sealHead(s, key, prefix, { ...h, size: file.size }) as Uint8Array<ArrayBuffer>];
  for (let i = 0; i < chunksOf(file.size); i++) parts.push(sealChunk(s, key, prefix, i, new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer())) as Uint8Array<ArrayBuffer>);
  return new Blob(parts);
}

/** A whole SPS2 record opened back into its content, every chunk checked in order and the sizes held to the header's. */
export function openFile(s: Sodium, fileKey: Uint8Array, sealed: Uint8Array, expect: Place): { header: Sps2Header; content: Uint8Array } | null {
  const key = bigKey(s, fileKey);
  const h = openHead(s, key, sealed.subarray(0, START), expect);
  if (!h || sealed.length !== sealedSize(h.size)) return null;
  const out = new Uint8Array(h.size);
  for (let i = 0; i < h.chunks; i++) {
    const r = chunkRange(h.size, i);
    const c = openChunk(s, key, h.prefix, i, sealed.subarray(r.from, r.to + 1));
    if (!c) return null;
    out.set(c, i * CHUNK);
  }
  return { header: h, content: out };
}
