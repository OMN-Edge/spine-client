import type { Sodium } from './sodium.js';
import { CHUNK, START, bigKey, chunkRange, chunksOf, openChunk, openHead, type Place, type Sps2Header } from './sps2.js';

/** Reads bytes `from` to `to` (both included) of a sealed record, as the app fetches them (Spine's `Range` read, a local file's slice). */
export type ReadRange = (from: number, to: number) => Promise<Uint8Array>;

/** How many opened chunks are kept at once (4 MiB each): enough for the slices around the one shown, never the whole scan. */
export const KEEP_CHUNKS = 8;
/** How many range reads run at once: Spine gives an account eight read slots, and the viewer must leave some for everything else. */
export const READS_AT_ONCE = 3;
/** How long to wait before a read is tried again, and how many times (a server busy, a slot not free yet). */
const RETRY_MS = [300, 1200];

/**
 * A sealed large record (SPS2) opened a piece at a time (Spine's guide, "Sealing a large record": "a viewer opens chunk N alone"): its header read and checked first, then only the
 * chunks that hold the bytes asked for, each fetched with a range read and opened as that chunk of that record, so one moved, swapped or taken from another record does not open.
 * The last chunks opened are kept, so the slices around the one shown come without another fetch; the content is never held whole.
 */
export interface Chunked {
  header: Sps2Header;
  /**
   * Bytes `from` to `to` (not included) of the content. `wanted` says whether they are still wanted when a chunk's turn to be read comes (the slice shown has moved far off): if
   * not, that read is not made and this one fails; a reader that still wants a chunk another gave up on has it read again.
   */
  read(from: number, to: number, wanted?: () => boolean): Promise<Uint8Array>;
}

export class ChunkError extends Error {}
/** A chunk not read because nobody wanted it any more when its turn came. */
class Dropped extends ChunkError {}

/** Opens the record's header with the file's key, checked against where it must belong; null when it does not open or names another record. */
export async function openChunked(s: Sodium, fileKey: Uint8Array, readRange: ReadRange, expect: Place, keep = KEEP_CHUNKS, pause = (ms: number) => new Promise<void>(r => setTimeout(r, ms))): Promise<Chunked | null> {
  const key = bigKey(s, fileKey);
  const head = await readRange(0, START - 1).catch(() => null);
  const header = head ? openHead(s, key, head, expect) : null;
  if (!header) return null;
  const opened = new Map<number, Promise<Uint8Array>>();
  // Reads wait their turn, a few at a time; one whose chunk has left the kept ones before its turn came is not made at all.
  let running = 0;
  const waiting: Array<() => void> = [];
  const turn = () => new Promise<void>(go => { if (running < READS_AT_ONCE) { running++; go(); } else waiting.push(() => { running++; go(); }); });
  const done = () => { running--; waiting.shift()?.(); };
  const fetchChunk = async (i: number, from: number, to: number, mine: () => boolean): Promise<Uint8Array> => {
    await turn();
    try {
      if (!mine()) throw new Dropped(`chunk ${i} is no longer wanted`);
      for (let attempt = 0; ; attempt++) {
        try { return await readRange(from, to); } catch (err) {
          if (attempt >= RETRY_MS.length || !mine()) throw err;
          await pause(RETRY_MS[attempt]!);
        }
      }
    } finally { done(); }
  };
  const chunk = (i: number, wanted: () => boolean): Promise<Uint8Array> => {
    const had = opened.get(i);
    if (had) { opened.delete(i); opened.set(i, had); return had; }
    const { from, to } = chunkRange(header.size, i);
    const p: Promise<Uint8Array> = fetchChunk(i, from, to, wanted).then(sealed => {
      // A range answered short or long is not that chunk: never padded, never cut.
      if (sealed.length !== to - from + 1) throw new ChunkError(`chunk ${i} came ${sealed.length} bytes, not ${to - from + 1}`);
      const plain = openChunk(s, key, header.prefix, i, sealed);
      if (!plain) throw new ChunkError(`chunk ${i} does not open as this record's`);
      return plain;
    });
    // A failed fetch is not kept: asked again, it is fetched again (and a late failure never takes out a newer fetch of the same chunk).
    p.catch(() => { if (opened.get(i) === p) opened.delete(i); });
    opened.set(i, p);
    while (opened.size > keep) opened.delete(opened.keys().next().value!);
    return p;
  };
  return {
    header,
    async read(from, to, wanted = () => true) {
      if (from < 0 || to > header.size || from > to) throw new ChunkError(`bytes ${from} to ${to} are not in the record's ${header.size}`);
      const out = new Uint8Array(to - from);
      const first = Math.floor(from / CHUNK), last = Math.min(chunksOf(header.size), Math.ceil(to / CHUNK)) - 1;
      // A chunk another reader gave up on before its turn is read again for this one, while this one still wants it.
      const get = (i: number) => chunk(i, wanted).catch(err => (err instanceof Dropped && wanted() ? chunk(i, wanted) : Promise.reject(err)));
      const parts = await Promise.all(Array.from({ length: Math.max(0, last - first + 1) }, (_, k) => get(first + k)));
      parts.forEach((plain, k) => {
        const at = (first + k) * CHUNK;
        const a = Math.max(from, at), b = Math.min(to, at + plain.length);
        if (b > a) out.set(plain.subarray(a - at, b - at), a - from);
      });
      return out;
    },
  };
}
