/**
 * Sending sealed bytes to Spine in pieces: a large record of a clinic (the clinic backbone guide, "Large records", step 2), a study to a patient's inbox (the guide for apps,
 * "A large file in a visit") and a patient's file to a clinic's drop box all go the same way. `PUT <url>` with the upload's headers and `Content-Range`, each piece but the last a
 * multiple of `piece_multiple`; `308` with `Range` until the last, which answers `200`. It goes on from what Spine says it holds, never from what was sent, so a piece cut off is
 * sent again from the first byte Spine does not have.
 */
export interface Upload { url: string; headers: Record<string, string>; piece_multiple: number }
/** What is sent: a Blob, or sealed bytes made a piece at a time as they are asked for (`sealedSource`). */
export interface PieceSource { size: number; slice(start: number, end: number): Blob | Promise<Blob> }

/** Where Spine says the next piece starts: one past the last byte it holds (`Range: bytes=0-<last>`), or 0 when it holds none. */
export const heldUpTo = (range: string | null) => { const m = /bytes=0-(\d+)/.exec(range ?? ''); return m ? Number(m[1]) + 1 : 0; };

export interface PieceOptions {
  /** The bytes Spine holds, after each piece. */
  onProgress?: (held: number) => void;
  /** About how large a piece is (16 MiB), rounded down to a multiple of the upload's `piece_multiple`. */
  pieceBytes?: number;
  fetch?: typeof fetch;
  /**
   * How far Spine got, asked of Spine itself (`GET …/uploads/<upload>` or the study's state): a bucket's `Range` header cannot always be read by a browser (the guides say so),
   * and Spine's answer can. Null when it cannot say.
   */
  received?: () => Promise<number | null>;
  /** Where to start: where Spine holds up to, for an upload that goes on after a reload. */
  startAt?: number;
  pause?: (ms: number) => Promise<void>;
}

/** Sends `source` in pieces; resolves when the last is taken, and fails when the connection keeps dropping or Spine stops taking more (every wait ends). */
export async function sendPieces(up: Upload, source: PieceSource, o: PieceOptions = {}): Promise<void> {
  const fetchFn = o.fetch ?? fetch;
  const onProgress = o.onProgress ?? (() => undefined);
  const received = o.received ?? (async () => null);
  const pause = o.pause ?? ((ms: number) => new Promise<void>(r => setTimeout(r, ms)));
  const piece = Math.max(up.piece_multiple, Math.floor((o.pieceBytes ?? 16 * 1024 * 1024) / up.piece_multiple) * up.piece_multiple);
  let from = o.startAt ?? 0, tries = 0, stuck = 0;
  /** Where Spine holds up to: its `Range` when it can be read, else Spine's own answer; when neither is known, where it was (the piece is sent again, never all of it). */
  const held = async (range: string | null, unknown: number) => (range ? heldUpTo(range) : (await received().catch(() => null)) ?? unknown);
  while (from < source.size) {
    const to = Math.min(source.size, from + piece) - 1;
    // The piece is made before it is sent: a file that cannot be read, or bytes that cannot be sealed, fail at once and are not taken for a dropped connection.
    const body = await source.slice(from, to + 1);
    let r: Response;
    try {
      r = await fetchFn(up.url, { method: 'PUT', headers: { ...up.headers, 'content-range': `bytes ${from}-${to}/${source.size}` }, body });
    } catch {
      // The connection dropped: wait a little longer each time (1, 2, 4, 8, 16 seconds), ask how far it got, and go on from there.
      if (++tries > 5) throw new Error('the upload stopped: the connection keeps dropping');
      await pause(1000 * 2 ** (tries - 1));
      const asked = await fetchFn(up.url, { method: 'PUT', headers: { ...up.headers, 'content-range': `bytes */${source.size}` } }).catch(() => null);
      if (asked?.status === 200 || asked?.status === 201) { onProgress(source.size); return; }
      from = asked?.status === 308 ? await held(asked.headers.get('range'), from) : (await received().catch(() => null)) ?? from;
      continue;
    }
    if (r.status === 200 || r.status === 201) { onProgress(source.size); return; }
    if (r.status !== 308) throw new Error(`the upload was refused (${r.status})`);
    const next = await held(r.headers.get('range'), from);
    // A Spine that keeps answering without taking more is an error, not a loop.
    if (next <= from && ++stuck > 5) throw new Error('the upload stopped: Spine takes no more of it');
    if (next > from) stuck = 0;
    from = next;
    tries = 0;
    onProgress(from);
  }
}
