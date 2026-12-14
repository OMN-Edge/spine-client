import { describe, expect, it } from 'vitest';
import { heldUpTo, sendPieces } from '../pieces.js';

/** Sending in pieces against a stand-in that answers as Spine's upload routes do: `308` with how far it holds, `200` at the end. */
const standIn = (size: number, o: { dropAt?: number; hideRange?: boolean } = {}) => {
  const held = new Uint8Array(size);
  let upTo = 0;
  const seen: string[] = [];
  let dropped = false;
  const fetchFn = (async (_url: string, init: RequestInit) => {
    const range = String((init.headers as Record<string, string>)['content-range']);
    seen.push(range);
    const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(range);
    if (m && o.dropAt !== undefined && !dropped && Number(m[1]) >= o.dropAt) { dropped = true; throw new TypeError('connection dropped'); }
    if (m) {
      const from = Number(m[1]);
      if (from !== upTo) return new Response(null, { status: 308, headers: upTo ? { range: `bytes=0-${upTo - 1}` } : {} });
      held.set(new Uint8Array(await (init.body as Blob).arrayBuffer()), from);
      upTo = Number(m[2]) + 1;
    }
    if (upTo === size) return new Response(null, { status: 200 });
    return new Response(null, { status: 308, headers: o.hideRange || !upTo ? {} : { range: `bytes=0-${upTo - 1}` } });
  }) as unknown as typeof fetch;
  return { fetchFn, held, seen, upTo: () => upTo };
};

describe('sending in pieces', () => {
  it('sends every byte in pieces of the upload\'s multiple, and says how far Spine holds', async () => {
    const bytes = new Uint8Array(1000).map((_, i) => i % 251);
    const st = standIn(bytes.length);
    const progress: number[] = [];
    await sendPieces({ url: 'https://spine.test/u', headers: {}, piece_multiple: 256 }, new Blob([bytes]), { fetch: st.fetchFn, pieceBytes: 300, onProgress: h => progress.push(h) });
    expect(st.held).toEqual(bytes);
    expect(st.seen).toEqual(['bytes 0-255/1000', 'bytes 256-511/1000', 'bytes 512-767/1000', 'bytes 768-999/1000']);
    expect(progress).toEqual([256, 512, 768, 1000]);
  });

  it('goes on from what Spine holds after the connection drops, asking Spine when its Range cannot be read', async () => {
    const bytes = new Uint8Array(1000).fill(3);
    const st = standIn(bytes.length, { dropAt: 512, hideRange: true });
    await sendPieces({ url: 'https://spine.test/u', headers: {}, piece_multiple: 256 }, new Blob([bytes]), { fetch: st.fetchFn, pieceBytes: 256, pause: async () => undefined, received: async () => st.upTo() });
    expect(st.held).toEqual(bytes);
    expect(st.seen).toContain('bytes */1000');
  });

  it('stops when Spine keeps taking nothing, instead of asking for ever', async () => {
    const never = (async () => new Response(null, { status: 308 })) as unknown as typeof fetch;
    await expect(sendPieces({ url: 'u', headers: {}, piece_multiple: 1 }, new Blob([new Uint8Array(10)]), { fetch: never, pieceBytes: 4 })).rejects.toThrow(/takes no more/);
  });

  it('reads how far Spine holds from its Range header', () => {
    expect(heldUpTo('bytes=0-511')).toBe(512);
    expect(heldUpTo(null)).toBe(0);
  });
});

describe('a piece that cannot be made', () => {
  it('fails at once, never taken for a dropped connection and waited on', async () => {
    let waited = 0;
    const st = standIn(10);
    const broken = { size: 10, slice: async () => { throw new Error('the file cannot be read'); } };
    await expect(sendPieces({ url: 'u', headers: {}, piece_multiple: 1 }, broken, { fetch: st.fetchFn, pause: async ms => { waited += ms; } })).rejects.toThrow(/cannot be read/);
    expect(waited).toBe(0);
    expect(st.seen).toEqual([]);
  });
});
