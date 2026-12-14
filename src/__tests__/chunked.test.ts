import { describe, expect, it } from 'vitest';
import { KEEP_CHUNKS, READS_AT_ONCE, openChunked } from '../chunked.js';
import { CHUNK, START, sealFile } from '../sps2.js';
import { sodium } from './sodium.js';

/** A sealed large record opened a chunk at a time, on invented bytes: only the chunks asked for, each checked as that chunk of that record, a few reads at once. */
const bytesOf = async (b: Blob) => new Uint8Array(await b.arrayBuffer());

describe('a sealed record read a piece at a time', { timeout: 120_000 }, () => {
  const at = { clinic: 'c', file: 'f', record: 'r' };
  const seal = async (content: Uint8Array) => { const s = await sodium(); const key = s.crypto_secretbox_keygen(); return { s, key, sealed: await bytesOf(await sealFile(s, key, new Blob([content as Uint8Array<ArrayBuffer>]), { ...at, name: 'x', type: 'application/octet-stream' })) }; };
  /** Range reads of `sealed`, counted, as Spine answers them. */
  const reader = (sealed: Uint8Array) => { const asked: Array<[number, number]> = []; return { asked, read: async (a: number, b: number) => { asked.push([a, b]); return sealed.slice(a, b + 1); } }; };

  it('fetches only the chunks that hold the bytes asked for, and keeps the last ones opened', async () => {
    const content = new Uint8Array(CHUNK * 3 + 500).map((_, i) => i % 251);
    const { s, key, sealed } = await seal(content);
    const r = reader(sealed);
    const c = (await openChunked(s, key, r.read, at))!;
    expect(c.header.size).toBe(content.length);
    // Bytes across the boundary of chunks 1 and 2: those two, and the header, are fetched; nothing else.
    expect(await c.read(CHUNK * 2 - 10, CHUNK * 2 + 10)).toEqual(content.slice(CHUNK * 2 - 10, CHUNK * 2 + 10));
    expect(r.asked.map(([a]) => a)).toEqual([0, START + (CHUNK + 16), START + 2 * (CHUNK + 16)]);
    await c.read(CHUNK * 2, CHUNK * 2 + 5);
    expect(r.asked).toHaveLength(3);
    expect(await c.read(content.length - 3, content.length)).toEqual(content.slice(-3));
  });

  it('refuses a chunk swapped for another, a short answer, or a header of another record', async () => {
    const content = new Uint8Array(CHUNK * 2 + 10).fill(7);
    const { s, key, sealed } = await seal(content);
    const swapped = sealed.slice();
    swapped.set(sealed.subarray(START, START + CHUNK + 16), START + CHUNK + 16);
    const c = (await openChunked(s, key, reader(swapped).read, at))!;
    await expect(c.read(CHUNK, CHUNK + 1)).rejects.toThrow(/does not open/);
    const short = (await openChunked(s, key, async (a, b) => sealed.slice(a, a === 0 ? b + 1 : b), at))!;
    await expect(short.read(0, 1)).rejects.toThrow(/came/);
    expect(await openChunked(s, key, reader(sealed).read, { ...at, record: 'other' })).toBeNull();
  });
});

describe('reading chunks without crowding Spine', { timeout: 120_000 }, () => {
  const at = { clinic: 'c', file: 'f', record: 'r' };
  const sealedOf = async (n: number) => { const s = await sodium(); const key = s.crypto_secretbox_keygen(); const content = new Uint8Array(CHUNK * n).map((_, i) => i % 251); return { s, key, content, sealed: await bytesOf(await sealFile(s, key, new Blob([content]), { ...at, name: 'x', type: 'x' })) }; };

  it('reads three chunks at a time at most, however many are asked at once', async () => {
    const { s, key, content, sealed } = await sealedOf(8);
    let now = 0, most = 0;
    const read = async (a: number, b: number) => { now++; most = Math.max(most, now); await new Promise(r => setTimeout(r, 5)); now--; return sealed.slice(a, b + 1); };
    const c = (await openChunked(s, key, read, at))!;
    most = 0;
    const all = await c.read(0, content.length);
    expect(all).toEqual(content);
    expect(most).toBe(READS_AT_ONCE);
  });

  it('tries a read again when it fails (a server busy, no free slot), and gives up after a few tries', async () => {
    const { s, key, content, sealed } = await sealedOf(2);
    let fails = 2;
    const flaky = async (a: number, b: number) => { if (a > 0 && fails-- > 0) throw new Error('429 too_many_reads'); return sealed.slice(a, b + 1); };
    const c = (await openChunked(s, key, flaky, at, KEEP_CHUNKS, async () => undefined))!;
    expect(await c.read(CHUNK, CHUNK + 4)).toEqual(content.slice(CHUNK, CHUNK + 4));
    const never = (await openChunked(s, key, async (a, b) => { if (a > 0) throw new Error('down'); return sealed.slice(a, b + 1); }, at, KEEP_CHUNKS, async () => undefined))!;
    await expect(never.read(0, 4)).rejects.toThrow('down');
  });

  it('does not make a read nobody wants any more when its turn comes, and reads whole what is read whole', async () => {
    const { s, key, content, sealed } = await sealedOf(6);
    const made: number[] = [];
    let release: () => void = () => undefined;
    const gate = new Promise<void>(r => { release = r; });
    const read = async (a: number, b: number) => { if (a > 0) { made.push(a); await gate; } return sealed.slice(a, b + 1); };
    const c = (await openChunked(s, key, read, at, 2))!;
    // Six chunks asked, then the reader moves on: those whose turn had not come are not read.
    let want = true;
    const asked = Array.from({ length: 6 }, (_, i) => c.read(i * CHUNK, i * CHUNK + 1, () => want).catch(() => 'dropped'));
    while (made.length < READS_AT_ONCE) await new Promise(r => setTimeout(r, 5));
    want = false;
    release();
    const out = await Promise.all(asked);
    expect(out.filter(x => x === 'dropped')).toHaveLength(6 - READS_AT_ONCE);
    expect(made).toHaveLength(READS_AT_ONCE);
    // A whole read of more chunks than are kept loses none of them.
    const whole = (await openChunked(s, key, async (a, b) => sealed.slice(a, b + 1), at, 2))!;
    expect(await whole.read(0, content.length)).toEqual(content);
  });
});
