import { describe, expect, it } from 'vitest';
import { sodium } from './sodium.js';
import { CHUNK, START, bigKey, chunkRange, chunksOf, openFile, sealFile, sealedSize, sealedSource } from '../sps2.js';

/** The large record format of Spine's guide, on invented bytes: the sizes the guide's examples give, a round trip, and every way a record is tampered with refused. */
describe('a large record (SPS2)', { timeout: 120_000 }, () => {
  it('seals piece by piece the same bytes as sealing the whole, from any point, so an upload goes on after a reload', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    const content = s.randombytes_buf(CHUNK * 2 + 777);
    const blob = new Blob([content as Uint8Array<ArrayBuffer>]);
    const at = { clinic: 'c', file: 'f', record: 'r', name: 'scanare.bin', type: 'application/octet-stream' };
    const whole = new Uint8Array(await (await sealFile(s, key, blob, at)).arrayBuffer());
    const prefix = whole.slice(4, 20);
    const told: number[] = [];
    const src = sealedSource(s, bigKey(s, key), prefix, blob, at, (_c, i) => told.push(i));
    expect(src.size).toBe(whole.length);
    // Pieces of 256 KiB multiples cut across chunk boundaries, then a reload: a new source with the kept prefix, from a point inside chunk 1.
    const out = new Uint8Array(whole.length);
    for (let from = 0; from < 3 * 262_144 * 7; from += 262_144 * 7) out.set(new Uint8Array(await (await src.slice(from, Math.min(whole.length, from + 262_144 * 7))).arrayBuffer()), from);
    const again = sealedSource(s, bigKey(s, key), prefix, blob, at);
    const resumeAt = 3 * 262_144 * 7;
    out.set(new Uint8Array(await (await again.slice(resumeAt, whole.length)).arrayBuffer()), resumeAt);
    expect(s.compare(out, whole)).toBe(0);
    // Each chunk is told once, in order, however the pieces fell.
    expect(told).toEqual([0, 1]);
    expect(s.compare(new Uint8Array(await (await src.slice(5, 1500)).arrayBuffer()), whole.slice(5, 1500))).toBe(0);
  });

  it('declares the sizes the guide\'s examples give', () => {
    // "A clinic keeps a 10,000,000-byte archive: 3 chunks ... 10,001,108 bytes. Chunk 2, the last, is bytes 8,389,700 to 10,001,107."
    expect(chunksOf(10_000_000)).toBe(3);
    expect(sealedSize(10_000_000)).toBe(10_001_108);
    expect(chunkRange(10_000_000, 2)).toEqual({ from: 8_389_700, to: 10_001_107 });
    // "a 700 MB scan (734,003,200 bytes: 175 chunks ...) ... 734,007,060 bytes", and chunk 100 is bytes 419,433,060 to 423,627,379.
    expect(sealedSize(734_003_200)).toBe(734_007_060);
    expect(chunkRange(734_003_200, 100)).toEqual({ from: 419_433_060, to: 423_627_379 });
    expect(START).toBe(1_060);
  });

  it('opens what it sealed, across several chunks, and checks the clinic, the file and the record', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    const content = s.randombytes_buf(CHUNK * 2 + 12_345);
    const sealed = new Uint8Array(await (await sealFile(s, key, new Blob([content as Uint8Array<ArrayBuffer>]), { clinic: 'cab-1', file: 'care-1', record: 'rec-1', name: 'tomografie-ștefan-ă.dcm', type: 'application/dicom' })).arrayBuffer());
    expect(sealed.length).toBe(sealedSize(content.length));
    const opened = openFile(s, key, sealed, { clinic: 'cab-1', file: 'care-1', record: 'rec-1' });
    // A name with letters of two bytes keeps the header at 1,040 bytes.
    expect(opened?.header).toMatchObject({ v: 2, name: 'tomografie-ștefan-ă.dcm', chunks: 3, size: content.length });
    expect(s.compare(opened!.content, content)).toBe(0);
    expect(openFile(s, key, sealed, { clinic: 'cab-1', file: 'care-2', record: 'rec-1' })).toBeNull();
    expect(openFile(s, key, sealed, { clinic: 'cab-1', file: 'care-1', record: 'rec-2' })).toBeNull();
    expect(openFile(s, s.crypto_secretbox_keygen(), sealed, { clinic: 'cab-1', file: 'care-1', record: 'rec-1' })).toBeNull();
  });

  it('refuses a record cut short, a chunk changed, or two chunks swapped', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    const content = s.randombytes_buf(CHUNK + 100);
    const sealed = new Uint8Array(await (await sealFile(s, key, new Blob([content as Uint8Array<ArrayBuffer>]), { clinic: 'c', file: 'f', record: 'r', name: 'x.bin', type: 'application/octet-stream' })).arrayBuffer());
    const at = { clinic: 'c', file: 'f', record: 'r' };
    expect(openFile(s, key, sealed.slice(0, sealed.length - 1), at)).toBeNull();
    const changed = sealed.slice(); changed[START + 10] ^= 1;
    expect(openFile(s, key, changed, at)).toBeNull();
    // The first chunk's bytes put where the second's are: each opens only as its own index.
    const a = chunkRange(content.length, 0), b = chunkRange(content.length, 1);
    const swapped = sealed.slice(); swapped.set(sealed.subarray(a.from, a.from + (b.to - b.from + 1)), b.from);
    expect(openFile(s, key, swapped, at)).toBeNull();
  });

  // The guide: ceil(size / 4 MiB) chunks, so an empty file has none and is 1,060 bytes sealed.
  it('seals an empty file with no chunk, as the guide counts', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    expect(chunksOf(0)).toBe(0);
    expect(sealedSize(0)).toBe(1_060);
    const sealed = new Uint8Array(await (await sealFile(s, key, new Blob([]), { clinic: 'c', file: 'f', record: 'r', name: 'gol.txt', type: 'text/plain' })).arrayBuffer());
    expect(sealed.length).toBe(1_060);
    expect(openFile(s, key, sealed, { clinic: 'c', file: 'f', record: 'r' })?.content.length).toBe(0);
  });
});

describe('a scan sent to a patient as a study', { timeout: 120_000 }, () => {
  it('matches the guide\'s example sizes: 40 MB is 10 chunks, 41,944,260 bytes sealed', () => {
    expect(chunksOf(41_943_040)).toBe(10);
    expect(sealedSize(41_943_040)).toBe(41_944_260);
    expect(chunkRange(41_943_040, 3).from).toBe(12_584_020);
  });

});


describe('a study sealed as it is sent', { timeout: 120_000 }, () => {
  it('gives the same hash as sealing the study whole, once every piece has gone', async () => {
    const s = await sodium();
    const { studySource } = await import('../sps2.js');
    const content = new Blob([s.randombytes_buf(CHUNK + 999) as Uint8Array<ArrayBuffer>]);
    const st = studySource(s, content, { inbox: 'inbox-1', study: 'study-1', name: 'scanare.zip', type: 'application/zip' });
    expect(st.hash()).toBeNull();
    const bytes = new Uint8Array(st.source.size);
    for (let from = 0; from < st.source.size; from += 1_048_576) bytes.set(new Uint8Array(await (await st.source.slice(from, Math.min(st.source.size, from + 1_048_576))).arrayBuffer()), from);
    expect(s.compare(st.hash()!, s.crypto_generichash(32, bytes, null))).toBe(0);
    expect(st.chunks).toBe(2);
    // The same bytes open as the study: its header names the inbox and the study.
    const head = JSON.parse(new TextDecoder().decode(s.crypto_secretbox_open_easy(bytes.slice(20, START), new Uint8Array([...bytes.slice(4, 20), 255, 255, 255, 255, 255, 255, 255, 255]), bigKey(s, st.key)))) as { inbox: string; study: string; size: number };
    expect(head).toMatchObject({ inbox: 'inbox-1', study: 'study-1', size: CHUNK + 999 });
  });
});
