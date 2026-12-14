import { describe, expect, it } from 'vitest';
import { openFile, sealFile, studySource } from '../sps2.js';
import { sodium } from './sodium.js';

/** The two places a large file belongs to, as the header names them: a clinic's record, or a study sent to a person's inbox. One never opens as the other. */
describe('where a large file belongs', () => {
  it('opens a study as that study of that inbox, and not as another, nor as a clinic\'s record', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    const content = s.randombytes_buf(1000);
    const sealed = new Uint8Array(await (await sealFile(s, key, new Blob([content as Uint8Array<ArrayBuffer>]), { inbox: 'in-1', study: 'st-1', name: 'scan.zip', type: 'application/zip' })).arrayBuffer());
    expect(openFile(s, key, sealed, { inbox: 'in-1', study: 'st-1' })?.content).toEqual(content);
    expect(openFile(s, key, sealed, { inbox: 'in-1', study: 'st-2' })).toBeNull();
    expect(openFile(s, key, sealed, { inbox: 'in-2', study: 'st-1' })).toBeNull();
    // A header that names a study is never taken for a record, even by one who passes its names along.
    expect(openFile(s, key, sealed, { clinic: 'in-1', file: 'st-1', record: 'st-1' })).toBeNull();
  });

  it('opens a clinic\'s record only as that record, not as a study', async () => {
    const s = await sodium();
    const key = s.crypto_secretbox_keygen();
    const sealed = new Uint8Array(await (await sealFile(s, key, new Blob([new Uint8Array(10)]), { clinic: 'c', file: 'f', record: 'r', name: 'x', type: 'x' })).arrayBuffer());
    expect(openFile(s, key, sealed, { clinic: 'c', file: 'f', record: 'r' })).not.toBeNull();
    expect(openFile(s, key, sealed, { inbox: 'c', study: 'r' })).toBeNull();
  });

  it('makes no empty study, which the person\'s device would refuse', async () => {
    const s = await sodium();
    expect(() => studySource(s, new Blob([]), { inbox: 'in-1', study: 'st-1', name: 'gol', type: 'x' })).toThrow(/at least one byte/);
  });
});
