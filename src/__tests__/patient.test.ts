import { describe, expect, it } from 'vitest';
import { copyVersions, openCopy, openPageSealed, pageKeyPair, patientKeyPair, readCopy, readCopyVersion, sealCopy } from '../patient.js';
import { keyPair } from '../backbone.js';
import { toB64 } from '../sodium.js';
import { sodium } from './sodium.js';

/** A patient's key as the page gets it, and their copy of a care file, on invented ids and keys. */
describe('a patient\'s key', () => {
  it('is the same from the same seed, and opens in the page only with the page\'s key', async () => {
    const s = await sodium();
    const seed = new Uint8Array(32).fill(3);
    expect(patientKeyPair(s, seed)).toEqual(patientKeyPair(s, seed));
    const page = pageKeyPair(s);
    const sealed = toB64(s, s.crypto_box_seal(seed, s.from_base64(page.publicKey, s.base64_variants.URLSAFE_NO_PADDING)));
    expect(openPageSealed(s, sealed, page)).toEqual(patientKeyPair(s, seed));
    expect(() => openPageSealed(s, sealed, pageKeyPair(s))).toThrow(/does not open/);
    const short = toB64(s, s.crypto_box_seal(new Uint8Array(31), s.from_base64(page.publicKey, s.base64_variants.URLSAFE_NO_PADDING)));
    expect(() => openPageSealed(s, short, page)).toThrow(/not one/);
  });
});

describe('a patient\'s copy', () => {
  it('opens with the patient\'s key only, as the copy of the clinic and file it was sealed for', async () => {
    const s = await sodium();
    const patient = keyPair(s), other = keyPair(s);
    const first = sealCopy(s, patient.publicKey, { clinic: 'c-1', file: 'f-1' }, { chart: 'Control, nothing to do' });
    const at = { clinic: 'c-1', file: 'f-1', copy: 'k-1' };
    expect(openCopy(s, patient, at, first)?.chart).toBe('Control, nothing to do');
    expect(openCopy(s, other, at, first)).toBeNull();
    expect(openCopy(s, patient, { ...at, file: 'f-2' }, first)).toBeNull();
    expect(openCopy(s, patient, { ...at, clinic: 'c-2' }, first)).toBeNull();
    const later = sealCopy(s, patient.publicKey, at, { chart: 'v2' });
    expect(openCopy(s, patient, at, later)?.chart).toBe('v2');
    expect(openCopy(s, patient, { ...at, copy: 'k-2' }, later)).toBeNull();
    expect(() => sealCopy(s, patient.publicKey, at, { file: 'f-9' })).toThrow(/cannot hold file/);
  });

  it('is read by its id with no session: the current version with its id, the list, and one version', async () => {
    const seen: Array<{ url: string; headers?: HeadersInit }> = [];
    const fetchFn = (async (url: string, init?: RequestInit) => {
      seen.push({ url, headers: init?.headers });
      if (url.endsWith('/copies/k%2F1')) return new Response(new Uint8Array([1, 2, 3]), { headers: { 'x-copy-version': 'v-2' } });
      if (url.endsWith('/copies/k%2F1/versions')) return Response.json({ current: 'v-2', versions: [{ id: 'v-2', size: 3, created_at: '2026-12-16T10:00:00Z' }] });
      if (url.endsWith('/copies/k%2F1/versions/v-1')) return new Response(new Uint8Array([4]));
      return Response.json({ error: 'no copy', code: 'not_found' }, { status: 404 });
    }) as unknown as typeof fetch;
    const at = { server: 'https://spine.test', fetch: fetchFn };
    expect(await readCopy(at, 'k/1')).toEqual({ bytes: new Uint8Array([1, 2, 3]), version: 'v-2' });
    expect((await copyVersions(at, 'k/1')).current).toBe('v-2');
    expect(await readCopyVersion(at, 'k/1', 'v-1')).toEqual(new Uint8Array([4]));
    await expect(readCopy(at, 'gone')).rejects.toMatchObject({ status: 404, code: 'not_found' });
    expect(seen.every(c => !c.headers || !('authorization' in (c.headers as Record<string, string>)))).toBe(true);
  });
});
