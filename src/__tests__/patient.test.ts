import { describe, expect, it } from 'vitest';
import { copyVersions, openCopy, patientHalf, patientKeyPair, patientLabel, patientSeed, readCopy, readCopyVersion, sealCopy } from '../patient.js';
import { keyPair } from '../backbone.js';
import { toB64 } from '../sodium.js';
import { sodium } from './sodium.js';

/** A patient's key made of two halves, and their copy of a care file, on invented ids and keys. */
describe('a patient\'s key', () => {
  it('is the same from the same root, patient and share, and another for another patient, root version or share', async () => {
    const s = await sodium();
    const root = new Uint8Array(32).fill(3), share = toB64(s, new Uint8Array(32).fill(9));
    const key = (n: number, patient: string, sh = share) => patientKeyPair(s, patientSeed(s, patientHalf(s, root, n, patient), sh)).publicKey;
    expect(key(1, 'patient-0042')).toBe(key(1, 'patient-0042'));
    expect(new Set([key(1, 'patient-0042'), key(1, 'patient-0043'), key(2, 'patient-0042'), key(1, 'patient-0042', toB64(s, new Uint8Array(32).fill(8)))]).size).toBe(4);
    expect(patientLabel(s, root, 1, 'patient-0042')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(patientLabel(s, root, 1, 'patient-0042')).not.toBe(patientLabel(s, root, 2, 'patient-0042'));
  });

  it('is made as Spine\'s guide writes it: keyed BLAKE2b of the named texts, the two halves as the key', async () => {
    const s = await sodium();
    const root = new Uint8Array(32).fill(5), spine = new Uint8Array(32).fill(6);
    const half = s.crypto_generichash(32, s.from_string('spine-patient-half:v1:patient-0042'), root);
    expect(patientHalf(s, root, 1, 'patient-0042')).toEqual(half);
    expect(patientLabel(s, root, 1, 'patient-0042')).toBe(toB64(s, s.crypto_generichash(32, s.from_string('spine-patient-label:v1:patient-0042'), root)));
    expect(patientSeed(s, half, toB64(s, spine))).toEqual(s.crypto_generichash(32, s.from_string('spine-patient-key'), new Uint8Array([...half, ...spine])));
  });

  it('refuses a root, a half or a share of the wrong size, and a version that is not a whole number from 1', async () => {
    const s = await sodium();
    expect(() => patientHalf(s, new Uint8Array(16), 1, 'p')).toThrow(/32 bytes/);
    expect(() => patientLabel(s, new Uint8Array(32), 0, 'p')).toThrow(/version/);
    expect(() => patientSeed(s, new Uint8Array(32), toB64(s, new Uint8Array(31)))).toThrow(/32 bytes/);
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
