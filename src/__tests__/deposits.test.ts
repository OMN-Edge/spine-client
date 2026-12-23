import { describe, expect, it } from 'vitest';
import { spineApp } from '../app.js';
import { keyPair, openSealedKey } from '../backbone.js';
import { cancelDeposit, depositPlace, depositState, finishDeposit, sealDepositHeader, setDropbox, startDeposit, type VouchedDropbox } from '../deposits.js';
import { dropboxCertified, dropboxKeyMessage } from '../dropbox-key.js';
import { pageKey } from '../page.js';
import { fromB64, toB64 } from '../sodium.js';
import { sodium } from './sodium.js';

/**
 * A clinic's drop box vouched for by the app, and a patient's deposit followed by its own secret (Spine's backbone guide, step 9), against a stand-in Spine that answers as
 * the guide says. Every key, name and id is invented.
 */
const URL_ = 'https://spine.test';
const CLINIC = 'clinic-0123456789abcdef';

async function setUp() {
  const s = await sodium();
  const sign = s.crypto_sign_keypair(), box = s.crypto_box_keypair();
  const app = spineApp({
    url: URL_, clientId: 'app-1', redirectUri: 'https://app.test/back', name: 'Cabinet App', sodium: s,
    keys: { sign: { public: toB64(s, sign.publicKey), private: toB64(s, sign.privateKey) }, box: { public: toB64(s, box.publicKey), private: toB64(s, box.privateKey) } },
  });
  return { s, app, signKey: toB64(s, sign.publicKey) };
}

const answer = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

describe('a clinic\'s drop box, vouched for by the app', () => {
  it('signs the drop box\'s key for this app, clinic and version, and checks it with the app\'s key alone', async () => {
    const { s, app, signKey } = await setUp();
    const dropbox = keyPair(s);
    const cert = app.dropboxCertificate(CLINIC, 2, dropbox.publicKey);
    expect(cert).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(dropboxKeyMessage({ app: 'app-1', clinic: CLINIC, version: 2, publicKey: dropbox.publicKey })).toBe(`spine-dropbox-key:v1\napp-1\n${CLINIC}\n2\n${dropbox.publicKey}`);
    const o = { app: 'app-1', clinic: CLINIC, version: 2, publicKey: dropbox.publicKey };
    expect(dropboxCertified(s, signKey, o, cert)).toBe(true);
    // Another version, clinic, app or key, another signer, or none: not vouched.
    expect(dropboxCertified(s, signKey, { ...o, version: 3 }, cert)).toBe(false);
    expect(dropboxCertified(s, signKey, { ...o, clinic: 'clinic-somewhere-else' }, cert)).toBe(false);
    expect(dropboxCertified(s, signKey, { ...o, app: 'app-2' }, cert)).toBe(false);
    expect(dropboxCertified(s, signKey, { ...o, publicKey: keyPair(s).publicKey }, cert)).toBe(false);
    expect(dropboxCertified(s, toB64(s, s.crypto_sign_keypair().publicKey), o, cert)).toBe(false);
    expect(dropboxCertified(s, signKey, o, null)).toBe(false);
    expect(() => app.dropboxCertificate(CLINIC, 0, dropbox.publicKey)).toThrow();
    // A clinic id not in Spine's form (with a line break, or too short) is not signed: the message is one value to a line.
    expect(() => app.dropboxCertificate(`${CLINIC}\n2`, 1, dropbox.publicKey)).toThrow();
    expect(() => app.dropboxCertificate('short', 1, dropbox.publicKey)).toThrow();
  });

  it('sets a version from a reviewer\'s page with the certificate, its private half sealed to each reviewer', async () => {
    const { s, app } = await setUp();
    const sent: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchFn = (async (url: string, init: RequestInit) => { sent.push({ url, body: JSON.parse(String(init.body)) }); return answer(200, { ok: true, version: 1 }); }) as unknown as typeof fetch;
    const at = { server: URL_, session: 's-1', key: await pageKey(), fetch: fetchFn };
    const dropbox = keyPair(s), ana = keyPair(s), bogdan = keyPair(s);
    const cert = app.dropboxCertificate(CLINIC, 1, dropbox.publicKey);
    const done = await setDropbox(s, at, CLINIC, 1, dropbox, [{ id: 'm-ana', public_key: ana.publicKey }, { id: 'm-bogdan', public_key: bogdan.publicKey }], { 'm-ana': ana.publicKey, 'm-bogdan': bogdan.publicKey }, cert);
    expect(done.ok).toBe(true);
    expect(sent[0]!.url).toBe(`${URL_}/api/backbone/clinics/${CLINIC}/dropbox`);
    expect(sent[0]!.body).toMatchObject({ version: 1, public_key: dropbox.publicKey, certificate: cert });
    const wrapped = sent[0]!.body.wrapped as Array<{ member_id: string; wrapped: string }>;
    expect(wrapped.map(w => w.member_id)).toEqual(['m-ana', 'm-bogdan']);
    expect(openSealedKey(s, wrapped[0]!.wrapped, ana)).toEqual(fromB64(s, dropbox.privateKey));
    expect(openSealedKey(s, wrapped[1]!.wrapped, ana)).toBeNull();
  });
});

describe('a patient\'s deposit', () => {
  it('seals the header only to a key the app vouched for, and says why there is none otherwise', async () => {
    const { s, app, signKey } = await setUp();
    const dropbox = keyPair(s);
    let shown: Record<string, unknown> | null = { version: 1, public_key: dropbox.publicKey, stale: false, certificate: app.dropboxCertificate(CLINIC, 1, dropbox.publicKey) };
    const fetchFn = (async () => answer(200, { clinic: { id: CLINIC, name: 'Cabinet Exemplu' }, dropbox: shown, limits: { max_bytes: 10, per_session_bytes: 10, per_session_count: 2, days: 30 } })) as unknown as typeof fetch;
    const at = { server: URL_, session: 'd-1', fetch: fetchFn };
    const me = { clientId: 'app-1', signKey };
    const place = await depositPlace(s, at, CLINIC, me);
    expect(place.why).toBeNull();
    const header = sealDepositHeader(s, place.dropbox!, { name: 'radiografie.png', type: 'image/png', size: 1000, chunks: 1, key: s.randombytes_buf(32), record: 'r-1', patient: 'patient-0042' });
    expect(JSON.parse(s.to_string(s.crypto_box_seal_open(fromB64(s, header), fromB64(s, dropbox.publicKey), fromB64(s, dropbox.privateKey))))).toMatchObject({ v: 1, name: 'radiografie.png', patient: 'patient-0042' });
    // A key Spine gave that the app did not sign (another one, or one made before certificates), a drop box that waits, or none.
    const other = keyPair(s);
    shown = { version: 1, public_key: other.publicKey, stale: false, certificate: app.dropboxCertificate(CLINIC, 1, dropbox.publicKey) };
    expect(await depositPlace(s, at, CLINIC, me)).toMatchObject({ dropbox: null, why: 'not_vouched' });
    shown = { version: 1, public_key: dropbox.publicKey, stale: false, certificate: null };
    expect(await depositPlace(s, at, CLINIC, me)).toMatchObject({ dropbox: null, why: 'not_vouched' });
    shown = { version: 1, public_key: dropbox.publicKey, stale: true, certificate: null };
    expect(await depositPlace(s, at, CLINIC, me)).toMatchObject({ dropbox: null, why: 'stale' });
    shown = null;
    expect(await depositPlace(s, at, CLINIC, me)).toMatchObject({ dropbox: null, why: 'none' });
    // A key that was not checked is not sealed to.
    expect(() => sealDepositHeader(s, { version: 1, publicKey: other.publicKey } as unknown as VouchedDropbox, { name: 'x', type: 'x', size: 1, chunks: 1, key: s.randombytes_buf(32), record: 'r', patient: 'p' })).toThrow();
  });

  it('keeps the deposit\'s secret from the start and sends it with every call about the deposit', async () => {
    const seen: Array<{ url: string; method: string; headers: Record<string, string> }> = [];
    const fetchFn = (async (url: string, init: RequestInit) => {
      seen.push({ url, method: init.method ?? 'GET', headers: init.headers as Record<string, string> });
      if (url.endsWith('/uploads')) return answer(200, { deposit: { id: 'dep-0123456789abcdef', size: 10, state: 'uploading', received: 0 }, upload: { url: `${URL_}/u`, headers: {}, piece_multiple: 262144 }, secret: 's3cr3t-made-up-for-this-test-0123456789abcd' });
      if ((init.headers as Record<string, string>)['x-deposit-secret'] !== 's3cr3t-made-up-for-this-test-0123456789abcd') return answer(404, { error: 'no such deposit', code: 'not_found' });
      if (init.method === 'DELETE') return answer(200, { ok: true });
      return answer(200, { deposit: { id: 'dep-0123456789abcdef', size: 10, state: url.endsWith('/finish') ? 'pending' : 'uploading' } });
    }) as unknown as typeof fetch;
    const at = { server: URL_, session: 'd-1', fetch: fetchFn };
    const started = await startDeposit(at, CLINIC, { size: 10, header: 'aGVhZGVy', dropboxVersion: 1 }, 'idem-1');
    expect(started.secret).toBe('s3cr3t-made-up-for-this-test-0123456789abcd');
    expect(seen[0]!.headers['idempotency-key']).toBe('idem-1');
    expect((await depositState(at, started.deposit.id, started.secret)).state).toBe('uploading');
    expect((await finishDeposit(at, started.deposit.id, started.secret)).state).toBe('pending');
    await cancelDeposit(at, started.deposit.id, started.secret);
    expect(seen.slice(1).map(c => [c.method, c.url.replace(URL_, '')])).toEqual([
      ['GET', '/api/backbone/deposits/dep-0123456789abcdef'], ['POST', '/api/backbone/deposits/dep-0123456789abcdef/finish'], ['DELETE', '/api/backbone/deposits/dep-0123456789abcdef'],
    ]);
    // Without it, the deposit is not there.
    await expect(depositState(at, started.deposit.id, 'not-the-secret')).rejects.toMatchObject({ status: 404, code: 'not_found' });
    // A Spine that gives no secret is older than the deposit secrets: said, not taken.
    const old = { ...at, fetch: (async () => answer(200, { deposit: { id: 'x' }, upload: { url: 'u', headers: {}, piece_multiple: 1 } })) as unknown as typeof fetch };
    await expect(startDeposit(old, CLINIC, { size: 10, header: 'aGVhZGVy', dropboxVersion: 1 }, 'idem-2')).rejects.toThrow(/secret/);
  });
});
