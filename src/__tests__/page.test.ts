import { createHash, createPublicKey, verify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { backboneCall, recordReader } from '../backbone.js';
import { codeFromFragment, dpopProof, finishClinicSignIn, openBackbone, pageKey, startClinicSignIn, type ClinicPage } from '../page.js';
import { spineApp } from '../app.js';
import { sodium } from './sodium.js';

/**
 * A person of the clinic signing in from their own page, against a stand-in Spine: a key the page cannot export, the code in the fragment, the token redeemed with a
 * proof and no secret, and every backbone call proved by the same key. Every key, name and address is invented.
 */
const URL_ = 'https://spine.test';
const PAGE: ClinicPage = { url: URL_, clientId: 'app-1', redirectUri: 'https://app.test/back' };
const partOf = (jwt: string, i: number) => JSON.parse(Buffer.from(jwt.split('.')[i], 'base64url').toString());
/** The proof checked as Spine checks it: its key, its signature, and what it names. */
const checked = (proof: string) => {
  const [h, c, sig] = proof.split('.');
  const head = partOf(proof, 0);
  const key = createPublicKey({ key: head.jwk, format: 'jwk' });
  return { head, claims: partOf(proof, 1), ok: verify('sha256', Buffer.from(`${h}.${c}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url')) };
};

describe('a clinic’s person signs in from their page', () => {
  it('makes a key whose private half cannot be read out, and proofs Spine can check', async () => {
    const key = await pageKey();
    expect(key.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('jwk', key.privateKey)).rejects.toThrow();
    const proof = await dpopProof(key, 'GET', `${URL_}/api/backbone/clinics?x=1`, 'session-1');
    const { head, claims, ok } = checked(proof);
    expect(ok).toBe(true);
    expect(head).toMatchObject({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk });
    expect(head.jwk.d).toBeUndefined();
    expect(claims).toMatchObject({ htm: 'GET', htu: `${URL_}/api/backbone/clinics`, ath: createHash('sha256').update('session-1').digest('base64url') });
    expect(Math.abs(claims.iat - Date.now() / 1000)).toBeLessThan(5);
    expect(claims.jti).not.toBe(checked(await dpopProof(key, 'GET', `${URL_}/api/backbone/clinics`)).claims.jti);
  });

  it('asks for the answer in the fragment, and takes a code only for this sign-in, from this Spine', async () => {
    const start = await startClinicSignIn(PAGE);
    const q = new URL(start.url).searchParams;
    expect([q.get('response_mode'), q.get('scope'), q.get('code_challenge')]).toEqual(['fragment', 'openid clinic', createHash('sha256').update(start.verifier).digest('base64url')]);
    await expect(startClinicSignIn(PAGE, { scope: ['openid', 'visits'] })).rejects.toThrow(/clinic/);
    expect(codeFromFragment(PAGE, `#code=c-1&state=${start.state}&iss=${encodeURIComponent(URL_)}`, start.state)).toBe('c-1');
    expect(() => codeFromFragment(PAGE, `#code=c-1&state=another&iss=${encodeURIComponent(URL_)}`, start.state)).toThrow(/not for this sign-in/);
    expect(() => codeFromFragment(PAGE, `#code=c-1&state=${start.state}&iss=https%3A%2F%2Fother.test`, start.state)).toThrow(/other\.test/);
    expect(() => codeFromFragment(PAGE, `#error=access_denied&state=${start.state}`, start.state)).toThrow(/access_denied/);
  });

  it('redeems the code with a proof and no secret, opens a session the same way, and proves every backbone call', async () => {
    const key = await pageKey();
    const seen: Array<{ url: string; headers: Record<string, string>; body?: string }> = [];
    const fetchFn = (async (input: string, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      seen.push({ url: input, headers, body: typeof init?.body === 'string' ? init.body : init?.body instanceof URLSearchParams ? init.body.toString() : undefined });
      const u = new URL(input);
      const reply = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
      if (u.pathname === '/api/oauth/token') return reply({ access_token: 'at-1', token_type: 'DPoP', id_token: 'id-1', scope: 'openid clinic', expires_in: 600 });
      if (u.pathname === '/api/backbone/sessions') return reply({ session: 's-1', expires_at: '2027-01-01T00:00:00Z' });
      if (u.pathname.endsWith('/records/r-1')) return new Response(new Uint8Array([1, 2, 3]), { status: 206, headers: { 'content-range': 'bytes 0-2/3', 'x-key-version': '1' } });
      return reply({ clinics: [] });
    }) as unknown as typeof fetch;
    const page = { ...PAGE, fetch: fetchFn };
    const t = await finishClinicSignIn(page, 'c-1', 'v-1', key);
    expect(t).toEqual({ accessToken: 'at-1', idToken: 'id-1', scope: ['openid', 'clinic'], expiresIn: 600 });
    expect(seen[0].body).not.toContain('client_secret');
    expect(checked(seen[0].headers.dpop).claims).toMatchObject({ htm: 'POST', htu: `${URL_}/api/oauth/token` });
    expect(checked(seen[0].headers.dpop).claims.ath).toBeUndefined();
    const { session } = await openBackbone(page, t.accessToken, key);
    expect(checked(seen[1].headers.dpop).claims).toMatchObject({ htu: `${URL_}/api/backbone/sessions`, ath: createHash('sha256').update('at-1').digest('base64url') });
    const at = { server: URL_, session, key, fetch: fetchFn };
    await backboneCall(at, 'GET', '/clinics');
    await recordReader(at, 'c-9', 'r-1').read(0, 2);
    for (const call of seen.slice(2)) {
      expect(call.headers.authorization).toBe('DPoP s-1');
      const { ok, claims } = checked(call.headers.dpop);
      expect(ok && claims.htu === call.url && claims.ath === createHash('sha256').update('s-1').digest('base64url')).toBe(true);
    }
  });

  it('refuses a token that is not bound to the page’s key', async () => {
    const fetchFn = (async () => new Response(JSON.stringify({ access_token: 'at-1', token_type: 'Bearer', id_token: 'id-1' }), { status: 200 })) as unknown as typeof fetch;
    await expect(finishClinicSignIn({ ...PAGE, fetch: fetchFn }, 'c-1', 'v-1', await pageKey())).rejects.toThrow(/bound/);
  });

  it('will not start a clinic sign-in from the app’s server', async () => {
    const s = await sodium();
    const app = spineApp({ url: URL_, clientId: 'app-1', redirectUri: PAGE.redirectUri, name: 'Cabinet App', keys: { sign: { public: 'x', private: 'x' }, box: { public: 'x', private: 'x' } }, sodium: s, fetch: (async () => new Response('{}')) as unknown as typeof fetch });
    await expect(app.start({ scope: ['openid', 'clinic'] })).rejects.toThrow(/page/);
  });
});

describe('who works at the app’s clinics', () => {
  it('reads the clinics a clinic sign-in names, and refuses claims not in the guide’s form', async () => {
    const { clinicsOf } = await import('../app.js');
    expect(clinicsOf({ spine_clinics: [{ id: 'clinic-0000000001', member: 'member-000000001', role: 'doctor', extra: 1 }] })).toEqual([{ id: 'clinic-0000000001', member: 'member-000000001', role: 'doctor' }]);
    expect(clinicsOf({ spine_clinics: [] })).toEqual([]);
    expect(() => clinicsOf({})).toThrow(/spine_clinics/);
    expect(() => clinicsOf({ spine_clinics: [{ id: 'c', member: 'm', role: 'chief' }] })).toThrow(/spine_clinics/);
  });

  it('asks for a clinic’s members with an assertion for exactly that address', async () => {
    const s = await sodium();
    const seen: string[] = [];
    const sign = s.crypto_sign_keypair(), box = s.crypto_box_keypair();
    const toB = (v: Uint8Array) => Buffer.from(v).toString('base64url');
    const fetchFn = (async (input: string, init?: RequestInit) => {
      const u = new URL(input);
      if (u.pathname === '/.well-known/openid-configuration') return new Response(JSON.stringify({ issuer: URL_, jwks_uri: `${URL_}/jwks`, token_endpoint: `${URL_}/t`, authorization_endpoint: `${URL_}/a` }));
      seen.push(String((init?.headers as Record<string, string>).authorization));
      return new Response(JSON.stringify({ members: [{ member: 'm-1', sub: 's-1', role: 'desk', since: '2026-12-01T00:00:00Z' }] }));
    }) as unknown as typeof fetch;
    const app = spineApp({ url: URL_, clientId: 'app-1', redirectUri: PAGE.redirectUri, name: 'Cabinet App', keys: { sign: { public: toB(sign.publicKey), private: toB(sign.privateKey) }, box: { public: toB(box.publicKey), private: toB(box.privateKey) } }, sodium: s, fetch: fetchFn });
    expect(await app.members('clinic-0000000001')).toEqual([{ member: 'm-1', sub: 's-1', role: 'desk', since: '2026-12-01T00:00:00Z' }]);
    const claims = JSON.parse(Buffer.from(seen[0].slice('Bearer '.length).split('.')[1], 'base64url').toString());
    expect(claims.aud).toBe(`${URL_}/api/backbone/apps/clinics/clinic-0000000001/members`);
  });
});
