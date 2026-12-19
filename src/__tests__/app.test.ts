import { describe, expect, it } from 'vitest';
import { copyKeyProved, jwtParts, pageKeyMessage, spineApp, usableEmail, type AppConfig } from '../app.js';
import { openPageSealed, pageKeyPair } from '../patient.js';
import { fromB64, toB64 } from '../sodium.js';
import { sodium } from './sodium.js';

/**
 * An app's server against a stand-in Spine that answers as Spine's guide says: discovery, its published key, the token route with an ID token it signs and a part the person's
 * device sealed to the app, an inbox and the feed. Every key, name and address is invented.
 */
const URL_ = 'https://spine.test';

async function setUp(o: { issuer?: string; aud?: string; signWith?: 'other'; email?: string; copy?: { pageKey?: string; sealedTo?: string; seed: Uint8Array; claimOnly?: boolean } } = {}) {
  const s = await sodium();
  const spineKey = s.crypto_sign_keypair();
  const otherKey = s.crypto_sign_keypair();
  const appSign = s.crypto_sign_keypair(), appBox = s.crypto_box_keypair();
  const person = s.crypto_box_keypair();
  const inboxKey = s.crypto_box_keypair();
  const config: AppConfig = {
    url: URL_, clientId: 'app-1', redirectUri: 'https://app.test/back', name: 'Cabinet App',
    keys: { sign: { public: toB64(s, appSign.publicKey), private: toB64(s, appSign.privateKey) }, box: { public: toB64(s, appBox.publicKey), private: toB64(s, appBox.privateKey) } },
    sodium: s,
  };
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  let nonce = '';
  const jwt = (claims: Record<string, unknown>) => {
    const part = (x: unknown) => toB64(s, s.from_string(JSON.stringify(x)));
    const head = `${part({ alg: 'EdDSA', kid: 'k1' })}.${part(claims)}`;
    return `${head}.${toB64(s, s.crypto_sign_detached(s.from_string(head), (o.signWith === 'other' ? otherKey : spineKey).privateKey))}`;
  };
  const sealedPart = () => {
    const proofOf = (seed: Uint8Array, version: number) => {
      const pair = s.crypto_box_seed_keypair(seed);
      const n2 = s.randombytes_buf(s.crypto_box_NONCEBYTES);
      return toB64(s, new Uint8Array([...n2, ...s.crypto_box_easy(s.from_string(`spine-copy-key:v1\napp-1\n${version}\n${nonce}`), n2, appBox.publicKey, pair.privateKey)]));
    };
    const copy = o.copy ? { copy_key: { public_key: toB64(s, s.crypto_box_seed_keypair(o.copy.seed).publicKey), version: 2, proof: o.copy.claimOnly ? proofOf(s.randombytes_buf(32), 2) : proofOf(o.copy.seed, 2), ...(o.copy.pageKey ? { page_key: o.copy.pageKey } : {}) } } : {};
    const part = { v: 1, client_id: 'app-1', nonce, inbox: { v: 1, server: URL_, inbox: 'in-1', key: toB64(s, inboxKey.publicKey), token: 'tok-1' }, ...copy };
    const n = s.randombytes_buf(s.crypto_box_NONCEBYTES);
    const box = new Uint8Array([...n, ...s.crypto_box_easy(s.from_string(JSON.stringify(part)), n, appBox.publicKey, person.privateKey)]);
    return toB64(s, s.from_string(JSON.stringify({ v: 1, from: toB64(s, person.publicKey), box: toB64(s, box) })));
  };
  const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  config.fetch = (async (input: string, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    const u = new URL(String(input));
    if (u.pathname === '/.well-known/openid-configuration') return answer({ issuer: o.issuer ?? URL_, jwks_uri: `${URL_}/jwks`, token_endpoint: `${URL_}/token`, authorization_endpoint: `${URL_}/authorize` });
    if (u.pathname === '/jwks') return answer({ keys: [{ kid: 'k1', kty: 'OKP', crv: 'Ed25519', x: toB64(s, spineKey.publicKey) }] });
    if (u.pathname === '/token') return answer({
      id_token: jwt({ iss: URL_, aud: o.aud ?? 'app-1', sub: 'person-1', nonce, exp: Math.floor(Date.now() / 1000) + 300, email: o.email ?? 'ana@example.test', email_verified: true }),
      access_token: 'at-1', scope: 'openid email visits', spine_sealed: sealedPart(),
      spine_page_sealed: o.copy?.pageKey ? toB64(s, s.crypto_box_seal(o.copy.seed, fromB64(s, o.copy.sealedTo ?? o.copy.pageKey))) : null,
    });
    if (u.pathname === '/api/inbox/in-1/deliveries') return answer({ id: 'd-1', at: '2026-12-14T10:00:00Z' }, 201);
    if (u.pathname === '/api/backbone/deposits/sessions') return answer({ session: 'ds-1', expires_at: '2026-12-16T12:00:00Z', clinic: { id: 'c-1' } }, 201);
    if (u.pathname === '/api/apps/events') return answer({ events: [{ id: 'e1', kind: 'taken', sub: 'person-1', inbox: 'in-1', at: '2026-12-14T10:00:00Z' }], next: 'e1', more: false });
    return answer({ error: 'not here' }, 404);
  }) as unknown as typeof fetch;
  const app = spineApp(config);
  return { s, app, calls, inboxKey, appSign, appBox, setNonce: (n: string) => { nonce = n; } };
}

describe('signing a person in', () => {
  it('asks with PKCE, then takes the code for a checked ID token and opens what the device sealed', async () => {
    const t = await setUp();
    const started = await t.app.start({ scope: ['openid', 'email', 'visits'] });
    const q = new URL(started.url).searchParams;
    expect(q.get('code_challenge')).toBe(toB64(t.s, new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(started.verifier)))));
    expect(q.get('code_challenge_method')).toBe('S256');
    expect(q.get('scope')).toBe('openid email visits');
    expect(q.get('prompt')).toBeNull();
    t.setNonce(started.nonce);
    const signed = await t.app.finish('code-1', started.verifier, started.nonce);
    expect(signed).toMatchObject({ sub: 'person-1', accessToken: 'at-1', email: { address: 'ana@example.test', verified: true } });
    expect(signed.sealed?.inbox?.inbox).toBe('in-1');
    expect(String(t.calls.find(c => c.url.endsWith('/token'))?.init?.body)).toContain(`code_verifier=${started.verifier}`);
  });

  it('refuses an ID token for another app, one Spine did not sign, a stale nonce, and a Spine that names another issuer', async () => {
    for (const [o, why] of [[{ aud: 'app-2' }, /not for this sign-in/], [{ signWith: 'other' as const }, /not signed by Spine/]] as const) {
      const t = await setUp(o);
      const started = await t.app.start({ scope: ['openid'] });
      t.setNonce(started.nonce);
      await expect(t.app.finish('code', started.verifier, started.nonce)).rejects.toThrow(why);
    }
    const t = await setUp();
    const started = await t.app.start({ scope: ['openid'] });
    t.setNonce('another');
    await expect(t.app.finish('code', started.verifier, started.nonce)).rejects.toThrow(/not for this sign-in/);
    await expect((await setUp({ issuer: 'https://elsewhere.test' })).app.start({ scope: ['openid'] })).rejects.toThrow(/issuer/);
  });
});

describe('what the app sends and reads', () => {
  it('signs a visit with the app\'s key and seals it so only the inbox opens it', async () => {
    const t = await setUp();
    const s = t.s;
    await t.app.sendVisit({ inbox: 'in-1', key: toB64(s, t.inboxKey.publicKey), token: 'tok-1' }, { date: '2026-12-01', title: 'Control', files: [{ name: 'plan.pdf', type: 'application/pdf', data: new Uint8Array([1, 2, 3]) }] });
    const call = t.calls.find(c => c.url.endsWith('/deliveries'))!;
    expect((call.init?.headers as Record<string, string>).authorization).toBe('Bearer tok-1');
    const sealed = fromB64(s, JSON.parse(String(call.init?.body)).body);
    const signed = JSON.parse(s.to_string(s.crypto_box_seal_open(sealed, t.inboxKey.publicKey, t.inboxKey.privateKey))) as { envelope: string; sig: string };
    expect(s.crypto_sign_verify_detached(fromB64(s, signed.sig), s.from_string(signed.envelope), t.appSign.publicKey)).toBe(true);
    const envelope = JSON.parse(signed.envelope);
    expect(envelope).toMatchObject({ v: 1, kind: 'visit', clinic: { name: 'Cabinet App', sign_key: toB64(s, t.appSign.publicKey), box_key: toB64(s, t.appBox.publicKey) }, visit: { title: 'Control', files: [{ name: 'plan.pdf', data: toB64(s, new Uint8Array([1, 2, 3])) }] } });
  });

  it('reads the feed with an assertion signed by the app\'s own key, for that route alone', async () => {
    const t = await setUp();
    const got = await t.app.events();
    expect(got.events.map(e => e.kind)).toEqual(['taken']);
    const proof = String((t.calls.find(c => c.url.includes('/api/apps/events'))!.init?.headers as Record<string, string>).authorization).slice('Bearer '.length);
    const parts = jwtParts(t.s, proof)!;
    expect(t.s.crypto_sign_verify_detached(parts.signature, t.s.from_string(parts.signed), t.appSign.publicKey)).toBe(true);
    expect(parts.claims).toMatchObject({ iss: 'app-1', sub: 'app-1', aud: `${URL_}/api/apps/events` });
    expect(Number(parts.claims.exp) - Number(parts.claims.iat)).toBe(120);
  });

  it('opens a link from the person\'s device only when it is sealed to a clinic and lies around the appointment, and finds no address', async () => {
    const t = await setUp();
    const s = t.s;
    const reply = (body: unknown) => {
      const n = s.randombytes_buf(s.crypto_box_NONCEBYTES);
      return toB64(s, new Uint8Array([...n, ...s.crypto_box_easy(s.from_string(JSON.stringify(body)), n, t.appBox.publicKey, t.inboxKey.privateKey)]));
    };
    const starts = new Date('2026-12-20T10:00:00Z'), ends = new Date('2026-12-20T11:00:00Z');
    const window = { starts, ends };
    const inbox = toB64(s, t.inboxKey.publicKey);
    const dropbox = s.crypto_box_keypair();
    const sealedAddress = toB64(s, s.crypto_box_seal(s.from_string(`${URL_}/share/abc#key`), dropbox.publicKey));
    const good = { v: 2, kind: 'link', clinic: 'clinic-0123456789ab', dropbox_version: 2, sealed_address: sealedAddress, opens: '2026-12-20T08:00:00Z', until: '2026-12-20T13:00:00Z' };
    expect(t.app.openReply(reply(good), inbox, window)).toEqual({ clinic: 'clinic-0123456789ab', dropboxVersion: 2, sealedAddress, opens: '2026-12-20T08:00:00.000Z', until: '2026-12-20T13:00:00.000Z' });
    // The address in the open is the old form, which Spine no longer sends to an app: refused.
    expect(t.app.openReply(reply({ v: 1, kind: 'link', address: `${URL_}/share/abc`, opens: good.opens, until: good.until }), inbox, window)).toBeNull();
    expect(t.app.openReply(reply({ ...good, dropbox_version: 0 }), inbox, window)).toBeNull();
    // Where the app knows the clinic asked for and the drop box's version now: another clinic, or an older version, is refused; the same or a newer one is taken.
    expect(t.app.openReply(reply(good), inbox, window, { clinic: 'clinic-0123456789ab', dropboxVersion: 2 })).not.toBeNull();
    expect(t.app.openReply(reply(good), inbox, window, { dropboxVersion: 3 })).toBeNull();
    expect(t.app.openReply(reply(good), inbox, window, { clinic: 'clinic-somewhere-else' })).toBeNull();
    expect(t.app.openReply(reply({ ...good, sealed_address: undefined }), inbox, window)).toBeNull();
    expect(t.app.openReply(reply({ ...good, until: '2026-12-25T00:00:00Z' }), inbox, window)).toBeNull();
    expect(t.app.openReply(reply({ v: 1, kind: 'declined' }), inbox, window)).toBe('declined');
    expect(t.app.openReply('not sealed', inbox, window)).toBeNull();
  });
});

describe('the certificate for a cabinet\'s own key', () => {
  it('is good for ninety days at most in all, as the person\'s device holds it, and the app\'s signature is over its exact bytes', async () => {
    const t = await setUp();
    const c = t.app.certificate('cabinet-1', 'Cabinet Unu', 'k'.repeat(43), 90);
    const cert = JSON.parse(c.cert) as { not_before: string; not_after: string };
    expect(Date.parse(cert.not_after) - Date.parse(cert.not_before)).toBeLessThanOrEqual(90 * 86_400_000);
    expect(Date.parse(cert.not_before)).toBeLessThan(Date.now());
    expect(t.s.crypto_sign_verify_detached(fromB64(t.s, c.sig), t.s.from_string(c.cert), t.appSign.publicKey)).toBe(true);
    expect(() => t.app.certificate('cabinet-1', 'Cabinet Unu', 'k', 0)).toThrow(/days/);
    expect(() => t.app.certificate('cabinet-1', 'Cabinet Unu', 'k', Number.NaN)).toThrow(/days/);
  });
});

describe('the email Spine gives', () => {
  it('is taken only when a mail can be sent to it safely: never one that reads as two recipients or a name, nor one with something invisible in it', () => {
    for (const ok of ['ana@example.test', 'ana.pop+spine@mail.example.test', "o'neil@example.test"]) expect(usableEmail(ok), ok).toBe(true);
    for (const bad of [
      'ana@example.test,eve@evil.test', '"ana,eve"@example.test', 'Ana <ana@example.test>', 'ana@example.test>', 'ana pop@example.test', 'ana@example.test ',
      'ana;eve@example.test', 'ana@exam_ple.test', 'ana@example', `${'a'.repeat(250)}@example.test`,
      'ana\u200b@example.test', 'ana\u202e@example.test', 'ana\u00ad@example.test', 'ana@example.test\n', 'ana\ufeff@example.test',
    ]) expect(usableEmail(bad), JSON.stringify(bad)).toBe(false);
    expect(usableEmail(undefined)).toBe(false);
  });

  it('is left out of what signing in gives when Spine sends one with a comma', async () => {
    const t = await setUp({ email: '"ana,eve"@example.test' });
    const started = await t.app.start({ scope: ['openid', 'email'] });
    t.setNonce(started.nonce);
    expect((await t.app.finish('code', started.verifier, started.nonce)).email).toBeNull();
  });
});


describe('what only the app\'s server asks', () => {
  /** The assertion a call carried, its signature checked with the app's public key, and its body. */
  const proved = (t: Awaited<ReturnType<typeof setUp>>, path: string) => {
    const call = t.calls.find(c => new URL(c.url).pathname === path)!;
    const token = String((call.init?.headers as Record<string, string>).authorization).replace(/^Bearer /, '');
    const parts = jwtParts(t.s, token)!;
    return { ok: t.s.crypto_sign_verify_detached(parts.signature, t.s.from_string(parts.signed), t.appSign.publicKey), aud: parts.claims.aud, body: JSON.parse(String(call.init?.body)) };
  };

  it('opens a drop-box session for a clinic with an assertion for that route, naming no patient and no access token', async () => {
    const t = await setUp();
    expect(await t.app.depositSession('c-1')).toEqual({ session: 'ds-1', expires_at: '2026-12-16T12:00:00Z' });
    const p = proved(t, '/api/backbone/deposits/sessions');
    expect(p).toEqual({ ok: true, aud: `${URL_}/api/backbone/deposits/sessions`, body: { clinic: 'c-1' } });
  });
});

describe('the key for the app\'s copies of a patient\'s chart', () => {
  it('sends the page\'s key signed with the app\'s key for this sign-in, as the patient\'s device checks it', async () => {
    const t = await setUp();
    const page = pageKeyPair(t.s);
    const copyKey = { publicKey: toB64(t.s, t.s.crypto_box_keypair().publicKey), version: 3 };
    const started = await t.app.start({ scope: ['openid'], prompt: 'unlock', pageKey: page.publicKey, copyKey });
    const q = new URL(started.url).searchParams;
    expect(q.get('page_key')).toBe(page.publicKey);
    expect(q.get('prompt')).toBe('unlock');
    const signed = pageKeyMessage({ clientId: 'app-1', redirectUri: 'https://app.test/back', pageKey: page.publicKey, codeChallenge: q.get('code_challenge')!, copyKey });
    expect(signed).toBe(`spine-page-key:v2\napp-1\nhttps://app.test/back\n${page.publicKey}\n${q.get('code_challenge')}\n${copyKey.publicKey}\n3`);
    expect(t.s.crypto_sign_verify_detached(fromB64(t.s, q.get('page_key_sig')!), t.s.from_string(signed), t.appSign.publicKey)).toBe(true);
    // Before the app knows the patient: unbound, which Spine takes only at a first approval.
    const first = new URL((await t.app.start({ scope: ['openid'], pageKey: page.publicKey })).url).searchParams;
    const unbound = `spine-page-key:v1\napp-1\nhttps://app.test/back\n${page.publicKey}\n${first.get('code_challenge')}`;
    expect(t.s.crypto_sign_verify_detached(fromB64(t.s, first.get('page_key_sig')!), t.s.from_string(unbound), t.appSign.publicKey)).toBe(true);
    await expect(t.app.start({ scope: ['openid'], prompt: 'unlock' })).rejects.toThrow(/page key/);
    await expect(t.app.start({ scope: ['openid'], prompt: 'unlock', pageKey: page.publicKey })).rejects.toThrow(/copy key/);
    await expect(t.app.start({ scope: ['openid'], pageKey: page.publicKey, copyKey: { publicKey: 'short', version: 1 } })).rejects.toThrow(/copy key/);
    await expect(t.app.start({ scope: ['openid'], pageKey: 'short' })).rejects.toThrow(/32 bytes/);
    expect(new URL((await t.app.start({ scope: ['openid'] })).url).searchParams.has('page_key')).toBe(false);
  });

  it('gives the key\'s public half and the seed for the page, which opens it as the patient\'s key', async () => {
    const s = await sodium();
    const page = pageKeyPair(s);
    const seed = s.randombytes_buf(32);
    const t = await setUp({ copy: { pageKey: page.publicKey, seed } });
    const started = await t.app.start({ scope: ['openid'], pageKey: page.publicKey });
    t.setNonce(started.nonce);
    const signedIn = await t.app.finish('code-1', started.verifier, started.nonce, page.publicKey);
    expect(signedIn.copyKey).toEqual({ publicKey: toB64(s, s.crypto_box_seed_keypair(seed).publicKey), version: 2 });
    expect(openPageSealed(s, signedIn.pageSealed!, page).publicKey).toBe(signedIn.copyKey!.publicKey);
    expect(() => openPageSealed(s, signedIn.pageSealed!, pageKeyPair(s))).toThrow(/does not open/);
  });

  it('refuses a key for the copies its device did not prove it holds: a patient\'s public half claimed by someone who knows it', async () => {
    const s = await sodium();
    const t = await setUp({ copy: { seed: s.randombytes_buf(32), claimOnly: true } });
    const started = await t.app.start({ scope: ['openid'] });
    t.setNonce(started.nonce);
    await expect(t.app.finish('code-1', started.verifier, started.nonce)).rejects.toThrow(/without proof/);
  });

  it('refuses a proof made for another sign-in, and hands no proof on', async () => {
    const s = await sodium();
    const seed = s.randombytes_buf(32);
    const t = await setUp({ copy: { seed } });
    const started = await t.app.start({ scope: ['openid'] });
    t.setNonce(started.nonce);
    const signedIn = await t.app.finish('code-1', started.verifier, started.nonce);
    expect(signedIn.sealed?.copy_key?.proof).toBe('');
    // The stand-in seals the proof with the nonce it holds; finished with another nonce, the proof (and the part) are refused.
    const replay = await setUp({ copy: { seed } });
    const again = await replay.app.start({ scope: ['openid'] });
    replay.setNonce('another-sign-in');
    await expect(replay.app.finish('code-1', again.verifier, again.nonce)).rejects.toThrow();
  });

  it('checks a proof against the app, the version and this sign-in\'s nonce', async () => {
    const s = await sodium();
    const copy = s.crypto_box_keypair(), box = s.crypto_box_keypair();
    const proof = (text: string) => { const n = s.randombytes_buf(s.crypto_box_NONCEBYTES); return toB64(s, new Uint8Array([...n, ...s.crypto_box_easy(s.from_string(text), n, box.publicKey, copy.privateKey)])); };
    const c = { public_key: toB64(s, copy.publicKey), version: 1, proof: proof('spine-copy-key:v1\napp-1\n1\nn-1') };
    expect(copyKeyProved(s, c, 'app-1', toB64(s, box.privateKey), 'n-1')).toBe(true);
    expect(copyKeyProved(s, c, 'app-1', toB64(s, box.privateKey), 'n-2')).toBe(false);
    expect(copyKeyProved(s, c, 'app-2', toB64(s, box.privateKey), 'n-1')).toBe(false);
    expect(copyKeyProved(s, { ...c, version: 2 }, 'app-1', toB64(s, box.privateKey), 'n-1')).toBe(false);
    expect(copyKeyProved(s, { ...c, public_key: toB64(s, s.crypto_box_keypair().publicKey) }, 'app-1', toB64(s, box.privateKey), 'n-1')).toBe(false);
  });

  it('refuses a key sealed to another page, or a sign-in finished without the page key it was started with', async () => {
    const s = await sodium();
    const page = pageKeyPair(s), other = pageKeyPair(s);
    const seed = s.randombytes_buf(32);
    const t = await setUp({ copy: { pageKey: other.publicKey, seed } });
    const started = await t.app.start({ scope: ['openid'], pageKey: page.publicKey });
    t.setNonce(started.nonce);
    await expect(t.app.finish('code-1', started.verifier, started.nonce, page.publicKey)).rejects.toThrow(/this sign-in's page/);
    await expect(t.app.finish('code-1', started.verifier, started.nonce)).rejects.toThrow(/this sign-in's page/);
  });

  it('gives the key\'s public half at every approval, with no seed when no page key was sent, and none when the device sealed nothing', async () => {
    const s = await sodium();
    const seed = s.randombytes_buf(32);
    const t = await setUp({ copy: { seed } });
    const started = await t.app.start({ scope: ['openid'] });
    t.setNonce(started.nonce);
    expect(await t.app.finish('code-1', started.verifier, started.nonce)).toMatchObject({ copyKey: { publicKey: toB64(s, s.crypto_box_seed_keypair(seed).publicKey), version: 2 }, pageSealed: null });
    const none = await setUp();
    const again = await none.app.start({ scope: ['openid'] });
    none.setNonce(again.nonce);
    expect(await none.app.finish('code-1', again.verifier, again.nonce)).toMatchObject({ copyKey: null, pageSealed: null });
  });
});
