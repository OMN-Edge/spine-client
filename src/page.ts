/**
 * A person of the clinic signing in from their own page (the backbone guide, step 1; SECURITY.md M-62 in Spine's repository): a sign-in that asks `clinic` is
 * started and redeemed in the person's browser, never by the app's server. The page makes a key it cannot export (`pageKey`), the code comes back in the
 * address's fragment, which no request carries, and the page redeems it with a proof by that key (DPoP, RFC 9449) and without the app's secret. The access
 * token, the backbone session made from it and every backbone call are bound to the key: a copy of any of them, in the app's server, a log or a proxy, opens
 * nothing. Uses WebCrypto alone; no libsodium is needed here.
 */
export interface PageKey { privateKey: CryptoKey; jwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string } }
/** Where the page signs in: the Spine the app was registered with (the issuer), the app's id and its exact return address. */
export interface ClinicPage { url: string; clientId: string; redirectUri: string; fetch?: typeof fetch }

const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const text = (s: string) => b64url(new TextEncoder().encode(s));
const randomText = (n: number) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s: string) => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))));

/**
 * A key for this sign-in, made in the page: its private half cannot be exported, so script can use it but never read it out. Keep the pair in the page's IndexedDB
 * (a CryptoKey is stored as it is, still not exportable) to stay signed in across a reload; never send it anywhere.
 */
export async function pageKey(): Promise<PageKey> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateKey: pair.privateKey, jwk: { kty: 'EC', crv: 'P-256', x: x!, y: y! } };
}

/** A proof for one request: the method, the address without its query, now, a value used once, and for a call with a token or a session, that value's hash. */
export async function dpopProof(key: PageKey, method: string, url: string, token?: string): Promise<string> {
  const head = text(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk }));
  const claims: Record<string, unknown> = { jti: randomText(16), htm: method, htu: url.split('?')[0].split('#')[0], iat: Math.floor(Date.now() / 1000) };
  if (token !== undefined) claims.ath = await sha256(token);
  const body = `${head}.${text(JSON.stringify(claims))}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, new TextEncoder().encode(body)));
  return `${body}.${b64url(sig)}`;
}

/** Spine's refusal, with its `code` (or the OAuth `error`) to switch on. */
export class PageError extends Error { constructor(message: string, readonly status?: number, readonly code?: string) { super(message); } }
const answer = async (res: Response, what: string) => {
  const body = await res.json().catch(() => null) as Record<string, unknown> | null;
  if (!res.ok || !body) throw new PageError(`${what}: Spine answered ${res.status}${body?.error ? ` (${String(body.error)})` : ''}`, res.status, typeof body?.code === 'string' ? body.code : typeof body?.error === 'string' ? body.error : undefined);
  return body;
};

/**
 * Where to send the person to sign in, and what the page keeps (in sessionStorage) until they come back: the state, the PKCE verifier and the nonce. `scope` is
 * `['openid', 'clinic']`, with `email` or `profile` if the app needs them; never a patient's scope. Give the `nonce` the app's server chose when it will check
 * the ID token itself.
 */
export async function startClinicSignIn(p: ClinicPage, o: { scope?: readonly string[]; nonce?: string; /** The member's keys kept in their Spine account (the guide's step 11): the public half of a key pair the page made for this sign-in (`pageKeyPair`), and a label for a new one (`memberKeySlot`). */ memberKeys?: { pageKey: string; newSlot?: string } } = {}): Promise<{ url: string; state: string; verifier: string; nonce: string }> {
  const scope = o.scope ?? ['openid', 'clinic'];
  if (!scope.includes('clinic')) throw new PageError('a page signs in a person of the clinic: the scope asks clinic');
  const state = randomText(24), verifier = randomText(48), nonce = o.nonce ?? randomText(24);
  const q = new URLSearchParams({
    response_type: 'code', response_mode: 'fragment', client_id: p.clientId, redirect_uri: p.redirectUri, scope: scope.join(' '), state, nonce,
    code_challenge: await sha256(verifier), code_challenge_method: 'S256',
    ...(o.memberKeys ? { page_key: o.memberKeys.pageKey, ...(o.memberKeys.newSlot ? { member_key: o.memberKeys.newSlot } : {}) } : {}),
  });
  return { url: `${p.url}/connect-app?${q}`, state, verifier, nonce };
}

/** The code from the address the person came back to (`location.hash`), checked to be for this sign-in and from this Spine; Spine's `error` is thrown as one. */
export function codeFromFragment(p: ClinicPage, hash: string, state: string): string {
  const f = new URLSearchParams(hash.replace(/^#/, ''));
  if (f.get('state') !== state) throw new PageError('the answer is not for this sign-in');
  if (f.get('error')) throw new PageError(`Spine answered ${f.get('error')}`, undefined, f.get('error')!);
  if (f.get('iss') !== p.url) throw new PageError(`the answer is from ${String(f.get('iss'))}, not ${p.url}`);
  const code = f.get('code');
  if (!code) throw new PageError('no code in the answer');
  return code;
}

/**
 * The member's keys kept in their Spine account (the guide's step 11), as Spine's page put them in the fragment of the address the person came back to, beside the
 * code: `openMemberKeys`. Null when there are none. Read it from the same `location.hash` as the code, after `codeFromFragment` checked it is this sign-in's.
 */
export function memberSealedOf(hash: string): string | null {
  const v = new URLSearchParams(hash.replace(/^#/, '')).get('member_sealed');
  return v && /^[A-Za-z0-9_-]+$/.test(v) ? v : null;
}

/**
 * The code for tokens, redeemed by the page with a proof by its key and without the app's secret. The access token is bound to the key and is the page's to
 * keep: hand the app's server the ID token (it checks it with its `spineApp().checkIdToken` and the nonce) and never the access token.
 */
export async function finishClinicSignIn(p: ClinicPage, code: string, verifier: string, key: PageKey): Promise<{ accessToken: string; idToken: string; scope: string[]; expiresIn: number }> {
  const url = `${p.url}/api/oauth/token`;
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, client_id: p.clientId, redirect_uri: p.redirectUri, code_verifier: verifier });
  const t = await answer(await (p.fetch ?? fetch)(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', dpop: await dpopProof(key, 'POST', url) }, body }), 'token');
  if (t.token_type !== 'DPoP' || typeof t.access_token !== 'string' || typeof t.id_token !== 'string') throw new PageError('token: not a token bound to the page\'s key');
  return { accessToken: t.access_token, idToken: t.id_token, scope: String(t.scope ?? '').split(' ').filter(Boolean), expiresIn: Number(t.expires_in) };
}

/** A session in the clinic's area (the backbone guide, step 1), made by the page from its token and bound to its key: twelve hours. */
export async function openBackbone(p: Pick<ClinicPage, 'url' | 'fetch'>, accessToken: string, key: PageKey): Promise<{ session: string; expires_at: string }> {
  const url = `${p.url}/api/backbone/sessions`;
  const b = await answer(await (p.fetch ?? fetch)(url, { method: 'POST', headers: { 'content-type': 'application/json', dpop: await dpopProof(key, 'POST', url, accessToken) }, body: JSON.stringify({ access_token: accessToken }) }), 'backbone session');
  if (typeof b.session !== 'string' || typeof b.expires_at !== 'string') throw new PageError('backbone session: not in the guide\'s form');
  return { session: b.session, expires_at: b.expires_at };
}
