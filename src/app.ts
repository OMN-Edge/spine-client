import { fromB64, toB64, type Sodium } from './sodium.js';
import { signDropboxKey } from './dropbox-key.js';

/**
 * An app's server talking to Spine, as Spine's guide for clinic apps says (`docs/integrations.md` in Spine's repository; the step numbers below are its). One client for one Spine,
 * with the app's registered keys. `fetch` is given so a test can stand in for Spine; every call ends within `timeoutMs`.
 */
export interface AppConfig {
  /** The Spine the app was registered with, e.g. `https://spine.example`: the issuer every answer must name. */
  url: string;
  clientId: string;
  /** The exact return address registered for the app. */
  redirectUri: string;
  /** Only for an app registered with a secret; an app that signs its requests needs none. */
  clientSecret?: string;
  /** The app's name, as a visit's envelope names it to the person. */
  name: string;
  /** The app's registered keys, base64url: Ed25519 for signing (`crypto_sign_keypair`), X25519 for what is sealed to it (`crypto_box_keypair`). */
  keys: { sign: { public: string; private: string }; box: { public: string; private: string } };
  /** The app's loaded libsodium. */
  sodium: Sodium;
  fetch?: typeof fetch;
  /** No call waits longer (15 seconds): a Spine that does not answer fails the call, and the next tries again. */
  timeoutMs?: number;
}

/** What a person's device sealed to the app at sign-in (step 2), as far as the guide says. */
export interface SealedPart {
  v: 1;
  client_id: string;
  nonce: string | null;
  profile?: { name: string; born: string };
  inbox?: { v: 1; server: string; inbox: string; key: string; token: string };
  /** The public half of the patient's key for the app's copies of their chart, its version, and the page key the seed was sealed to (the backbone guide, step 10). */
  copy_key?: { public_key: string; version: number; proof: string; page_key?: string };
}

export interface SignedIn {
  sub: string;
  scope: string[];
  /** The access token, for what the app's server may read with it (userinfo); a clinic's session is made in the person's page, never from this. */
  accessToken: string | null;
  /** The person's key the sealed part came from, and the part itself, when the person's device sealed one. */
  fromKey: string | null;
  sealed: SealedPart | null;
  /** What Spine says of the email, when the person allowed it: the address and whether Spine has verified it. */
  email: { address: string; verified: boolean } | null;
  /**
   * The patient's key for the app's copies, its public half and version, given at every approval: for the care team to seal to, and to sign page keys for this patient
   * (`start({ pageKey, copyKey })`). Keep it with `sub` and take a new one only with a higher version. Null from a sign-in with no window (the last one kept stands).
   * `pageSealed`: with a page key, the seed sealed to the page's key, to pass to the page unopened (`openPageSealed` opens it there); null otherwise.
   */
  copyKey: { publicKey: string; version: number } | null;
  pageSealed: string | null;
}

/** One thing that happened, as step 8 tells it. */
export interface SpineEvent {
  id: string;
  kind: 'taken' | 'refused' | 'study_taken' | 'study_declined' | 'study_expired' | 'history_window' | 'inbox_ended' | 'ended' | 'member_added' | 'member_role' | 'member_removed' | 'member_key' | (string & {});
  sub: string; inbox?: string | null; delivery?: string; skipped?: number; reason?: string; study?: string; until?: string; at: string;
  /** For `member_*`: the backbone clinic, the member's id in it and their role (for `member_removed`, the one they had; `reason` is `removed` or `account_deleted`). */
  clinic?: string; member?: string; role?: Role;
}

/** A role in a clinic on the backbone. */
export type Role = 'owner' | 'admin' | 'doctor' | 'desk';
/** One of the person's clinics of this app, as a `clinic` sign-in's ID token names it (`spine_clinics`). */
export interface ClinicPlace { id: string; member: string; role: Role }
const ROLES: readonly string[] = ['owner', 'admin', 'doctor', 'desk'];

/**
 * The person's clinics of this app and their role in each, from the claims `checkIdToken` gave for a `clinic` sign-in: what the app gives its own data's
 * access by, never what the page says. Throws when the claim is missing or not in the guide's form; `[]` for someone in no clinic.
 */
export function clinicsOf(claims: Record<string, unknown>): ClinicPlace[] {
  const v = claims.spine_clinics;
  if (!Array.isArray(v) || !v.every(c => c && typeof c.id === 'string' && typeof c.member === 'string' && ROLES.includes(c.role))) throw new SpineError('no spine_clinics in the guide\'s form: was the sign-in one that asked clinic?');
  return v.map(c => ({ id: c.id, member: c.member, role: c.role }));
}

/** The inbox an app holds for a person (from the sealed part): its id, its key to seal to and its token. */
export interface Inbox { inbox: string; key: string; token: string }

/** A file of a visit, as the app has it: the bytes are sent base64url inside the sealed envelope. */
export interface VisitFile { name: string; type: string; data: Uint8Array }

export class SpineError extends Error {
  constructor(message: string, readonly status?: number, readonly code?: string) { super(message); }
}

/** A client assertion (RFC 7523) lives two minutes. */
const ASSERTION_S = 120;
/**
 * An address Spine gives is taken only when a mail can be sent to it safely: no comma, quote, angle bracket or space, so it can never be read as two recipients or as a
 * name, at most 254 characters, and nothing invisible or that turns the text around.
 */
const EMAIL = /^(?=.{1,254}$)[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u00ad\u034f\u061c\u180e\u2800\u3164\uffa0\ufe00-\ufe0f]/;

/** Whether an address Spine gave can be used as one: what `finish` gives as `email`, and null otherwise. */
export const usableEmail = (v: unknown): v is string => typeof v === 'string' && EMAIL.test(v) && !CONTROL.test(v);

const random = (s: Sodium, n: number) => toB64(s, s.randombytes_buf(n));
const sha256 = async (s: Sodium, text: string) => toB64(s, new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));

/** A JWT's three parts, decoded; null when it is not one. Nothing in it is trusted until its signature is checked. */
export function jwtParts(s: Sodium, token: string): { header: Record<string, unknown>; claims: Record<string, unknown>; signed: string; signature: Uint8Array } | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(s.to_string(fromB64(s, parts[0]!))) as Record<string, unknown>,
      claims: JSON.parse(s.to_string(fromB64(s, parts[1]!))) as Record<string, unknown>,
      signed: `${parts[0]}.${parts[1]}`,
      signature: fromB64(s, parts[2]!),
    };
  } catch { return null; }
}

/** A client assertion as step 8 asks: the app's id as `iss` and `sub`, the route as `aud`, two minutes, a `jti` of its own, signed with the app's key. */
export function assertion(s: Sodium, clientId: string, audience: string, signPrivate: string): string {
  const now = Math.floor(Date.now() / 1000);
  const part = (o: unknown) => toB64(s, s.from_string(JSON.stringify(o)));
  const head = `${part({ alg: 'EdDSA', typ: 'JWT' })}.${part({ iss: clientId, sub: clientId, aud: audience, iat: now, exp: now + ASSERTION_S, jti: random(s, 18) })}`;
  return `${head}.${toB64(s, s.crypto_sign_detached(s.from_string(head), fromB64(s, signPrivate)))}`;
}

/**
 * What the app's server signs for its page's key (the backbone guide, step 10): the app, the return address, the page's key and the sign-in's challenge, one to a line, and
 * the signed-in patient's key for the copies with its version (`v2`). The patient's device takes it only for its own key, so a signature given to whoever opens the app's
 * page as someone else opens nothing of this patient's. Without a copy key (`v1`, before the app knows the patient) it is taken only at a first approval, in Spine's window.
 */
export const pageKeyMessage = (o: { clientId: string; redirectUri: string; pageKey: string; codeChallenge: string; copyKey?: { publicKey: string; version: number } }): string =>
  o.copyKey
    ? `spine-page-key:v2\n${o.clientId}\n${o.redirectUri}\n${o.pageKey}\n${o.codeChallenge}\n${o.copyKey.publicKey}\n${o.copyKey.version}`
    : `spine-page-key:v1\n${o.clientId}\n${o.redirectUri}\n${o.pageKey}\n${o.codeChallenge}`;

/** The app's signature of its page's key for a sign-in (`page_key_sig`), with its signing key: the patient's device checks it against the key it pinned for the app. */
export function signPageKey(s: Sodium, o: { clientId: string; redirectUri: string; pageKey: string; codeChallenge: string; copyKey?: { publicKey: string; version: number } }, signPrivate: string): string {
  if (!/^[A-Za-z0-9_-]{43}$/.test(o.pageKey)) throw new SpineError('a page key is 32 bytes in base64url');
  if (o.copyKey && (!/^[A-Za-z0-9_-]{43}$/.test(o.copyKey.publicKey) || !Number.isSafeInteger(o.copyKey.version) || o.copyKey.version < 1)) throw new SpineError('a copy key is 32 bytes in base64url, with a version from 1');
  return toB64(s, s.crypto_sign_detached(s.from_string(pageKeyMessage(o)), fromB64(s, signPrivate)));
}

/**
 * Whether the device that told the key for the copies holds its private half: its proof opens, from that key to the app's box key, as `spine-copy-key:v1`, the app, the
 * version and this sign-in's nonce, so a proof kept from another sign-in does not open as this one's.
 */
export function copyKeyProved(s: Sodium, copy: { public_key: string; version: number; proof?: string }, clientId: string, boxPrivate: string, nonce: string | null): boolean {
  try {
    const all = fromB64(s, copy.proof ?? '');
    const n = s.crypto_box_NONCEBYTES;
    return s.to_string(s.crypto_box_open_easy(all.slice(n), all.slice(0, n), fromB64(s, copy.public_key), fromB64(s, boxPrivate))) === `spine-copy-key:v1\n${clientId}\n${copy.version}\n${nonce ?? ''}`;
  } catch { return false; }
}

/** What the person's device sealed (step 2), opened with the app's box key: it must name this app and this sign-in's nonce, or it is refused. */
export function openSealedPart(s: Sodium, sealed: string, boxPrivate: string, clientId: string, nonce: string): { from: string; part: SealedPart } {
  let outer: { v?: number; from?: string; box?: string };
  let part: SealedPart;
  try {
    outer = JSON.parse(s.to_string(fromB64(s, sealed)));
    const box = fromB64(s, outer.box ?? '');
    const n = s.crypto_box_NONCEBYTES;
    part = JSON.parse(s.to_string(s.crypto_box_open_easy(box.slice(n), box.slice(0, n), fromB64(s, outer.from ?? ''), fromB64(s, boxPrivate))));
  } catch { throw new SpineError('what the person’s device sealed does not open with the app’s key'); }
  if (outer?.v !== 1 || part?.v !== 1) throw new SpineError('what the person’s device sealed is in a form this client does not know');
  if (part.client_id !== clientId || part.nonce !== nonce) throw new SpineError('what the person’s device sealed was for another sign-in');
  return { from: outer.from!, part };
}

/** An envelope (step 4) signed with a key and sealed to an inbox: the `body` a delivery carries. `via` is the certificate of a cabinet's own key, when it signs in the app's place. */
export function sealEnvelope(s: Sodium, o: { app: { name: string; sign_key: string; box_key: string }; signPrivate: string; inboxKey: string; kind: string; payload: Record<string, unknown>; via?: { cert: string; sig: string } }): string {
  const envelope = JSON.stringify({ v: 1, clinic: o.app, at: new Date().toISOString(), ...(o.via ? { via: o.via } : {}), kind: o.kind, ...o.payload });
  const signed = JSON.stringify({ envelope, sig: toB64(s, s.crypto_sign_detached(s.from_string(envelope), fromB64(s, o.signPrivate))) });
  return toB64(s, s.crypto_box_seal(s.from_string(signed), fromB64(s, o.inboxKey)));
}

/** A visit's files, as the envelope carries them. */
export const visitFiles = (s: Sodium, files: readonly VisitFile[]) => files.map(f => ({ name: f.name, type: f.type, data: toB64(s, f.data) }));

export function spineApp(config: AppConfig) {
  const s = config.sodium;
  const fetchWith = config.fetch ?? fetch;
  const callMs = config.timeoutMs ?? 15_000;
  const fetchFn: typeof fetch = (input, init) => fetchWith(input, { ...init, signal: AbortSignal.timeout(callMs) });
  const api = (path: string) => `${config.url}${path}`;
  const me = { name: config.name, sign_key: config.keys.sign.public, box_key: config.keys.box.public };
  type Discovery = { issuer: string; jwks_uri: string; token_endpoint: string; authorization_endpoint: string };
  let discovery: Discovery | null = null;
  let jwks: Array<{ kid?: string; x: string }> | null = null;

  const json = async (res: Response, what: string) => {
    const body = await res.json().catch(() => null) as Record<string, unknown> | null;
    if (!res.ok || !body) throw new SpineError(`${what}: Spine answered ${res.status}${body?.error ? ` (${String(body.error)})` : ''}`, res.status, typeof body?.code === 'string' ? body.code : undefined);
    return body;
  };
  const discover = async () => {
    if (!discovery) {
      const d = await json(await fetchFn(api('/.well-known/openid-configuration')), 'discovery') as unknown as Discovery;
      // The issuer is the Spine the app was set up with, or nothing it says is taken.
      if (d?.issuer !== config.url) throw new SpineError(`discovery: the issuer is ${String(d?.issuer)}, not ${config.url}`);
      discovery = d;
    }
    return discovery;
  };
  const keys = async (refresh = false) => {
    if (!jwks || refresh) jwks = ((await json(await fetchFn((await discover()).jwks_uri), 'jwks')).keys as Array<{ kid?: string; x: string }>) ?? [];
    return jwks;
  };
  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
  const inboxPath = (inbox: { inbox: string }, rest = '') => api(`/api/inbox/${encodeURIComponent(inbox.inbox)}${rest}`);
  const gone = (res: Response) => { if (res.status === 404) throw new SpineError('the person ended the inbox', 404, 'not_found'); return res; };
  /** A session (the backbone's step 1, or a drop-box session in its step 9), checked to be in the guide's form. */
  const sessionOf = (body: Record<string, unknown>, what: string) => {
    if (typeof body.session !== 'string' || typeof body.expires_at !== 'string') throw new SpineError(`${what}: not in the guide's form`);
    return { session: body.session, expires_at: body.expires_at };
  };
  /** A call of the app's server alone, proved with an assertion signed by the app's own key for exactly this route. */
  const asServer = async (path: string, body: unknown, what: string) => {
    const d = await discover();
    const proof = assertion(s, config.clientId, `${d.issuer}${path}`, config.keys.sign.private);
    return json(await fetchFn(api(path), { method: 'POST', headers: { ...bearer(proof), 'content-type': 'application/json' }, body: JSON.stringify(body) }), what);
  };

  const client = {
    issuer: config.url,

    /**
     * Where to send the person to sign in, and what to keep until they come back (step 2). `scope` is what is asked, e.g. `['openid', 'email', 'profile', 'visits']`; ask
     * everything the app will need in one approval, since a later approval with less replaces it. `prompt: 'none'` asks without Spine's window ("Signing in again without the
     * window"): a code at once, or an error, for scopes that need nothing sealed. `pageKey` is the public half of a key pair the app's page made for this sign-in
     * (`pageKeyPair`), when the page will show the patient their copies: it is sent signed with the app's key, and the patient's device seals the key for the copies to it.
     * `copyKey` is the signed-in patient's key the app keeps (`SignedIn.copyKey`): give it whenever the app knows the patient, since a patient who allowed the app before
     * takes a page key only signed for their own key. `prompt: 'unlock'` with both asks for that key alone, with no window (the backbone guide, step 10).
     */
    async start(o: { scope: readonly string[]; prompt?: 'none' | 'unlock'; pageKey?: string; copyKey?: { publicKey: string; version: number } }): Promise<{ url: string; state: string; verifier: string; nonce: string }> {
      // A person of the clinic signs in from their own page (`startClinicSignIn`): the app's server never holds what opens the clinic.
      if (o.scope.includes('clinic')) throw new SpineError('a clinic sign-in starts and ends in the person\'s page: startClinicSignIn, finishClinicSignIn and openBackbone');
      const d = await discover();
      const state = random(s, 24), nonce = random(s, 24), verifier = random(s, 48);
      if (o.prompt === 'unlock' && (!o.pageKey || !o.copyKey)) throw new SpineError('prompt=unlock asks for the key of a page, for a patient the app knows: give its page key and the patient\'s copy key');
      const challenge = await sha256(s, verifier);
      const page: Record<string, string> = o.pageKey ? { page_key: o.pageKey, page_key_sig: signPageKey(s, { clientId: config.clientId, redirectUri: config.redirectUri, pageKey: o.pageKey, codeChallenge: challenge, ...(o.copyKey ? { copyKey: o.copyKey } : {}) }, config.keys.sign.private) } : {};
      const q = new URLSearchParams({
        response_type: 'code', client_id: config.clientId, redirect_uri: config.redirectUri, scope: o.scope.join(' '), state, nonce, ...(o.prompt ? { prompt: o.prompt } : {}),
        code_challenge: challenge, code_challenge_method: 'S256', ...page,
      });
      return { url: `${d.authorization_endpoint}?${q}`, state, verifier, nonce };
    },

    /**
     * The code for tokens, the ID token checked with Spine's key, and what the person's device sealed opened and checked. Give the page key the sign-in was started with:
     * the key for the copies is taken only when the device sealed it to that page.
     */
    async finish(code: string, verifier: string, nonce: string, pageKey?: string): Promise<SignedIn> {
      const d = await discover();
      const form = new URLSearchParams({ grant_type: 'authorization_code', code, client_id: config.clientId, redirect_uri: config.redirectUri, code_verifier: verifier });
      if (config.clientSecret) form.set('client_secret', config.clientSecret);
      const tokens = await json(await fetchFn(d.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form }), 'token');
      const claims = await client.checkIdToken(String(tokens.id_token ?? ''), nonce);
      const sealed = typeof tokens.spine_sealed === 'string' ? openSealedPart(s, tokens.spine_sealed, config.keys.box.private, config.clientId, nonce) : null;
      const email = usableEmail(claims.email) ? { address: claims.email, verified: claims.email_verified === true } : null;
      // The key for the copies, only as the device sealed it to the page this sign-in was started with, and only with the seed for that page beside it.
      const copy = sealed?.part.copy_key;
      const pageSealed = typeof tokens.spine_page_sealed === 'string' ? tokens.spine_page_sealed : null;
      if (copy && (typeof copy.public_key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(copy.public_key) || !Number.isSafeInteger(copy.version) || copy.version < 1)) throw new SpineError('the key for the copies is not one');
      // Kept for this patient only when their device proved it holds the key: knowing a patient's public half (the care team does) is not enough to make the proof.
      if (copy && !copyKeyProved(s, copy, config.clientId, config.keys.box.private, nonce)) throw new SpineError('the key for the copies came without proof that the device holds it');
      // The seed only as the device sealed it to the page this sign-in was started with.
      if (copy && (copy.page_key !== undefined || pageSealed !== null) && (!pageKey || copy.page_key !== pageKey || !pageSealed)) {
        throw new SpineError('the key for the copies was not sealed to this sign-in\'s page');
      }
      return {
        sub: claims.sub as string, scope: String(tokens.scope ?? '').split(' ').filter(Boolean), accessToken: typeof tokens.access_token === 'string' ? tokens.access_token : null,
        // The proof is for this sign-in and checked: it is not handed on, so nothing the app keeps holds one.
        fromKey: sealed?.from ?? null, sealed: sealed ? (copy ? { ...sealed.part, copy_key: { public_key: copy.public_key, version: copy.version, proof: '', ...(copy.page_key ? { page_key: copy.page_key } : {}) } } : sealed.part) : null, email, copyKey: copy ? { publicKey: copy.public_key, version: copy.version } : null, pageSealed: copy?.page_key ? pageSealed : null,
      };
    },

    /** An ID token: EdDSA only, signed with a key Spine publishes, for this app, from this Spine, not expired, with the nonce sent. */
    async checkIdToken(token: string, nonce: string): Promise<Record<string, unknown>> {
      const t = jwtParts(s, token);
      if (!t || t.header.alg !== 'EdDSA') throw new SpineError('the ID token is not one');
      const verifies = (x: string) => { try { return s.crypto_sign_verify_detached(t.signature, s.from_string(t.signed), fromB64(s, x)); } catch { return false; } };
      const verifiedBy = async (refresh: boolean) => (await keys(refresh)).some(k => (!t.header.kid || !k.kid || k.kid === t.header.kid) && verifies(k.x));
      // A key Spine changed since the last look is fetched once more.
      if (!(await verifiedBy(false)) && !(await verifiedBy(true))) throw new SpineError('the ID token is not signed by Spine');
      const c = t.claims;
      if (c.iss !== (await discover()).issuer || c.aud !== config.clientId || typeof c.exp !== 'number' || c.exp * 1000 < Date.now() || c.nonce !== nonce || typeof c.sub !== 'string') {
        throw new SpineError('the ID token is not for this sign-in');
      }
      return c;
    },

    /** Whether the inbox is open (step 3): false when the person ended it. */
    async inboxOpen(inbox: Inbox): Promise<boolean> {
      const res = await fetchFn(inboxPath(inbox), { headers: bearer(inbox.token) });
      if (res.status === 404) return false;
      await json(res, 'inbox');
      return true;
    },

    /** Delivers what is sealed to the inbox already (an envelope made here, or one a cabinet's staff sealed in their browser, which the app's server cannot open). */
    async deliver(inbox: Pick<Inbox, 'inbox' | 'token'>, body: string): Promise<{ id: string; at: string }> {
      const res = gone(await fetchFn(inboxPath(inbox, '/deliveries'), { method: 'POST', headers: { ...bearer(inbox.token), 'content-type': 'application/json' }, body: JSON.stringify({ body }) }));
      const answer = await json(res, 'delivery');
      return { id: String(answer.id), at: String(answer.at) };
    },

    /** An envelope of any kind the guide names, signed with the app's key and sealed to the inbox, then delivered. */
    async send(inbox: Inbox, kind: string, payload: Record<string, unknown>): Promise<{ id: string; at: string }> {
      return client.deliver(inbox, sealEnvelope(s, { app: me, signPrivate: config.keys.sign.private, inboxKey: inbox.key, kind, payload }));
    },

    /** A visit's documents (step 4). `extra` is anything else the guide lets a visit carry (a record, what it corrects, a study offered). */
    async sendVisit(inbox: Inbox, visit: { date: string; title: string; note?: string; files: readonly VisitFile[]; extra?: Record<string, unknown> }): Promise<{ id: string; at: string }> {
      return client.send(inbox, 'visit', { visit: { date: visit.date, title: visit.title, ...(visit.note ? { note: visit.note } : {}), files: visitFiles(s, visit.files), ...visit.extra } });
    },

    /**
     * Asks the person, through their inbox, for a link to their records for some hours, for one of the app's backbone clinics (step 6): its address comes
     * back sealed to that clinic's drop box, which only its reviewers open (`openLinkAddress`). The answer comes back as a reply.
     */
    async askLink(inbox: Inbox, clinic: string, hours: number, note: string): Promise<{ id: string; at: string }> {
      return client.send(inbox, 'link_request', { request: { hours: Math.min(720, Math.max(1, Math.round(hours))), note: note.slice(0, 200), clinic } });
    },

    /** The replies waiting in the inbox (step 6), each given once and then removed by Spine. */
    async replies(inbox: Pick<Inbox, 'inbox' | 'token'>): Promise<Array<{ body: string; at: string }>> {
      const body = await json(gone(await fetchFn(inboxPath(inbox, '/replies'), { headers: bearer(inbox.token) })), 'replies');
      return ((body.replies as Array<Record<string, unknown>>) ?? []).filter(r => typeof r.body === 'string').map(r => ({ body: r.body as string, at: String(r.at ?? '') }));
    },

    /**
     * A reply about a link (steps 5 and 6), opened with the inbox's public key and the app's box key, so it opens only if the person's device made it: the clinic it is for,
     * the drop box's version and the link's address sealed to it (the app's server never has the address: a reviewer of that clinic opens it with `openLinkAddress`), with
     * its times checked to lie around the appointment; that the person declined; or null. Give `expect` where the app knows it: the clinic the link was asked for, and the
     * drop box's version now (`GET …/dropbox`), so a reply for another clinic, or sealed to an older version than the clinic's current one, is refused.
     */
    openReply(reply: string, inboxKey: string, window: { starts: Date; ends: Date }, expect?: { clinic?: string; dropboxVersion?: number }): { clinic: string; dropboxVersion: number; sealedAddress: string; opens: string; until: string } | 'declined' | null {
      let body: Record<string, unknown>;
      try {
        const bytes = fromB64(s, reply);
        const n = s.crypto_box_NONCEBYTES;
        body = JSON.parse(s.to_string(s.crypto_box_open_easy(bytes.slice(n), bytes.slice(0, n), fromB64(s, inboxKey), fromB64(s, config.keys.box.private)))) as Record<string, unknown>;
      } catch { return null; }
      if (body.v === 1 && body.kind === 'declined') return 'declined';
      if (body.v !== 2 || body.kind !== 'link' || typeof body.clinic !== 'string' || !Number.isSafeInteger(body.dropbox_version) || (body.dropbox_version as number) < 1
        || typeof body.sealed_address !== 'string' || !/^[A-Za-z0-9_-]+$/.test(body.sealed_address)) return null;
      // When it opens (left out when at once) and ends: real times, around this appointment (Spine's two hours either side, and a little slack), never longer.
      const opens = body.opens === undefined ? Date.now() : typeof body.opens === 'string' ? Date.parse(body.opens) : NaN;
      const until = typeof body.until === 'string' ? Date.parse(body.until) : NaN;
      const slack = 3 * 3_600_000;
      if (!Number.isFinite(opens) || !Number.isFinite(until) || until <= opens || opens < window.starts.getTime() - slack || until > window.ends.getTime() + slack) return null;
      if (typeof body.appointment === 'string' && Date.parse(body.appointment) !== window.starts.getTime()) return null;
      if (expect?.clinic !== undefined && body.clinic !== expect.clinic) return null;
      if (expect?.dropboxVersion !== undefined && (body.dropbox_version as number) < expect.dropboxVersion) return null;
      return { clinic: body.clinic, dropboxVersion: body.dropbox_version as number, sealedAddress: body.sealed_address, opens: new Date(opens).toISOString(), until: new Date(until).toISOString() };
    },

    /**
     * Where to send the person to give a link for an appointment at one of the app's backbone clinics (step 5). They come back with `#spine_link=<reply>`, or `#error=`
     * `access_denied`, `invalid_request` (not a clinic of this app) or `clinic_unavailable` (its drop box takes nothing now).
     */
    async appLink(clinic: string, state: string, startsAt: string, endsAt: string, note: string): Promise<string> {
      await discover();
      const q = new URLSearchParams({ client_id: config.clientId, redirect_uri: config.redirectUri, state, clinic, starts_at: startsAt, ends_at: endsAt, note: note.slice(0, 200) });
      return api(`/app-link?${q}`);
    },

    /**
     * Starts a study in the inbox ("A large file in a visit", step 1): its sealed size and an idempotency key (the same one again answers the same study with a new token).
     * `origin` is the origin of the pages that will send the bytes, when a browser sends them.
     */
    async startStudy(inbox: Pick<Inbox, 'inbox' | 'token'>, sealedSize: number, idempotencyKey: string, origin?: string): Promise<{ id: string; upload: { url: string; headers: Record<string, string>; piece_multiple: number } }> {
      const res = gone(await fetchFn(inboxPath(inbox, '/studies'), {
        method: 'POST', headers: { ...bearer(inbox.token), 'content-type': 'application/json', 'idempotency-key': idempotencyKey, ...(origin ? { origin } : {}) }, body: JSON.stringify({ size: sealedSize }),
      }));
      const study = (await json(res, 'study start')).study as { id: string; url: string; headers?: Record<string, string>; piece_multiple: number };
      return { id: String(study.id), upload: { url: study.url, headers: study.headers ?? {}, piece_multiple: study.piece_multiple } };
    },

    /** How much of a study Spine holds, and its state. */
    async studyState(inbox: Pick<Inbox, 'inbox' | 'token'>, id: string): Promise<{ received: number; state: string }> {
      const st = (await json(gone(await fetchFn(inboxPath(inbox, `/studies/${encodeURIComponent(id)}`), { headers: bearer(inbox.token) })), 'study')).study as { received: number; state: string };
      return { received: Number(st.received), state: String(st.state) };
    },

    /** Finishes a study: Spine checks it holds the size declared, then keeps it for the person's device. Sending it again is safe. */
    async finishStudy(inbox: Pick<Inbox, 'inbox' | 'token'>, id: string): Promise<void> {
      await json(gone(await fetchFn(inboxPath(inbox, `/studies/${encodeURIComponent(id)}/finish`), { method: 'POST', headers: { ...bearer(inbox.token), 'content-type': 'application/json' }, body: '{}' })), 'study finish');
    },

    /** Gives a study up (a send that failed part way). */
    async dropStudy(inbox: Pick<Inbox, 'inbox' | 'token'>, id: string): Promise<void> {
      await fetchFn(inboxPath(inbox, `/studies/${encodeURIComponent(id)}`), { method: 'DELETE', headers: bearer(inbox.token) });
    },

    /**
     * A certificate for a cabinet's own signing key ("A visit signed with a cabinet's own key"): the JSON string and the app's signature over its exact bytes, good from now for
     * `days` (at most ninety). `app` is what the staff's browser puts in the envelope as `clinic`.
     */
    certificate(cabinet: string, name: string, key: string, days = 14): { cert: string; sig: string; app: typeof me } {
      if (!Number.isFinite(days) || days <= 0) throw new SpineError('a certificate is good for some days, ninety at most');
      // The whole span, from a minute ago, is at most ninety days: the person's device refuses a longer one.
      const from = Date.now() - 60_000;
      const cert = JSON.stringify({ v: 1, app: config.clientId, cabinet, name, key, not_before: new Date(from).toISOString(), not_after: new Date(from + Math.min(days, 90) * 86_400_000).toISOString() });
      return { cert, sig: toB64(s, s.crypto_sign_detached(s.from_string(cert), fromB64(s, config.keys.sign.private))), app: me };
    },

    /**
     * The app's certificate of a version of one of its clinics' drop-box keys (the backbone guide, step 9, "The drop box's keys"), which the owner's or admin's page sends with
     * the key (`setDropbox`). Sign only for a person the app knows is an owner or admin of that clinic (`clinicsOf` on their checked ID token): the certificate is what a
     * patient's device trusts the key by.
     */
    dropboxCertificate(clinic: string, version: number, publicKey: string): string {
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(clinic) || !Number.isSafeInteger(version) || version < 1 || !/^[A-Za-z0-9_-]{43}$/.test(publicKey)) throw new SpineError('a drop-box key: the clinic\'s id, its version, from 1, and its X25519 public key in base64url');
      return signDropboxKey(s, { app: config.clientId, clinic, version, publicKey }, config.keys.sign.private);
    },

    /** What happened since `after` (step 8), proved with an assertion signed by the app's own key. */
    async events(after: string | null = null): Promise<{ events: SpineEvent[]; next: string | null; more: boolean }> {
      const d = await discover();
      const proof = assertion(s, config.clientId, `${d.issuer}/api/apps/events`, config.keys.sign.private);
      const body = await json(await fetchFn(api(`/api/apps/events${after ? `?after=${encodeURIComponent(after)}` : ''}`), { headers: bearer(proof) }), 'events');
      return { events: (body.events as SpineEvent[]) ?? [], next: (body.next as string | null) ?? null, more: body.more === true };
    },

    /** One of the app's clinics' members, each by the `sub` the app knows (step 8): what the app checks its own list against after its server was down. */
    async members(clinic: string): Promise<Array<{ member: string; sub: string; role: Role; since: string }>> {
      const d = await discover();
      const path = `/api/backbone/apps/clinics/${encodeURIComponent(clinic)}/members`;
      const proof = assertion(s, config.clientId, `${d.issuer}${path}`, config.keys.sign.private);
      return ((await json(await fetchFn(api(path), { headers: bearer(proof) }), 'members')).members as Array<{ member: string; sub: string; role: Role; since: string }>) ?? [];
    },

    /**
     * A drop-box session for one clinic (the backbone guide, step 9), opened by the app's server for a patient it signed in however it signs them in: it names no patient and
     * no account, lasts two hours, and is handed to the patient's browser for that clinic's deposit routes alone.
     */
    async depositSession(clinic: string): Promise<{ session: string; expires_at: string }> {
      return sessionOf(await asServer('/api/backbone/deposits/sessions', { clinic }, 'deposit session'), 'deposit session');
    },
  };
  return client;
}
export type SpineApp = ReturnType<typeof spineApp>;
