import { createHash, randomBytes } from 'node:crypto';
import * as client from 'openid-client';

export interface SessionStore {
  get(key: string): Promise<string | undefined>;
  put(key: string, value: string, expiresAt: Date): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface DoormanUser { sub: string; name: string; roles: string[] }
export interface SessionUser extends DoormanUser { localUserId: string | number }

export interface DoormanConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  postLogoutRedirectUri?: string;
  store: SessionStore;
  onUser(user: DoormanUser): Promise<{ id: string | number }>;
  deniedPath?: string;
  cookieName?: string;
  secureCookies?: boolean;
  /** Test seam. */
  fetch?: typeof fetch;
  /** Test seam. */
  now?: () => Date;
}

export type CallbackResult =
  | { kind: 'signed-in'; response: Response }
  | { kind: 'denied' }
  | { kind: 'failed' };

export type ResolveResult =
  | { status: 'ok'; user: SessionUser }
  | { status: 'anonymous'; clearCookie: string }
  | { status: 'unavailable' };

interface PendingSignIn { verifier: string; nonce: string; returnTo: string; expiresAt: number }
interface AppSession {
  accessToken: string; refreshToken?: string; idToken?: string;
  issuedAt: number; expiresIn?: number; user: SessionUser; expiresAt: number;
}

const PENDING_MS = 10 * 60_000;
const SESSION_MS = 14 * 24 * 3600_000;

const keyOf = (value: string) => createHash('sha256').update(value).digest('base64url');
const random = () => randomBytes(32).toString('base64url');
/** Only a relative path with a single leading slash; a backslash would be read as a second slash by browsers. */
const safeReturnTo = (v: string | null) => (v && /^\/(?!\/|\\)/.test(v) ? v : '/');

export function createDoormanSdk(config: DoormanConfig) {
  const { store, clientId, redirectUri } = config;
  const cookieName = config.cookieName ?? 'doorman_session';
  const now = config.now ?? (() => new Date());
  const cookieAttrs = `Path=/; HttpOnly; SameSite=Lax${config.secureCookies === false ? '' : '; Secure'}`;
  const scope = 'openid profile offline_access';

  const customFetch = config.fetch as client.CustomFetch | undefined;
  let discovered: Promise<client.Configuration> | undefined;
  const oidc = () => (discovered ??= client
    .discovery(new URL(config.issuer), clientId, config.clientSecret, undefined, {
      [client.customFetch]: customFetch,
    })
    .then(c => { if (customFetch) c[client.customFetch] = customFetch; return c; })
    .catch(e => { discovered = undefined; throw e; }));

  const redirect = (location: string, ...cookies: string[]) => {
    const headers = new Headers({ location });
    for (const c of cookies) headers.append('set-cookie', c);
    return new Response(null, { status: 303, headers });
  };

  const readCookie = (request: Request) =>
    request.headers.get('cookie')?.split(';').map(p => p.trim().split(/=(.*)/s))
      .find(([n]) => n === cookieName)?.[1];

  return {
    async login(request: Request): Promise<Response> {
      const cfg = await oidc();
      const state = random();
      const verifier = client.randomPKCECodeVerifier();
      const nonce = client.randomNonce();
      const pending: PendingSignIn = {
        verifier, nonce, returnTo: safeReturnTo(new URL(request.url).searchParams.get('returnTo')),
        expiresAt: now().getTime() + PENDING_MS,
      };
      await store.put(keyOf(state), JSON.stringify(pending), new Date(pending.expiresAt));
      const url = client.buildAuthorizationUrl(cfg, {
        redirect_uri: redirectUri, scope, state, nonce,
        code_challenge: await client.calculatePKCECodeChallenge(verifier),
        code_challenge_method: 'S256',
      });
      return redirect(url.href);
    },

    async callback(request: Request): Promise<CallbackResult> {
      const url = new URL(request.url);
      const state = url.searchParams.get('state');
      if (!state) return { kind: 'failed' };
      // Single use: removed before anything else can fail.
      const raw = await store.get(keyOf(state));
      await store.delete(keyOf(state));
      if (!raw) return { kind: 'failed' };
      const pending = JSON.parse(raw) as PendingSignIn;
      if (now().getTime() >= pending.expiresAt) return { kind: 'failed' };

      const error = url.searchParams.get('error');
      if (error) return error === 'access_denied' ? { kind: 'denied' } : { kind: 'failed' };

      let tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;
      try {
        tokens = await client.authorizationCodeGrant(await oidc(), url, {
          pkceCodeVerifier: pending.verifier, expectedState: state, expectedNonce: pending.nonce,
        });
      } catch {
        return { kind: 'failed' }; // never surface the cause: it can echo token material
      }
      const claims = tokens.claims();
      if (!claims?.sub) return { kind: 'failed' };

      const roles = (claims as Record<string, unknown>).roles;
      const user: DoormanUser = {
        sub: claims.sub,
        name: String(claims.name ?? ''),
        roles: Array.isArray(roles) ? roles.map(String) : roles ? [String(roles)] : [],
      };
      const session: AppSession = {
        accessToken: tokens.access_token, refreshToken: tokens.refresh_token, idToken: tokens.id_token,
        issuedAt: now().getTime(), expiresIn: tokens.expires_in, user: { ...user, localUserId: '' }, expiresAt: 0,
      };
      const cookie = random();
      const expiresAt = new Date(now().getTime() + SESSION_MS);
      session.expiresAt = expiresAt.getTime();
      // Tokens are saved before the hook: a throwing hook must not lose a rotated refresh token.
      await store.put(keyOf(cookie), JSON.stringify(session), expiresAt);
      session.user.localUserId = (await config.onUser(user)).id;
      await store.put(keyOf(cookie), JSON.stringify(session), expiresAt);

      return {
        kind: 'signed-in',
        response: redirect(pending.returnTo, `${cookieName}=${cookie}; ${cookieAttrs}; Max-Age=${SESSION_MS / 1000}`),
      };
    },

    async logout(request: Request): Promise<Response> {
      const clearCookie = `${cookieName}=; ${cookieAttrs}; Max-Age=0`;
      if (request.method !== 'POST') return new Response(null, { status: 405, headers: { allow: 'POST' } });
      const cookie = readCookie(request);
      const raw = cookie ? await store.get(keyOf(cookie)) : undefined;
      const fallback = config.postLogoutRedirectUri ?? '/';
      if (!raw) return redirect(fallback, clearCookie);
      await store.delete(keyOf(cookie!));
      // A broken row or an unreachable Doorman must not leave the user stuck signed in: the App session is gone either way.
      try {
        const { idToken } = JSON.parse(raw) as AppSession;
        const end = client.buildEndSessionUrl(await oidc(), {
          ...(idToken && { id_token_hint: idToken }),
          ...(config.postLogoutRedirectUri && { post_logout_redirect_uri: config.postLogoutRedirectUri }),
        });
        return redirect(end.href, clearCookie);
      } catch {
        return redirect(fallback, clearCookie);
      }
    },

    // shortcut: no token refresh yet (separate ticket); an expired access token is still served.
    async resolveSession(request: Request): Promise<ResolveResult> {
      const clearCookie = `${cookieName}=; ${cookieAttrs}; Max-Age=0`;
      const cookie = readCookie(request);
      const raw = cookie ? await store.get(keyOf(cookie)) : undefined;
      if (!raw) return { status: 'anonymous', clearCookie };
      const session = JSON.parse(raw) as AppSession;
      if (now().getTime() >= session.expiresAt) {
        await store.delete(keyOf(cookie!));
        return { status: 'anonymous', clearCookie };
      }
      return { status: 'ok', user: session.user };
    },
  };
}

export class MemoryStore implements SessionStore {
  readonly rows = new Map<string, string>();
  async get(key: string) { return this.rows.get(key); }
  async put(key: string, value: string) { this.rows.set(key, value); }
  async delete(key: string) { this.rows.delete(key); }
}
