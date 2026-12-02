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
  /** Default `/auth/login`, `/auth/callback`, `/auth/logout`. */
  routes?: { login?: string; callback?: string; logout?: string };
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
  /** `clearCookie` is set only when the request carried the session cookie. */
  | { status: 'anonymous'; clearCookie?: string }
  | { status: 'unavailable' };

interface PendingSignIn { verifier: string; nonce: string; returnTo: string; bindHash: string; expiresAt: number }
interface AppSession {
  accessToken: string; refreshToken?: string; idToken?: string;
  issuedAt: number; expiresIn?: number; user: SessionUser; expiresAt: number;
}

const PENDING_MS = 10 * 60_000;
const SESSION_MS = 14 * 24 * 3600_000;

const userOf = (claims: client.IDToken): DoormanUser => {
  const roles = (claims as Record<string, unknown>).roles;
  return {
    sub: claims.sub,
    name: String(claims.name ?? ''),
    roles: Array.isArray(roles) ? roles.map(String) : roles ? [String(roles)] : [],
  };
};
const keyOf = (value: string) => createHash('sha256').update(value).digest('base64url');
const random = () => randomBytes(32).toString('base64url');
/** Only a relative path with a single leading slash. Browsers read a backslash as a slash and drop tabs and newlines, so neither may appear anywhere. */
const safeReturnTo = (v: string | null) => (v && /^\/(?![/\\])[^\\\x00-\x1f\x7f]*$/.test(v) ? v : '/');

export function createDoormanSdk(config: DoormanConfig) {
  const { store, clientId, redirectUri } = config;
  const cookieName = config.cookieName ?? 'doorman_session';
  const now = config.now ?? (() => new Date());
  const cookieAttrs = `Path=/; HttpOnly; SameSite=Lax${config.secureCookies === false ? '' : '; Secure'}`;
  const scope = 'openid profile offline_access';
  const deniedPath = config.deniedPath ?? '/auth/denied';
  const routes = {
    login: config.routes?.login ?? '/auth/login',
    callback: config.routes?.callback ?? '/auth/callback',
    logout: config.routes?.logout ?? '/auth/logout',
  };
  /** Which auth route the request is for, ignoring a trailing slash. */
  const routeOf = (request: Request) => {
    const path = new URL(request.url).pathname.replace(/(.)\/$/, '$1');
    return (Object.keys(routes) as (keyof typeof routes)[]).find(k => routes[k] === path);
  };

  const customFetch = config.fetch as client.CustomFetch | undefined;
  const issuerUrl = new URL(config.issuer);
  // Plain http only for an issuer on this machine (local dev, tests), like Doorman's own loopback rule for redirect URIs.
  const loopbackHttp = issuerUrl.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(issuerUrl.hostname);
  let discovered: Promise<client.Configuration> | undefined;
  const oidc = () => (discovered ??= client
    .discovery(issuerUrl, clientId, config.clientSecret, undefined, {
      [client.customFetch]: customFetch,
      ...(loopbackHttp && { execute: [client.allowInsecureRequests] }),
    })
    .then(c => { if (customFetch) c[client.customFetch] = customFetch; return c; })
    .catch(e => { discovered = undefined; throw e; }));

  const redirect = (location: string, ...cookies: string[]) => {
    const headers = new Headers({ location });
    for (const c of cookies) headers.append('set-cookie', c);
    return new Response(null, { status: 303, headers });
  };

  // Binds a sign-in to the browser that started it (login CSRF): the callback needs the cookie whose hash the pending record holds.
  const loginCookieName = `${cookieName}_login`;
  const readCookie = (request: Request, name = cookieName) =>
    request.headers.get('cookie')?.split(';').map(p => p.trim().split(/=(.*)/s))
      .find(([n]) => n === name)?.[1];

  const isFresh = (s: AppSession) =>
    s.expiresIn === undefined || now().getTime() < s.issuedAt + s.expiresIn * 1000;
  const refreshing = new Map<string, Promise<SessionUser | 'anonymous' | 'unavailable'>>();

  async function refresh(key: string) {
    // Re-read: a refresh that finished after the caller's read has already rotated the refresh token.
    const raw = await store.get(key);
    if (!raw) return 'anonymous' as const;
    const session = JSON.parse(raw) as AppSession;
    if (isFresh(session)) return session.user;
    if (!session.refreshToken) {
      await store.delete(key);
      return 'anonymous' as const;
    }
    let tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;
    try {
      tokens = await client.refreshTokenGrant(await oidc(), session.refreshToken);
    } catch (e) {
      if (e instanceof client.ResponseBodyError && e.error === 'invalid_grant') {
        await store.delete(key);
        return 'anonymous' as const;
      }
      if (e instanceof client.ResponseBodyError && e.error === 'invalid_client')
        console.error('Doorman SDK: refresh rejected with invalid_client; check the client secret.');
      return 'unavailable' as const; // never log the cause: it can echo token material
    }
    const expiresAt = new Date(now().getTime() + SESSION_MS);
    const next: AppSession = {
      ...session,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token ?? session.refreshToken,
      idToken: tokens.id_token ?? session.idToken,
      issuedAt: now().getTime(), expiresIn: tokens.expires_in, expiresAt: expiresAt.getTime(),
    };
    const claims = tokens.id_token ? tokens.claims() : undefined;
    if (claims?.sub) {
      // Tokens are saved before the hook: a throwing hook must not lose a rotated refresh token.
      // The old issue time is kept until the hook succeeds, so the next request refreshes and retries it.
      await store.put(key, JSON.stringify({ ...next, issuedAt: session.issuedAt, expiresIn: session.expiresIn }), expiresAt);
      const user = userOf(claims);
      next.user = { ...user, localUserId: (await config.onUser(user)).id };
    }
    await store.put(key, JSON.stringify(next), expiresAt);
    return next.user;
  }

  const sdk = {
    /** Where the browser goes when Doorman reports no Grant. */
    deniedPath,

    /** Serves `GET` login and callback and `POST` logout; null when the request is not for an auth route. */
    async handle(request: Request): Promise<Response | null> {
      const route = routeOf(request);
      if (!route) return null;
      if (route === 'logout') return sdk.logout(request); // answers 405 to anything but POST
      if (request.method !== 'GET') return new Response(null, { status: 405, headers: { allow: 'GET' } });
      if (route === 'login') return sdk.login(request);
      const result = await sdk.callback(request);
      if (result.kind === 'signed-in') return result.response;
      return result.kind === 'denied' ? redirect(deniedPath) : new Response(null, { status: 400 });
    },

    isAuthRoute: (request: Request) => routeOf(request) !== undefined,

    async login(request: Request): Promise<Response> {
      const cfg = await oidc();
      const state = random();
      const verifier = client.randomPKCECodeVerifier();
      const nonce = client.randomNonce();
      const bind = random();
      const pending: PendingSignIn = {
        verifier, nonce, returnTo: safeReturnTo(new URL(request.url).searchParams.get('returnTo')),
        bindHash: keyOf(bind), expiresAt: now().getTime() + PENDING_MS,
      };
      await store.put(keyOf(state), JSON.stringify(pending), new Date(pending.expiresAt));
      const url = client.buildAuthorizationUrl(cfg, {
        redirect_uri: redirectUri, scope, state, nonce,
        code_challenge: await client.calculatePKCECodeChallenge(verifier),
        code_challenge_method: 'S256',
      });
      return redirect(url.href, `${loginCookieName}=${bind}; ${cookieAttrs}; Max-Age=${PENDING_MS / 1000}`);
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
      const bind = readCookie(request, loginCookieName);
      if (!bind || keyOf(bind) !== pending.bindHash) return { kind: 'failed' };

      const error = url.searchParams.get('error');
      if (error) return error === 'access_denied' ? { kind: 'denied' } : { kind: 'failed' };

      let tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;
      try {
        // openid-client sends the URL it is given as redirect_uri; behind a proxy request.url can differ from the registered one.
        const registered = new URL(redirectUri);
        registered.search = url.search;
        tokens = await client.authorizationCodeGrant(await oidc(), registered, {
          pkceCodeVerifier: pending.verifier, expectedState: state, expectedNonce: pending.nonce,
        });
      } catch {
        return { kind: 'failed' }; // never surface the cause: it can echo token material
      }
      const claims = tokens.claims();
      if (!claims?.sub) return { kind: 'failed' };

      const user = userOf(claims);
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
        response: redirect(pending.returnTo, `${cookieName}=${cookie}; ${cookieAttrs}; Max-Age=${SESSION_MS / 1000}`,
          `${loginCookieName}=; ${cookieAttrs}; Max-Age=0`),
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

    async resolveSession(request: Request): Promise<ResolveResult> {
      const cookie = readCookie(request);
      const clearCookie = cookie === undefined ? undefined : `${cookieName}=; ${cookieAttrs}; Max-Age=0`;
      const key = cookie ? keyOf(cookie) : undefined;
      const raw = key ? await store.get(key) : undefined;
      if (!key || !raw) return { status: 'anonymous', clearCookie };
      const session = JSON.parse(raw) as AppSession;
      if (now().getTime() >= session.expiresAt) {
        await store.delete(key);
        return { status: 'anonymous', clearCookie };
      }
      if (isFresh(session))
        return { status: 'ok', user: session.user };

      // Single flight per App session; assumes one running instance per App (spec).
      let flight = refreshing.get(key);
      if (!flight) {
        flight = refresh(key).finally(() => refreshing.delete(key));
        refreshing.set(key, flight);
      }
      const outcome = await flight;
      if (outcome === 'anonymous') return { status: 'anonymous', clearCookie };
      return outcome === 'unavailable' ? { status: 'unavailable' } : { status: 'ok', user: outcome };
    },
  };
  return sdk;
}

export class MemoryStore implements SessionStore {
  readonly rows = new Map<string, string>();
  async get(key: string) { return this.rows.get(key); }
  async put(key: string, value: string) { this.rows.set(key, value); }
  async delete(key: string) { this.rows.delete(key); }
}
