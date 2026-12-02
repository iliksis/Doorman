import { describe, expect, it } from 'vitest';
import { createDoormanSdk, MemoryStore } from '@iliksis/doorman-sdk';
import { doormanAuthHandler, doormanMiddleware } from '../src/index.js';

const issuer = 'https://doorman.test';
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** Fake Doorman; `mode` switches the token endpoint between success, invalid_grant and outage. */
function setup() {
  let nonce = '';
  let refresh: 'ok' | 'down' = 'ok';
  const f: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === '/.well-known/openid-configuration')
      return Response.json({
        issuer, authorization_endpoint: `${issuer}/connect/authorize`, token_endpoint: `${issuer}/connect/token`,
        jwks_uri: `${issuer}/jwks`, end_session_endpoint: `${issuer}/connect/logout`,
        id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
      });
    if (url.pathname === '/connect/token') {
      const body = new URLSearchParams(String(init?.body ?? ''));
      if (body.get('grant_type') === 'refresh_token' && refresh === 'down') return new Response('', { status: 503 });
      const iat = Math.floor(Date.now() / 1000);
      const id = `${b64({ alg: 'RS256' })}.${b64({ iss: issuer, aud: 'app', sub: 'u1', name: 'Ada', roles: ['admin'], nonce, iat, exp: iat + 300 })}.sig`;
      return Response.json({ access_token: 'AT', refresh_token: 'RT', id_token: id, token_type: 'Bearer', expires_in: 300 });
    }
    return new Response('nope', { status: 404 });
  };
  let clock = new Date('2026-01-01T00:00:00Z');
  const sdk = createDoormanSdk({
    issuer, clientId: 'app', clientSecret: 'secret', redirectUri: 'https://app.test/auth/callback',
    postLogoutRedirectUri: 'https://app.test/bye', deniedPath: '/no-access', store: new MemoryStore(),
    onUser: async () => ({ id: 42 }), fetch: f, now: () => clock,
  });
  const auth = doormanAuthHandler(sdk);
  const mw = doormanMiddleware(sdk) as unknown as {
    options: { server: (o: unknown) => Promise<{ context: { doorman: unknown }; response: Response } | Response> };
  };

  /** Runs the request through the middleware like Start does; `next` stands in for the router. */
  const call = async (path: string, init: RequestInit = {}, cookie?: string) => {
    const request = new Request(`https://app.test${path}`, { ...init, headers: cookie ? { cookie } : undefined });
    const pathname = new URL(request.url).pathname;
    const out = await mw.options.server({
      request, pathname, context: {}, handlerType: 'router',
      next: async (o?: { context?: unknown }) => ({
        request, pathname, context: o?.context, response: pathname === '/redirecting' ? Response.redirect('https://app.test/x', 303) : new Response('page'),
      }),
    });
    return out instanceof Response ? { response: out, doorman: undefined } : { response: out.response, doorman: out.context.doorman };
  };
  const signIn = async () => {
    const login = await auth({ request: new Request('https://app.test/auth/login?returnTo=/private') });
    const loc = new URL(login.headers.get('location')!);
    nonce = loc.searchParams.get('nonce')!;
    const bind = login.headers.get('set-cookie')!.split(';')[0]; // the login cookie the browser sends back
    const cb = await auth(req(`/auth/callback?code=c&state=${loc.searchParams.get('state')}`, undefined, bind));
    return cb.headers.get('set-cookie')!.split(';')[0];
  };
  return { call, auth, signIn, down: () => (refresh = 'down'), advance: (ms: number) => (clock = new Date(clock.getTime() + ms)) };
}

const req = (path: string, init?: RequestInit, cookie?: string) =>
  ({ request: new Request(`https://app.test${path}`, { ...init, headers: cookie ? { cookie } : undefined }) });

describe('doorman tanstack adapter', () => {
  it('signs in and puts the user in the context; anonymous gets null', async () => {
    const t = setup();
    expect((await t.call('/private')).doorman).toBeNull();
    const cookie = await t.signIn();
    expect((await t.call('/private', {}, cookie)).doorman).toEqual({ sub: 'u1', name: 'Ada', roles: ['admin'], localUserId: 42 });
  });

  it('refreshes an expired access token', async () => {
    const t = setup();
    const cookie = await t.signIn();
    t.advance(301_000);
    expect(((await t.call('/private', {}, cookie)).doorman as { sub: string }).sub).toBe('u1');
  });

  it('answers 503 when Doorman is down', async () => {
    const t = setup();
    const cookie = await t.signIn();
    t.advance(301_000);
    t.down();
    expect((await t.call('/private', {}, cookie)).response.status).toBe(503);
  });

  it('logs out on POST only, clearing the cookie', async () => {
    const t = setup();
    const cookie = await t.signIn();
    expect((await t.auth(req('/auth/logout', {}, cookie))).status).toBe(405);
    const out = await t.auth(req('/auth/logout', { method: 'POST' }, cookie));
    expect(out.status).toBe(303);
    expect(out.headers.get('set-cookie')).toContain('Max-Age=0');
    expect((await t.call('/private', {}, cookie)).doorman).toBeNull();
  });

  it('answers 400 to a bad callback, redirects a denied one, 404 elsewhere', async () => {
    const t = setup();
    expect((await t.auth(req('/auth/callback?state=nope'))).status).toBe(400);
    const login = await t.auth(req('/auth/login'));
    const state = new URL(login.headers.get('location')!).searchParams.get('state');
    const bind = login.headers.get('set-cookie')!.split(';')[0];
    const denied = await t.auth(req(`/auth/callback?error=access_denied&state=${state}`, undefined, bind));
    expect(denied.headers.get('location')).toBe('/no-access');
    expect((await t.auth(req('/auth/other'))).status).toBe(404);
  });

  it('clears a stale cookie even when the response has immutable headers', async () => {
    const t = setup();
    const { response } = await t.call('/redirecting', {}, 'doorman_session=stale');
    expect(response.headers.get('set-cookie')).toContain('Max-Age=0');
  });
});

it('matches auth routes with a trailing slash', async () => {
  const t = setup();
  expect((await t.auth(req('/auth/callback/?state=nope'))).status).toBe(400);
});
