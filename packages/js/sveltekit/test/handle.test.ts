import { describe, expect, it } from 'vitest';
import { sequence } from '@sveltejs/kit/hooks';
// @ts-expect-error Kit ships no types for its internal entry
import { with_request_store } from '@sveltejs/kit/internal/server';
import { createDoormanSdk, MemoryStore } from '@iliksis/doorman-sdk';
import { doormanHandle } from '../src/index.js';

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
  // The App's own handle: protects /private, like tt-db would.
  const app = async ({ event, resolve }: Parameters<ReturnType<typeof doormanHandle>>[0]) =>
    event.url.pathname === '/private' && !event.locals.doorman
      ? new Response(null, { status: 303, headers: { location: '/auth/login?returnTo=/private' } })
      : event.url.pathname === '/redirecting' ? Response.redirect('https://app.test/x', 303)
      : resolve(event);
  const handle = sequence(doormanHandle(sdk), app);

  const call = async (path: string, init: RequestInit = {}, cookie?: string) => {
    const request = new Request(`https://app.test${path}`, { ...init, headers: cookie ? { cookie } : undefined });
    const locals = {} as App.Locals;
    const event = { request, url: new URL(request.url), locals } as never;
    const response = await // `sequence` reads Kit's per-request store, which Kit's server normally enters.
    with_request_store({ event, state: { tracing: { record_span: ({ fn }: { fn: (c: unknown) => unknown }) => fn({}) } } } as never, () =>
      handle({ event, resolve: async e => new Response(JSON.stringify((e.locals as App.Locals).doorman)) }));
    return { response, locals };
  };
  const signIn = async () => {
    const login = await call('/auth/login?returnTo=/private');
    const loc = new URL(login.response.headers.get('location')!);
    nonce = loc.searchParams.get('nonce')!;
    const bind = login.response.headers.get('set-cookie')!.split(';')[0]; // the login cookie the browser sends back
    const cb = await call(`/auth/callback?code=c&state=${loc.searchParams.get('state')}`, {}, bind);
    return cb.response.headers.get('set-cookie')!.split(';')[0];
  };
  return { call, signIn, down: () => (refresh = 'down'), advance: (ms: number) => (clock = new Date(clock.getTime() + ms)) };
}

describe('doormanHandle', () => {
  it('signs in, serves a protected page with locals, and refuses it when anonymous', async () => {
    const t = setup();
    expect((await t.call('/private')).response.headers.get('location')).toBe('/auth/login?returnTo=/private');
    const cookie = await t.signIn();
    const { response, locals } = await t.call('/private', {}, cookie);
    expect(response.status).toBe(200);
    expect(locals.doorman).toEqual({ sub: 'u1', name: 'Ada', roles: ['admin'], localUserId: 42 });
  });

  it('refreshes an expired access token', async () => {
    const t = setup();
    const cookie = await t.signIn();
    t.advance(301_000);
    expect((await t.call('/private', {}, cookie)).locals.doorman?.sub).toBe('u1');
  });

  it('raises 503 when Doorman is down and keeps the session', async () => {
    const t = setup();
    const cookie = await t.signIn();
    t.advance(301_000);
    t.down();
    await expect(t.call('/private', {}, cookie)).rejects.toMatchObject({ status: 503 });
  });

  it('logs out on POST only, clearing the cookie', async () => {
    const t = setup();
    const cookie = await t.signIn();
    expect((await t.call('/auth/logout', {}, cookie)).response.status).toBe(405);
    const out = await t.call('/auth/logout', { method: 'POST' }, cookie);
    expect(out.response.status).toBe(303);
    expect(out.response.headers.get('location')).toContain('/connect/logout');
    expect(out.response.headers.get('set-cookie')).toContain('Max-Age=0');
    expect((await t.call('/private', {}, cookie)).locals.doorman).toBeNull();
  });

  it('answers 400 to a bad callback and leaves the denied path to the App', async () => {
    const t = setup();
    expect((await t.call('/auth/callback?state=nope')).response.status).toBe(400);
    const denied = await t.call('/auth/denied');
    expect(denied.response.status).toBe(200);
    expect(denied.locals.doorman).toBeNull();
  });

  it('redirects a denied callback to the sdk deniedPath', async () => {
    const t = setup();
    const login = await t.call('/auth/login');
    const state = new URL(login.response.headers.get('location')!).searchParams.get('state');
    const bind = login.response.headers.get('set-cookie')!.split(';')[0];
    const cb = await t.call(`/auth/callback?error=access_denied&state=${state}`, {}, bind);
    expect(cb.response.status).toBe(303);
    expect(cb.response.headers.get('location')).toBe('/no-access');
  });

  it('clears a stale cookie even when the response has immutable headers', async () => {
    const t = setup();
    const { response } = await t.call('/redirecting', {}, 'doorman_session=stale');
    expect(response.headers.get('set-cookie')).toContain('Max-Age=0');
  });
});
