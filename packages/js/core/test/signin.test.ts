import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { createDoormanSdk, MemoryStore, type DoormanUser } from '../src/index.js';

const issuer = 'https://doorman.test';
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** Fake Doorman: discovery + token endpoint. The ID token signature is not checked by openid-client at the token endpoint. */
function fakeIssuer() {
  const calls: { body: URLSearchParams }[] = [];
  let nonce = '';
  const f: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === '/.well-known/openid-configuration')
      return Response.json({
        issuer, authorization_endpoint: `${issuer}/connect/authorize`, token_endpoint: `${issuer}/connect/token`,
        jwks_uri: `${issuer}/jwks`, end_session_endpoint: `${issuer}/connect/logout`,
        id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
      });
    if (url.pathname === '/connect/token') {
      const body = new URLSearchParams(String(init?.body ?? (input instanceof Request ? await input.clone().text() : '')));
      calls.push({ body });
      // Like Doorman: the code exchange must carry the registered redirect_uri, whatever URL the App saw the callback on.
      if (body.get('grant_type') === 'authorization_code' && body.get('redirect_uri') !== 'https://app.test/auth/callback')
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      const iat = Math.floor(Date.now() / 1000);
      const id = `${b64({ alg: 'RS256' })}.${b64({
        iss: issuer, aud: 'app', sub: 'u1', name: 'Ada', roles: ['admin'], nonce, iat, exp: iat + 300,
      })}.sig`;
      return Response.json({ access_token: 'AT', refresh_token: 'RT', id_token: id, token_type: 'Bearer', expires_in: 300 });
    }
    return new Response('nope', { status: 404 });
  };
  return { f, calls, setNonce: (n: string) => (nonce = n) };
}

function setup(onUser?: (u: DoormanUser) => Promise<{ id: string | number }>) {
  const issuerFake = fakeIssuer();
  const store = new MemoryStore();
  let clock = new Date('2026-01-01T00:00:00Z');
  const seen: DoormanUser[] = [];
  const sdk = createDoormanSdk({
    issuer, clientId: 'app', clientSecret: 'secret', redirectUri: 'https://app.test/auth/callback', postLogoutRedirectUri: 'https://app.test/bye', store,
    onUser: onUser ?? (async u => { seen.push(u); return { id: 42 }; }),
    fetch: issuerFake.f, now: () => clock,
  });
  return { sdk, store, issuerFake, seen, advance: (ms: number) => (clock = new Date(clock.getTime() + ms)) };
}

async function startLogin(t: ReturnType<typeof setup>, returnTo?: string) {
  const q = returnTo === undefined ? '' : `?returnTo=${encodeURIComponent(returnTo)}`;
  const res = await t.sdk.login(new Request(`https://app.test/auth/login${q}`));
  const loc = new URL(res.headers.get('location')!);
  t.issuerFake.setNonce(loc.searchParams.get('nonce')!);
  const state = loc.searchParams.get('state')!;
  bindCookies.set(state, res.headers.get('set-cookie')!.split(';')[0]); // what the browser would send back
  return { res, loc, state };
}
const bindCookies = new Map<string, string>();
const cb = (state: string, extra = '', origin = 'https://app.test', cookie = bindCookies.get(state)) =>
  new Request(`${origin}/auth/callback?code=c&state=${state}${extra}`, { headers: cookie ? { cookie } : {} });

describe('sign-in', () => {
  it('redirects to Doorman with PKCE, then callback creates a session that resolveSession returns', async () => {
    const t = setup();
    const { res, loc, state } = await startLogin(t, '/boards/1');
    expect(res.status).toBe(303);
    expect(loc.origin + loc.pathname).toBe(`${issuer}/connect/authorize`);
    expect(loc.searchParams.get('code_challenge_method')).toBe('S256');
    expect(loc.searchParams.get('scope')).toBe('openid profile offline_access');

    const result = await t.sdk.callback(cb(state));
    if (result.kind !== 'signed-in') throw new Error(result.kind);
    expect(result.response.status).toBe(303);
    expect(result.response.headers.get('location')).toBe('/boards/1');
    expect(t.issuerFake.calls[0].body.get('code_verifier')).toBeTruthy();
    expect(t.seen).toEqual([{ sub: 'u1', name: 'Ada', roles: ['admin'] }]);

    const setCookie = result.response.headers.get('set-cookie')!;
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/Secure/);
    expect(setCookie).toMatch(/SameSite=Lax/);
    const cookie = setCookie.split(';')[0];
    const ok = await t.sdk.resolveSession(new Request('https://app.test/', { headers: { cookie } }));
    expect(ok).toEqual({ status: 'ok', user: { sub: 'u1', name: 'Ada', roles: ['admin'], localUserId: 42 } });

    // keys are hashes, never the cookie value
    const value = cookie.split('=')[1];
    expect([...t.store.rows.keys()]).not.toContain(value);
    expect([...t.store.rows.keys()]).toContain(createHash('sha256').update(value).digest('base64url'));
  });

  it('treats a session past 14 days as anonymous and deletes it', async () => {
    const t = setup();
    const r = await t.sdk.callback(cb((await startLogin(t)).state));
    if (r.kind !== 'signed-in') throw new Error(r.kind);
    const cookie = r.response.headers.get('set-cookie')!.split(';')[0];
    t.advance(14 * 24 * 3600_000);
    expect((await t.sdk.resolveSession(new Request('https://app.test/', { headers: { cookie } }))).status).toBe('anonymous');
    expect(t.store.rows.size).toBe(0);
  });

  it('is anonymous without a cookie or with an unknown one', async () => {
    const t = setup();
    expect((await t.sdk.resolveSession(new Request('https://app.test/'))).status).toBe('anonymous');
    const r = await t.sdk.resolveSession(new Request('https://app.test/', { headers: { cookie: 'doorman_session=zzz' } }));
    expect(r.status).toBe('anonymous');
  });

  it('rejects an unknown state and a replayed one', async () => {
    const t = setup();
    expect((await t.sdk.callback(cb('bogus'))).kind).toBe('failed');
    const { state } = await startLogin(t);
    expect((await t.sdk.callback(cb(state))).kind).toBe('signed-in');
    expect((await t.sdk.callback(cb(state))).kind).toBe('failed');
  });

  it('expires a pending sign-in after 10 minutes', async () => {
    const t = setup();
    const { state } = await startLogin(t);
    t.advance(10 * 60_000);
    expect((await t.sdk.callback(cb(state))).kind).toBe('failed');
  });

  it('maps access_denied to denied and other errors to failed', async () => {
    const t = setup();
    expect((await t.sdk.callback(cb((await startLogin(t)).state, '&error=access_denied'))).kind).toBe('denied');
    expect((await t.sdk.callback(cb((await startLogin(t)).state, '&error=server_error'))).kind).toBe('failed');
  });

  it.each([
    ['/a/b?x=1', '/a/b?x=1'], ['//evil.test', '/'], ['https://evil.test', '/'], ['/\\evil.test', '/'], ['rel', '/'],
    ['/\t/evil.test', '/'], ['/\n/evil.test', '/'], ['/a\\b', '/'], ['/a\u007fb', '/'],
  ])('returnTo %j -> %j', async (input, expected) => {
    const t = setup();
    const { state } = await startLogin(t, input);
    const r = await t.sdk.callback(cb(state));
    if (r.kind !== 'signed-in') throw new Error(r.kind);
    expect(r.response.headers.get('location')).toBe(expected);
  });

  it('sends the registered redirect_uri even when the callback is reported on another origin', async () => {
    const t = setup();
    const { state } = await startLogin(t);
    const r = await t.sdk.callback(cb(state, '', 'http://internal:3000'));
    expect(r.kind).toBe('signed-in');
    expect(t.issuerFake.calls[0].body.get('redirect_uri')).toBe('https://app.test/auth/callback');
  });

  it('binds the sign-in to the browser that started it (login CSRF)', async () => {
    const t = setup();
    const a = await startLogin(t);
    expect((await t.sdk.callback(cb(a.state, '', undefined, ''))).kind).toBe('failed'); // no cookie
    const b = await startLogin(t);
    expect((await t.sdk.callback(cb(b.state, '', undefined, 'doorman_session_login=other'))).kind).toBe('failed'); // someone else's cookie
    expect(t.issuerFake.calls).toHaveLength(0);
    const c = await startLogin(t);
    expect(c.res.headers.get('set-cookie')).toMatch(/^doorman_session_login=.+HttpOnly.+SameSite=Lax.+Max-Age=600/);
    const ok = await t.sdk.callback(cb(c.state));
    if (ok.kind !== 'signed-in') throw new Error(ok.kind);
    expect(ok.response.headers.getSetCookie().some(h => /^doorman_session_login=;.+Max-Age=0/.test(h))).toBe(true);
  });

  it('defaults returnTo to the root', async () => {
    const t = setup();
    const r = await t.sdk.callback(cb((await startLogin(t)).state));
    if (r.kind !== 'signed-in') throw new Error(r.kind);
    expect(r.response.headers.get('location')).toBe('/');
  });

  it('fails without detail when the ID token nonce does not match', async () => {
    const t = setup();
    const { state } = await startLogin(t);
    t.issuerFake.setNonce('wrong');
    expect(await t.sdk.callback(cb(state))).toEqual({ kind: 'failed' });
  });

  it('keeps the saved session when the user hook throws', async () => {
    const t = setup(async () => { throw new Error('db down'); });
    const { state } = await startLogin(t);
    await expect(t.sdk.callback(cb(state))).rejects.toThrow('db down');
    expect(t.store.rows.size).toBe(1); // session row only; pending was consumed
  });
});

describe('auth routes', () => {
  const req = (path: string, init?: RequestInit) => new Request(`https://app.test${path}`, init);

  it('serves login and callback on GET, ignoring a trailing slash, and leaves other paths alone', async () => {
    const t = setup();
    expect((await t.sdk.handle(req('/auth/login/')))!.headers.get('location')).toContain('/connect/authorize');
    expect((await t.sdk.handle(req('/auth/callback/?state=nope')))!.status).toBe(400);
    expect(await t.sdk.handle(req('/auth/denied'))).toBeNull();
    expect(t.sdk.isAuthRoute(req('/auth/logout/'))).toBe(true);
    expect(t.sdk.isAuthRoute(req('/private'))).toBe(false);
  });

  it('answers 405 to login or callback with anything but GET', async () => {
    const t = setup();
    for (const path of ['/auth/login', '/auth/callback']) {
      const r = (await t.sdk.handle(req(path, { method: 'POST' })))!;
      expect(r.status).toBe(405);
      expect(r.headers.get('allow')).toBe('GET');
    }
    expect((await t.sdk.handle(req('/auth/logout')))!.status).toBe(405);
  });

  it('redirects a denied callback to deniedPath', async () => {
    const t = setup();
    const { state } = await startLogin(t);
    const r = (await t.sdk.handle(cb(state, '&error=access_denied')))!;
    expect(r.status).toBe(303);
    expect(r.headers.get('location')).toBe('/auth/denied');
  });

  it('uses the configured paths', async () => {
    const sdk = createDoormanSdk({
      issuer, clientId: 'app', clientSecret: 'secret', redirectUri: 'https://app.test/in/cb', store: new MemoryStore(),
      onUser: async () => ({ id: 1 }), fetch: fakeIssuer().f, routes: { login: '/in', callback: '/in/cb', logout: '/out' },
    });
    expect(await sdk.handle(req('/auth/login'))).toBeNull();
    expect((await sdk.handle(req('/in/cb?state=nope')))!.status).toBe(400);
    expect(sdk.isAuthRoute(req('/out'))).toBe(true);
  });

  it('clears the session cookie only when the browser sent it, matching the exact name', async () => {
    const t = setup();
    const clear = async (cookie?: string) => {
      const r = await t.sdk.resolveSession(req('/', cookie ? { headers: { cookie } } : undefined));
      return r.status === 'anonymous' ? r.clearCookie : 'not anonymous';
    };
    expect(await clear()).toBeUndefined();
    expect(await clear('my_doorman_session=x; doorman_session_login=y')).toBeUndefined();
    expect(await clear('a=b; doorman_session=stale')).toMatch(/^doorman_session=; .*Max-Age=0/);
  });
});

describe('sign-out', () => {
  const post = (cookie?: string) =>
    new Request('https://app.test/auth/logout', { method: 'POST', headers: cookie ? { cookie } : {} });

  it('deletes the App session, clears the cookie and redirects to end-session', async () => {
    const t = setup();
    const r = await t.sdk.callback(cb((await startLogin(t)).state));
    if (r.kind !== 'signed-in') throw new Error(r.kind);
    const cookie = r.response.headers.get('set-cookie')!.split(';')[0]!;
    const res = await t.sdk.logout(post(cookie));
    const loc = new URL(res.headers.get('location')!);
    expect(res.status).toBe(303);
    expect(loc.origin + loc.pathname).toBe(`${issuer}/connect/logout`);
    expect(loc.searchParams.get('id_token_hint')).toContain('.');
    expect(loc.searchParams.get('post_logout_redirect_uri')).toBe('https://app.test/bye');
    expect(res.headers.get('set-cookie')).toContain('Max-Age=0');
    expect(t.store.rows.size).toBe(0);
  });

  it('redirects to the post-logout redirect when there is no session', async () => {
    const res = await setup().sdk.logout(post());
    expect(res.status).toBe(303);
    expect(res.headers.get('location')).toBe('https://app.test/bye');
  });

  it('rejects anything but POST', async () => {
    const res = await setup().sdk.logout(new Request('https://app.test/auth/logout'));
    expect(res.status).toBe(405);
  });

  it('consumes the pending sign-in even when the callback errors', async () => {
    const t = setup();
    await t.sdk.callback(cb((await startLogin(t)).state, '&error=server_error'));
    expect(t.store.rows.size).toBe(0);
  });

  it('still clears the session and cookie when Doorman cannot be reached', async () => {
    const t = setup();
    const r = await t.sdk.callback(cb((await startLogin(t)).state));
    if (r.kind !== 'signed-in') throw new Error(r.kind);
    const cookie = r.response.headers.get('set-cookie')!.split(';')[0]!;
    const down = createDoormanSdk({
      issuer, clientId: 'app', clientSecret: 'secret', redirectUri: 'https://app.test/auth/callback',
      postLogoutRedirectUri: 'https://app.test/bye', store: t.store, onUser: async () => ({ id: 1 }),
      fetch: async () => { throw new Error('down'); },
    });
    const res = await down.logout(post(cookie));
    expect(res.headers.get('location')).toBe('https://app.test/bye');
    expect(res.headers.get('set-cookie')).toContain('Max-Age=0');
    expect(t.store.rows.size).toBe(0);
  });

  it('treats a corrupt session row as signed out', async () => {
    const t = setup();
    const { createHash } = await import('node:crypto');
    t.store.rows.set(createHash('sha256').update('abc').digest('base64url'), 'not json');
    const res = await t.sdk.logout(post('doorman_session=abc'));
    expect(res.headers.get('location')).toBe('https://app.test/bye');
    expect(t.store.rows.size).toBe(0);
  });
});
