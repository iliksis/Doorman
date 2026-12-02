import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDoormanSdk, MemoryStore, type DoormanUser } from '../src/index.js';

const issuer = 'https://doorman.test';
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

type Mode = 'ok' | 'ok-no-id' | 'invalid_grant' | 'invalid_client' | '500' | 'network';

function setup(onUser?: (u: DoormanUser) => Promise<{ id: string | number }>) {
  let nonce = '';
  let mode: Mode = 'ok';
  let roles = ['admin'];
  let n = 0;
  const grants: string[] = [];
  const f: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === '/.well-known/openid-configuration')
      return Response.json({
        issuer, authorization_endpoint: `${issuer}/connect/authorize`, token_endpoint: `${issuer}/connect/token`,
        jwks_uri: `${issuer}/jwks`, id_token_signing_alg_values_supported: ['RS256'],
      });
    const body = new URLSearchParams(String(init?.body ?? ''));
    const grant = body.get('grant_type')!;
    grants.push(grant);
    if (grant === 'refresh_token') {
      await new Promise(r => setTimeout(r, 5)); // keep concurrent callers overlapping
      if (mode === 'network') throw new TypeError('fetch failed');
      if (mode === '500') return new Response('boom', { status: 500 });
      if (mode === 'invalid_grant' || mode === 'invalid_client')
        return Response.json({ error: mode }, { status: mode === 'invalid_grant' ? 400 : 401 });
    }
    const iat = Math.floor(Date.now() / 1000);
    const id = `${b64({ alg: 'RS256' })}.${b64({
      iss: issuer, aud: 'app', sub: 'u1', name: 'Ada', roles, iat, exp: iat + 300,
      ...(grant === 'authorization_code' ? { nonce } : {}),
    })}.sig`;
    n++;
    return Response.json({
      access_token: `AT${n}`, refresh_token: `RT${n}`, token_type: 'Bearer', expires_in: 300,
      ...(mode === 'ok-no-id' && grant === 'refresh_token' ? {} : { id_token: id }),
    });
  };
  const store = new MemoryStore();
  let clock = new Date('2026-01-01T00:00:00Z');
  const seen: DoormanUser[] = [];
  const sdk = createDoormanSdk({
    issuer, clientId: 'app', clientSecret: 'secret', redirectUri: 'https://app.test/auth/callback', store,
    onUser: onUser ?? (async u => { seen.push(u); return { id: 42 }; }),
    fetch: f, now: () => clock,
  });
  return {
    sdk, store, seen, grants,
    setMode: (m: Mode) => (mode = m), setRoles: (r: string[]) => (roles = r),
    advance: (ms: number) => (clock = new Date(clock.getTime() + ms)),
    async signIn() {
      const res = await sdk.login(new Request('https://app.test/auth/login'));
      const loc = new URL(res.headers.get('location')!);
      nonce = loc.searchParams.get('nonce')!;
      const bind = res.headers.get('set-cookie')!.split(';')[0];
      const r = await sdk.callback(new Request(`https://app.test/auth/callback?code=c&state=${loc.searchParams.get('state')}`, { headers: { cookie: bind } }));
      if (r.kind !== 'signed-in') throw new Error(r.kind);
      const cookie = r.response.headers.get('set-cookie')!.split(';')[0];
      return new Request('https://app.test/', { headers: { cookie } });
    },
    stored: () => JSON.parse([...store.rows.values()][0]),
  };
}

afterEach(() => vi.restoreAllMocks());

describe('refresh', () => {
  it('does not refresh before the access token expires, and refreshes at expiry', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(299_000);
    expect((await t.sdk.resolveSession(req)).status).toBe('ok');
    expect(t.grants).toEqual(['authorization_code']);
    t.advance(1_000);
    expect((await t.sdk.resolveSession(req)).status).toBe('ok');
    expect(t.grants).toEqual(['authorization_code', 'refresh_token']);
  });

  it('replaces tokens, resets expiry and overwrites roles through the hook', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(5 * 24 * 3600_000);
    t.setRoles(['user']);
    const r = await t.sdk.resolveSession(req);
    expect(r).toEqual({ status: 'ok', user: { sub: 'u1', name: 'Ada', roles: ['user'], localUserId: 42 } });
    expect(t.seen.at(-1)?.roles).toEqual(['user']);
    const s = t.stored();
    expect(s).toMatchObject({ accessToken: 'AT2', refreshToken: 'RT2', issuedAt: Date.parse('2026-01-06T00:00:00Z') });
    expect(s.expiresAt).toBe(Date.parse('2026-01-06T00:00:00Z') + 14 * 24 * 3600_000);
  });

  it('skips the hook and keeps name and roles when the response has no ID token', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(300_000);
    t.setMode('ok-no-id');
    t.setRoles(['changed']);
    const r = await t.sdk.resolveSession(req);
    expect(r).toMatchObject({ status: 'ok', user: { roles: ['admin'] } });
    expect(t.seen).toHaveLength(1);
    expect(t.stored().accessToken).toBe('AT2');
  });

  it('shares one refresh between concurrent requests', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(300_000);
    const rs = await Promise.all([1, 2, 3, 4].map(() => t.sdk.resolveSession(req)));
    expect(rs.every(r => r.status === 'ok')).toBe(true);
    expect(t.grants.filter(g => g === 'refresh_token')).toHaveLength(1);
  });

  it('deletes the session on invalid_grant and returns anonymous with a clearing cookie', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(300_000);
    t.setMode('invalid_grant');
    const r = await t.sdk.resolveSession(req);
    expect(r.status).toBe('anonymous');
    expect(r.status === 'anonymous' && r.clearCookie).toMatch(/Max-Age=0/);
    expect(t.store.rows.size).toBe(0);
  });

  it.each<Mode>(['network', '500', 'invalid_client'])('is unavailable and keeps the session on %s', async mode => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => {});
    const t = setup();
    const req = await t.signIn();
    t.advance(300_000);
    t.setMode(mode);
    expect(await t.sdk.resolveSession(req)).toEqual({ status: 'unavailable' });
    expect(t.store.rows.size).toBe(1);
    expect(t.stored().refreshToken).toBe('RT1');
    expect(err).toHaveBeenCalledTimes(mode === 'invalid_client' ? 1 : 0);
    // recovers once Doorman is back
    t.setMode('ok');
    expect((await t.sdk.resolveSession(req)).status).toBe('ok');
  });

  it('saves the rotated tokens before a throwing hook', async () => {
    let fail = false;
    const t = setup(async () => { if (fail) throw new Error('db down'); return { id: 42 }; });
    const req = await t.signIn();
    t.advance(300_000);
    fail = true;
    await expect(t.sdk.resolveSession(req)).rejects.toThrow('db down');
    expect(t.stored()).toMatchObject({ accessToken: 'AT2', refreshToken: 'RT2' });
    // the next request retries the hook with the rotated token
    fail = false;
    t.setRoles(['user']);
    expect(await t.sdk.resolveSession(req)).toMatchObject({ status: 'ok', user: { roles: ['user'] } });
    expect(t.stored()).toMatchObject({ accessToken: 'AT3' });
  });

  it('does not refresh again when the session was already refreshed after the request read it', async () => {
    const t = setup();
    const req = await t.signIn();
    t.advance(300_000);
    const stale = t.store.rows.values().next().value!;
    const key = [...t.store.rows.keys()][0];
    expect((await t.sdk.resolveSession(req)).status).toBe('ok');
    const get = t.store.get.bind(t.store);
    let first = true;
    t.store.get = async k => (first && k === key ? ((first = false), stale) : get(k)); // a read that raced the refresh
    expect((await t.sdk.resolveSession(req)).status).toBe('ok');
    expect(t.grants.filter(g => g === 'refresh_token')).toHaveLength(1);
  });
});
