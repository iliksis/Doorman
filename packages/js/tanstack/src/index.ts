import { createMiddleware } from '@tanstack/start-client-core';
import type { createDoormanSdk, SessionUser } from '@iliksis/doorman-sdk';

type Sdk = ReturnType<typeof createDoormanSdk>;

export interface DoormanOptions {
  /** Default `/auth/login`, `/auth/callback`, `/auth/logout`. */
  routes?: { login?: string; callback?: string; logout?: string };
}

/** Pathname without a trailing slash. */
const pathOf = (r: Request) => new URL(r.url).pathname.replace(/(.)\/$/, '$1');

const paths = (o: DoormanOptions) => ({
  login: o.routes?.login ?? '/auth/login',
  callback: o.routes?.callback ?? '/auth/callback',
  logout: o.routes?.logout ?? '/auth/logout',
});

/** Serves the auth routes. Use as the GET and POST handler of a catch-all server route (`/auth/$`). */
export function doormanAuthHandler(sdk: Sdk, options: DoormanOptions = {}) {
  const p = paths(options);
  const { deniedPath } = sdk;
  return async ({ request }: { request: Request }): Promise<Response> => {
    const path = pathOf(request);
    if (path === p.login && request.method === 'GET') return sdk.login(request);
    if (path === p.callback && request.method === 'GET') {
      const result = await sdk.callback(request);
      if (result.kind === 'signed-in') return result.response;
      return result.kind === 'denied'
        ? new Response(null, { status: 303, headers: { location: deniedPath } })
        : new Response(null, { status: 400 });
    }
    if (path === p.logout) return sdk.logout(request); // core answers 405 to anything but POST
    return new Response(null, { status: 404 });
  };
}

/** Request middleware: puts `doorman` (the user, or null) into the context; 503 when Doorman is unavailable. */
export function doormanMiddleware(sdk: Sdk, options: DoormanOptions = {}) {
  const auth = new Set(Object.values(paths(options)));
  return createMiddleware({ type: 'request' }).server(async ({ request, next }) => {
    if (auth.has(pathOf(request))) return next({ context: { doorman: null as SessionUser | null } });
    const resolved = await sdk.resolveSession(request);
    if (resolved.status === 'unavailable') return new Response(null, { status: 503 });
    if (resolved.status === 'ok') return next({ context: { doorman: resolved.user as SessionUser | null } });
    const result = await next({ context: { doorman: null as SessionUser | null } });
    // Only clear a cookie the browser actually sent.
    if (request.headers.get('cookie')?.includes(resolved.clearCookie.split('=')[0] + '=')) {
      // Copy: a response from next can have immutable headers.
      const response = new Response(result.response.body, result.response);
      response.headers.append('set-cookie', resolved.clearCookie);
      return { ...result, response };
    }
    return result;
  });
}
