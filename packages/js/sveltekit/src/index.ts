import { error, type Handle } from '@sveltejs/kit';
import type { createDoormanSdk, SessionUser } from '@iliksis/doorman-sdk';

export type DoormanLocals = SessionUser | null;

declare global {
  namespace App {
    interface Locals { doorman: DoormanLocals }
  }
}

export interface DoormanHandleOptions {
  /** Default `/auth/login`, `/auth/callback`, `/auth/logout`. */
  routes?: { login?: string; callback?: string; logout?: string };
}

export function doormanHandle(sdk: ReturnType<typeof createDoormanSdk>, options: DoormanHandleOptions = {}): Handle {
  const login = options.routes?.login ?? '/auth/login';
  const callback = options.routes?.callback ?? '/auth/callback';
  const logout = options.routes?.logout ?? '/auth/logout';
  const { deniedPath } = sdk; // set on createDoormanSdk; the App renders it

  return async ({ event, resolve }) => {
    const { request } = event;
    const path = event.url.pathname;
    event.locals.doorman = null;

    if (path === login && request.method === 'GET') return sdk.login(request);
    if (path === callback && request.method === 'GET') {
      const result = await sdk.callback(request);
      if (result.kind === 'signed-in') return result.response;
      return result.kind === 'denied'
        ? new Response(null, { status: 303, headers: { location: deniedPath } })
        : new Response(null, { status: 400 });
    }
    if (path === logout) return sdk.logout(request); // core answers 405 to anything but POST

    const resolved = await sdk.resolveSession(request);
    if (resolved.status === 'unavailable') error(503);
    if (resolved.status === 'ok') {
      event.locals.doorman = resolved.user;
      return resolve(event);
    }
    const resolvedResponse = await resolve(event);
    // Only clear a cookie the browser actually sent.
    if (request.headers.get('cookie')?.includes(resolved.clearCookie.split('=')[0] + '='))
    {
      // Copy: a response from resolve can have immutable headers.
      const response = new Response(resolvedResponse.body, resolvedResponse);
      response.headers.append('set-cookie', resolved.clearCookie);
      return response;
    }
    return resolvedResponse;
  };
}
