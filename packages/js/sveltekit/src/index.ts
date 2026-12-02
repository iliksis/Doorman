import { error, type Handle } from '@sveltejs/kit';
import type { createDoormanSdk, SessionUser } from '@iliksis/doorman-sdk';

export type DoormanLocals = SessionUser | null;

declare global {
  namespace App {
    interface Locals { doorman: DoormanLocals }
  }
}

/** Serves the auth routes (paths from the sdk config) and sets `event.locals.doorman` on every other request. */
export function doormanHandle(sdk: ReturnType<typeof createDoormanSdk>): Handle {
  return async ({ event, resolve }) => {
    event.locals.doorman = null;
    const auth = await sdk.handle(event.request);
    if (auth) return auth;

    const resolved = await sdk.resolveSession(event.request);
    if (resolved.status === 'unavailable') error(503);
    if (resolved.status === 'ok') {
      event.locals.doorman = resolved.user;
      return resolve(event);
    }
    const response = await resolve(event);
    if (!resolved.clearCookie) return response;
    // Copy: a response from resolve can have immutable headers.
    const copy = new Response(response.body, response);
    copy.headers.append('set-cookie', resolved.clearCookie);
    return copy;
  };
}
