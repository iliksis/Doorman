import { createMiddleware } from '@tanstack/start-client-core';
import type { createDoormanSdk, SessionUser } from '@iliksis/doorman-sdk';

type Sdk = ReturnType<typeof createDoormanSdk>;

/** Serves the auth routes (paths from the sdk config). Use as the GET and POST handler of a catch-all server route (`/auth/$`). */
export function doormanAuthHandler(sdk: Sdk) {
  return async ({ request }: { request: Request }): Promise<Response> =>
    (await sdk.handle(request)) ?? new Response(null, { status: 404 });
}

/** Request middleware: puts `doorman` (the user, or null) into the context; 503 when Doorman is unavailable. */
export function doormanMiddleware(sdk: Sdk) {
  return createMiddleware({ type: 'request' }).server(async ({ request, next }) => {
    if (sdk.isAuthRoute(request)) return next({ context: { doorman: null as SessionUser | null } });
    const resolved = await sdk.resolveSession(request);
    if (resolved.status === 'unavailable') return new Response(null, { status: 503 });
    if (resolved.status === 'ok') return next({ context: { doorman: resolved.user as SessionUser | null } });
    const result = await next({ context: { doorman: null as SessionUser | null } });
    if (!resolved.clearCookie) return result;
    // Copy: a response from next can have immutable headers.
    const response = new Response(result.response.body, result.response);
    response.headers.append('set-cookie', resolved.clearCookie);
    return { ...result, response };
  });
}
