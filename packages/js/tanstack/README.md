# @iliksis/doorman-sdk-tanstack-start

TanStack Start adapter for the Doorman SDK. API names confirmed against `@tanstack/start-client-core` 1.170 (re-exported by `@tanstack/react-start` and the Solid package; not tested in a running Start app):

- `createMiddleware({ type: 'request' }).server(...)` for the request middleware.
- `createFileRoute(...)({ server: { handlers: { GET, POST } } })` for the catch-all server route.

```ts
// src/doorman.ts
export const sdk = createDoormanSdk({ /* ... */ });

// src/routes/auth/$.ts
const handler = doormanAuthHandler(sdk);               // paths from the sdk's `routes`, default /auth/login, /callback, /logout
export const Route = createFileRoute('/auth/$')({ server: { handlers: { GET: handler, POST: handler } } });

// src/start.ts
export const startInstance = createStart(() => ({ requestMiddleware: [doormanMiddleware(sdk)] }));
```

Server routes and loaders then read `context.doorman`: the user (`sub`, `name`, `roles`, `localUserId`) or `null`.
The middleware answers 503 when Doorman is unavailable. To change the paths, pass `routes: { login, callback, logout }` to `createDoormanSdk`.
On the auth paths the middleware skips session resolution, so `context.doorman` is `null` there.
