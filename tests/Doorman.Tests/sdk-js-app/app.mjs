// Test App for SdkEndToEndTests: the JS core SDK behind node:http. The xUnit driver configures it, sets its clock and reads its store.
// Needs `npm ci && npm run build` in packages/js. Prints "listening <port>" once it accepts requests.
import { createServer } from 'node:http';
import { createDoormanSdk, MemoryStore } from '../../../packages/js/core/dist/index.js';

let sdk;
let store;
let now = Date.now();

const json = (body, status = 200) => Response.json(body, { status });

async function route(request) {
  const { pathname } = new URL(request.url);
  if (pathname === '/__test/config') {
    store = new MemoryStore();
    sdk = createDoormanSdk({
      ...(await request.json()), store, secureCookies: false, now: () => new Date(now),
      onUser: async u => ({ id: u.sub }),
    });
    return new Response(null, { status: 204 });
  }
  if (pathname === '/__test/now') {
    now = (await request.json()).ms;
    return new Response(null, { status: 204 });
  }
  if (pathname === '/__test/store') return json({ count: store.rows.size });

  const auth = await sdk.handle(request);
  if (auth) return auth;
  if (pathname !== '/auth/user') return new Response(null, { status: 404 });
  const resolved = await sdk.resolveSession(request);
  if (resolved.status === 'ok') return json({ sub: resolved.user.sub, name: resolved.user.name, roles: resolved.user.roles });
  if (resolved.status === 'unavailable') return new Response(null, { status: 503 });
  const anonymous = new Response(null, { status: 401 });
  if (resolved.clearCookie) anonymous.headers.append('set-cookie', resolved.clearCookie);
  return anonymous;
}

const server = createServer(async (req, res) => {
  try {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) for (const x of [v].flat()) headers.append(k, x);
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const request = new Request(`http://${req.headers.host}${req.url}`, {
      method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined,
    });
    const response = await route(request);
    for (const [k, v] of response.headers) if (k !== 'set-cookie') res.setHeader(k, v);
    const cookies = response.headers.getSetCookie();
    if (cookies.length) res.setHeader('set-cookie', cookies);
    res.writeHead(response.status);
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch (e) {
    console.error(e);
    res.writeHead(500).end();
  }
});
server.listen(0, '127.0.0.1', () => console.log(`listening ${server.address().port}`));
