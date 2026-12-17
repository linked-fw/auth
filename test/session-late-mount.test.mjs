// Providers that mount during a sign-out, a refusal or a sign-in (review round 6).
// Red-team round 6 (client): providers mounting with a known session on native storage.
// Harness copied from test/session-mounting.test.mjs (loads the BUILT lib).
// fake backend that rotates refresh tokens like src/utils/sessions.ts (outside the grace window).
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div><div id="root2"></div></body></html>', {
  url: 'http://localhost/',
});
globalThis.window = dom.window;
globalThis._linked = dom.window._linked = { _modules: {}, _packages: {} };
globalThis.document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

let issued = 0;
const token = (who = 'ada') => {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now, exp: now + 900, jti: ++issued })}.sig`;
};
const subOf = (authz) => {
  try {
    return JSON.parse(Buffer.from(authz.replace('Bearer ', '').split('.')[1], 'base64url')).sub;
  } catch {
    return null;
  }
};
const auth = (who = 'ada') => ({
  user: { id: `https://id.test/${who}`, givenName: who },
  userAccount: { id: `https://app.test/account/${who}` },
});
let live = 'r1';
let nextId = 1;
let reuse = 0;
let delays = [];
let overrides = [];
const calls = [];
/** whoami: answers 401 to the first call (held `whoamiDelay` ms), then the caller's sub */
let whoamiDelay = 0;
let whoamiCalls = [];
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const send = (obj, status = 200) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (req.url.endsWith('/signout')) return send(true);
    if (req.url.endsWith('/signinWithPassword')) {
      const who = body.includes('bob@') ? 'bob' : 'ada';
      live = `r-${who}`;
      return send({ auth: auth(who), accessToken: token(who), refreshToken: live });
    }
    if (req.url.includes('/whoami')) {
      const sub = subOf(req.headers.authorization || '');
      whoamiCalls.push(sub);
      if (whoamiCalls.length === 1) return void setTimeout(() => send({}, 401), whoamiDelay);
      return send({ sub });
    }
    if (!req.url.endsWith('/validateToken')) return send(null);
    const args = JSON.parse(body).args;
    const sent = args[0];
    const force = Boolean(args[1]?.forceRefresh);
    const delay = delays.length ? delays.shift() : 0;
    calls.push({ sent, force });
    let answer;
    if (globalThis.__realServer) answer = globalThis.__realServer(req, sent, force);
    else if (overrides.length) answer = overrides.shift();
    else if (!force) answer = { auth: auth(), accessToken: token(), refreshToken: sent };
    else if (sent !== live) {
      reuse++;
      answer = { error: 'Invalid refresh token' };
    } else {
      live = `r${++nextId}`;
      answer = { auth: auth(), accessToken: token(), refreshToken: live };
    }
    setTimeout(() => send(answer), delay);
  });
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
process.env.NODE_ENV = 'test';
process.env.SITE_ROOT = `http://127.0.0.1:${server.address().port}`;

const React = (await import('react')).default;
const { act } = await import('react');
const { createRoot } = await import('react-dom/client');
const { AppContext } = await import('@_linked/server-utils/components/AppContext');
const { Server } = await import('@_linked/server-utils/utils/Server');
const libDir = new URL('../lib/esm/', import.meta.url);
const { ProvideAuth, useAuth } = await import(new URL('hooks/useAuth.js', libDir));
const client = await import(new URL('utils/authClient.js', libDir));
const tokens = await import(new URL('utils/token.js', libDir));

const stored = new Map();
const nativeStorage = () =>
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => void stored.set(key, value),
    async (key) => void stored.delete(key)
  );
const webStorage = () => tokens.setAuthTokenStorageMethods(undefined, undefined, undefined);
before(nativeStorage);
after(() => {
  server.close();
  webStorage();
});

const current = {};
const roots = {};
function Probe({ name }) {
  current[name] = useAuth();
  return null;
}
async function mount(name = 'a', el = 'root', appContext = {}, strict = false) {
  roots[name] = createRoot(document.getElementById(el));
  const tree = React.createElement(
    AppContext.Provider,
    { value: appContext },
    React.createElement(ProvideAuth, null, React.createElement(Probe, { name }))
  );
  await act(async () => {
    roots[name].render(strict ? React.createElement(React.StrictMode, null, tree) : tree);
  });
}
async function unmount(name) {
  await act(async () => roots[name].unmount());
  delete roots[name];
}
afterEach(async () => {
  for (const name of Object.keys(roots)) await unmount(name);
  client.resetAuthClient();
  delays = [];
  overrides = [];
  calls.length = 0;
  stored.clear();
  live = 'r1';
  nextId = 1;
  reuse = 0;
  whoamiDelay = 0;
  whoamiCalls = [];
  nativeStorage();
});
async function until(check, timeoutMs = 10000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out');
    await act(async () => new Promise((resolve) => setTimeout(resolve, 10)));
  }
}
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
const who = (name = 'a') => current[name]?.user?.id ?? null;
const storedSession = () => stored.set('accessToken', token()).set('refreshToken', 'r1');
const listeners = () => globalThis[Symbol.for('@_linked/auth:runtimeSession')]?.listeners?.size;


const hdr = () => {
  const t = client.getCurrentAccessToken();
  return t ? subOf(`Bearer ${t}`) : null;
};
/** Native storage whose writes/removals land `d` ms later (Capacitor-like bridge latency). */
const slowStorage = (d) =>
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => { await new Promise((r) => setTimeout(r, d)); stored.set(key, value); },
    async (key) => { await new Promise((r) => setTimeout(r, d)); stored.delete(key); }
  );

// ------------------------------------------------------------------------------------------------
// RT6-2: native, ada's refresh is refused (undoSignin: removals not awaited). A provider mounting
// before the removal lands reads ada's access token from storage and puts it back as the
// Authorization header, while every provider shows signed out; no check runs to correct it.
// ------------------------------------------------------------------------------------------------
for (const [label, early] of [
  ['attack: second provider mounts while the removal is pending', true],
  ['control: second provider mounts after the removal landed', false],
]) {
  test(`RT6-2 ${label}: signed out means no Authorization header`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    slowStorage(150);
    overrides = [{ error: 'Invalid refresh token' }];
    await act(async () => { await client.refreshAccessToken(); });
    assert.equal(who('a'), null);
    assert.equal(hdr(), null);
    const before = calls.length;
    if (!early) await sleep(300);
    await mount('b', 'root2');
    await sleep(400);
    assert.deepEqual(
      { a: who('a'), b: who('b'), header: hdr(), checks: calls.length - before },
      { a: null, b: null, header: null, checks: 0 },
      "the refused user's access token is sent again while signed out"
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT6-3: native, ada signed in, then bob signs in; bob's tokens are still being written when a
// provider mounts: init reads ada's stored access token and makes it the Authorization header
// while every provider shows bob. No check follows to correct it.
// ------------------------------------------------------------------------------------------------
for (const [label, early] of [
  ['attack: provider mounts while bob\'s tokens are being stored', true],
  ['control: provider mounts after the write landed', false],
]) {
  test(`RT6-3 ${label}: the header is the shown user's`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    slowStorage(150);
    await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
    assert.equal(hdr(), 'bob');
    if (!early) await sleep(300);
    await mount('b', 'root2');
    await sleep(400);
    assert.deepEqual(
      { a: who('a'), b: who('b'), header: hdr() },
      { a: 'https://id.test/bob', b: 'https://id.test/bob', header: 'bob' },
      "calls go out with ada's token while bob is shown"
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT6-4 (held?): ENFORCE_SIGNIN while a refresh is superseded by a sign-in: no sign-out.
// RT6-5 (held?): signout whose server call fails: every provider and a later one show signed out,
// no header, no check.
// ------------------------------------------------------------------------------------------------
test('RT6-5 signout whose server call fails leaves a consistent signed-out runtime', async () => {
  storedSession();
  await mount('a', 'root');
  await until(() => who('a') !== null && current.a.validating === false);
  const origCall = Server.call;
  let res;
  Server.call = async (pkg, method, ...args) =>
    method === 'signout' ? null : origCall.call(Server, pkg, method, ...args);
  try {
    await act(async () => { res = await current.a.signout(); });
  } finally {
    Server.call = origCall;
  }
  assert.deepEqual(res, { error: 'signout failed' });
  const before = calls.length;
  await mount('b', 'root2');
  await sleep(200);
  assert.deepEqual(
    { a: who('a'), b: who('b'), header: hdr(), stored: [...stored.keys()], checks: calls.length - before },
    { a: null, b: null, header: null, stored: [], checks: 0 }
  );
});

/** Native storage with bridge latency `d` ms that keeps operations in order (one queue). */
const fifoStorage = (d) => {
  let tail = Promise.resolve();
  const q = (fn) => (tail = tail.then(() => new Promise((r) => setTimeout(r, d))).then(fn));
  tokens.setAuthTokenStorageMethods(
    (key) => q(() => stored.get(key)),
    (key, value) => q(() => void stored.set(key, value)),
    (key) => q(() => void stored.delete(key))
  );
};

// RT6-2/RT6-3 with ordered storage (Capacitor Preferences-like): do they still reproduce?
test('RT6-2f ordered storage: provider mounts right after a refused refresh', async () => {
  storedSession();
  await mount('a', 'root');
  await until(() => who('a') !== null && current.a.validating === false);
  fifoStorage(50);
  overrides = [{ error: 'Invalid refresh token' }];
  await act(async () => { await client.refreshAccessToken(); });
  await mount('b', 'root2');
  await sleep(400);
  assert.deepEqual({ a: who('a'), b: who('b'), header: hdr() }, { a: null, b: null, header: null });
});
test('RT6-3f ordered storage: provider mounts right after bob signs in', async () => {
  storedSession();
  await mount('a', 'root');
  await until(() => who('a') !== null && current.a.validating === false);
  fifoStorage(50);
  await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
  await mount('b', 'root2');
  await sleep(400);
  assert.equal(hdr(), 'bob');
});

// ------------------------------------------------------------------------------------------------
// RT6-6: ordered native storage. signout() publishes "signed out" BEFORE it reads the refresh
// token (await) and resets the client. A provider that mounts in that window (e.g. the signed-out
// layout rendered by the publish) reads ada's access token (its read is queued before the
// removal), and its setAccessToken lands AFTER signout's reset: ada's token is the Authorization
// header again while everything shows signed out. Visible when the server's signout fails (no
// reload), or for every call made before the reload completes.
// ------------------------------------------------------------------------------------------------
for (const [label, inWindow] of [
  ['attack: a provider mounts in the sign-out window', true],
  ['control: the provider mounts after sign-out finished', false],
]) {
  test(`RT6-6 ${label}: no header once signed out`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    fifoStorage(30);
    const origCall = Server.call;
    Server.call = async (pkg, method, ...args) =>
      method === 'signout' ? null : origCall.call(Server, pkg, method, ...args);
    let res;
    try {
      const p = current.a.signout();
      if (inWindow) {
        await new Promise((r) => setTimeout(r, 5)); // signout is awaiting storage
        await mount('b', 'root2'); // effects (init) run now
      }
      await act(async () => { res = await p; });
      if (!inWindow) await mount('b', 'root2');
      await sleep(300);
    } finally {
      Server.call = origCall;
    }
    assert.deepEqual(res, { error: 'signout failed' });
    assert.deepEqual(
      { a: who('a'), b: who('b'), header: hdr(), stored: [...stored.keys()] },
      { a: null, b: null, header: null, stored: [] },
      "ada's access token is the Authorization header again after sign-out"
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT6-7: continuation of RT6-6. The restored header also restored a scheduled refresh. When it
// runs, it sends no refresh token (removed) but ada's valid access token; the real backend
// (validateToken: `payload && !(forceRefresh && refreshToken)`) then CONFIRMS ada from the access
// token. The refresh started after the sign-out (same generation) and the runtime session is
// undefined, so it is a "first confirmation": ada is signed back in after signing out.
// ------------------------------------------------------------------------------------------------
for (const [label, inWindow] of [
  ['attack: provider mounted in the sign-out window', true],
  ['control: provider mounted after sign-out', false],
]) {
  test(`RT6-7 ${label}: a signed-out runtime is not signed back in by its own refresh`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    fifoStorage(30);
    const origCall = Server.call;
    Server.call = async (pkg, method, ...args) =>
      method === 'signout' ? null : origCall.call(Server, pkg, method, ...args);
    try {
      const p = current.a.signout();
      if (inWindow) {
        await new Promise((r) => setTimeout(r, 5));
        await mount('b', 'root2');
      }
      await act(async () => { await p; });
      if (!inWindow) await mount('b', 'root2');
      await sleep(300);
    } finally {
      Server.call = origCall;
    }
    // the backend's validateToken, for a forced refresh: refresh token -> rotate; none -> the
    // access token in the Authorization header decides
    globalThis.__realServer = (req, sent, force) => {
      const sub = subOf(req.headers.authorization || '');
      if (sent) return { error: 'Invalid refresh token' }; // removed on sign-out, never sent
      if (sub) return { auth: auth(sub), accessToken: req.headers.authorization.slice(7) };
      return { error: 'Invalid token' };
    };
    try {
      await act(async () => { await client.refreshAccessToken(); }); // the scheduled refresh
      await sleep(100);
    } finally {
      delete globalThis.__realServer;
    }
    assert.deepEqual(
      { a: who('a'), b: who('b'), header: hdr() },
      { a: null, b: null, header: null },
      'signed back in as ada after signing out'
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT6-8: a provider mounting with the runtime session known starts from the PAGE's server-rendered
// auth (useState(defaultAuth), validating false) and only switches to the runtime's session in its
// effect. React runs the children's effects before the provider's, so a child renders AND runs its
// effects as the page's user, after that user signed out (or another signed in).
// ------------------------------------------------------------------------------------------------
const seenBy = { render: [], effect: [] };
function Child() {
  const a = useAuth();
  const id = a.user?.id ?? null;
  seenBy.render.push(id);
  React.useEffect(() => { seenBy.effect.push(id); }, [id]);
  return null;
}
async function mountChild(el, appContext) {
  roots.c = createRoot(document.getElementById(el));
  await act(async () => {
    roots.c.render(
      React.createElement(AppContext.Provider, { value: appContext },
        React.createElement(ProvideAuth, null, React.createElement(Child)))
    );
  });
}
for (const [label, mode] of [
  ['attack: the page user was refused before the provider mounted', 'refused'],
  ['attack: another user signed in before the provider mounted', 'bob'],
  ['control: the page user is still signed in', 'same'],
]) {
  test(`RT6-8 ${label}: children never render or run effects as a user the runtime no longer has`, async () => {
    webStorage();
    const ctx = { requestObject: { auth: auth('ada') } };
    await mount('a', 'root', ctx);
    if (mode === 'refused') {
      overrides = [{ error: 'Invalid refresh token' }];
      await act(async () => { await client.refreshAccessToken(); });
    } else if (mode === 'bob') {
      await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
    }
    const now = who('a');
    seenBy.render.length = 0; seenBy.effect.length = 0;
    await mountChild('root2', ctx);
    await sleep(50);
    assert.deepEqual(
      { renders: [...new Set(seenBy.render)], effects: [...new Set(seenBy.effect)] },
      { renders: [now], effects: [now] },
      `runtime user ${now}; child saw ${JSON.stringify(seenBy)}`
    );
  });
}

// RT6-9 (held?): a provider mounting while the first check is still in flight (session unknown)
// runs a second check; both settle on the same user, nothing is lost, validating ends in both.
for (const [label, during] of [['probe: second provider mounts during the first check', true], ['control: after it', false]]) {
  test(`RT6-9 ${label}`, async () => {
    storedSession();
    delays = [300, 0];
    await mount('a', 'root');
    if (!during) await until(() => who('a') !== null);
    else await sleep(50);
    await mount('b', 'root2');
    await until(() => who('a') !== null && who('b') !== null && !current.a.validating && !current.b.validating);
    await sleep(400);
    console.log(`RT6-9 ${label}: checks=${calls.length}`);
    assert.deepEqual({ a: who('a'), b: who('b'), header: hdr(), refresh: stored.get('refreshToken') },
      { a: 'https://id.test/ada', b: 'https://id.test/ada', header: 'ada', refresh: 'r1' });
  });
}
