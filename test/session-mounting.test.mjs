// Providers that mount late, server-rendered sessions and refreshes overtaken by a sign-in
// (review round 4). Renders the BUILT hook against a fake backend that rotates refresh tokens.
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
    if (overrides.length) answer = overrides.shift();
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

// ------------------------------------------------------------------------------------------------
// RT4-1: at page load the runtime has no session yet, so the load check's confirmation is a
// `continuing` update "naming another user" (undefined -> ada) and bumps the generation. A
// rotating refresh sent before that answer (scheduler 1 s after boot with a nearly expired access
// token, or a 401 retry) is then dropped as superseded: the native client keeps the replaced token.
// ------------------------------------------------------------------------------------------------
for (const [label, sessionKnownFirst, loadDelay, refreshDelay] of [
  ['attack: at boot, confirmation answered before the rotating refresh', false, 250, 600],
  ['control: at boot, the rotating refresh answered first', false, 600, 50],
  ['control: session already known, same order', true, 250, 600],
]) {
  test(`RT4-1 ${label}: the client keeps the rotated refresh token`, async () => {
    storedSession();
    if (sessionKnownFirst) {
      await mount();
      await until(() => who() !== null);
      calls.length = 0;
      delays = [loadDelay, refreshDelay];
      await act(async () => {
        const v = current.a.validateToken(); // a re-check (online / readme) = same confirmation
        await new Promise((r) => setTimeout(r, 30));
        const r = client.refreshAccessToken();
        await Promise.all([v, r]);
      });
    } else {
      delays = [loadDelay, refreshDelay];
      await mount();
      await until(() => calls.length >= 1); // the load check is on the wire
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
        await client.refreshAccessToken(); // scheduled refresh / 401 retry
      });
      await until(() => who() !== null);
    }
    assert.equal(calls.length, 2);
    assert.equal(live, 'r2', 'the server rotated r1 -> r2');
    const kept = stored.get('refreshToken');
    let next;
    await act(async () => {
      next = await client.refreshAccessToken(); // the next refresh, after the grace window
    });
    assert.deepEqual(
      { kept, reuse, next, user: who() },
      { kept: 'r2', reuse: 0, next: true, user: 'https://id.test/ada' },
      'the rotated token was dropped; the next refresh presents a replaced token (reuse) and signs out'
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-2: a provider that mounts later re-applies the server-rendered `linkedAuth` of the page as a
// `continuing` update, after another user signed in without a reload: the whole runtime switches
// back to the page's user and its tokens.
// ------------------------------------------------------------------------------------------------
for (const [label, withLinkedAuth] of [
  ['attack: the page carried linkedAuth', true],
  ['control: the page carried only auth', false],
]) {
  test(`RT4-2 ${label}: a later provider keeps the user who signed in since`, async () => {
    webStorage();
    const adaToken = token('ada');
    const ctx = {
      requestObject: {
        auth: auth('ada'),
        ...(withLinkedAuth ? { linkedAuth: { accessToken: adaToken, refreshToken: 'r-ssr' } } : {}),
      },
    };
    await mount('a', 'root', ctx);
    assert.equal(who('a'), 'https://id.test/ada');
    // ada's session ends without a reload (a refused refresh), and bob signs in
    overrides = [{ error: 'Invalid refresh token' }];
    await act(async () => { await client.refreshAccessToken(); });
    assert.equal(who('a'), null);
    await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
    assert.equal(who('a'), 'https://id.test/bob');
    await mount('b', 'root2', ctx); // e.g. a lazily mounted subtree with its own ProvideAuth
    await sleep(100);
    assert.deepEqual(
      { a: who('a'), b: who('b'), header: subOf(`Bearer ${client.getCurrentAccessToken()}`) },
      { a: 'https://id.test/bob', b: 'https://id.test/bob', header: 'bob' },
      "the later provider re-applied the page's stale linkedAuth"
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-3: a provider that mounts after the session ENDED shows the server-rendered user (no
// tokens): "applies the current one on mount" applies nothing when the current one is "signed out".
// ------------------------------------------------------------------------------------------------
for (const [label, refuse] of [
  ['attack: the session was refused before the second provider mounted', true],
  ['control: the session is still on', false],
]) {
  test(`RT4-3 ${label}: a later provider shows the runtime's session`, async () => {
    webStorage();
    const ctx = { requestObject: { auth: auth('ada') } };
    await mount('a', 'root', ctx);
    if (refuse) {
      overrides = [{ error: 'Invalid refresh token' }];
      await act(async () => { await client.refreshAccessToken(); });
      assert.equal(who('a'), null);
    }
    await mount('b', 'root2', ctx);
    await sleep(100);
    assert.equal(who('b'), who('a'), 'b shows a different session than a');
    if (!refuse) assert.equal(who('b'), 'https://id.test/ada');
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-4: a call made as ada gets 401, its refresh is in flight, bob signs in meanwhile: the
// superseded refresh resolves `true` ("a session exists now") and the call is resent with bob's
// token, so ada's request runs as bob.
// ------------------------------------------------------------------------------------------------
for (const [label, switchUser] of [
  ['attack: another user signs in during the refresh', true],
  ['control: no sign-in during the refresh', false],
]) {
  test(`RT4-4 ${label}: a 401 retry never runs as another user`, async () => {
    await mount();
    await until(() => current.a.validating === false);
    await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
    await sleep(20);
    // let the "fresh token" window (10 s after a refresh) not apply: no refresh happened yet
    delays = [300];
    let result;
    await act(async () => {
      const call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
      await new Promise((r) => setTimeout(r, 100)); // 401 arrived, refresh is in flight
      if (switchUser) await current.a.signinWithPassword('bob@example.test', 'pw');
      result = await call;
    });
    assert.equal(whoamiCalls[0], 'ada');
    if (switchUser) {
      assert.notEqual(result?.sub, 'bob', `ada's call was resent with bob's token: ${JSON.stringify(whoamiCalls)}`);
    } else {
      assert.equal(result?.sub, 'ada');
    }
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-5: a provider that mounts after the session is known re-runs the page-load check and shows
// `validating: true` for a signed-in user until it is answered (RequireAuth's loading screen).
// ------------------------------------------------------------------------------------------------
for (const [label, second] of [
  ['attack: a second provider mounts after the session is confirmed', true],
  ['control: the first provider only', false],
]) {
  test(`RT4-5 ${label}: no loading screen and no new check for a known session`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    const before = calls.length;
    delays = [400];
    const seen = [];
    if (second) {
      await mount('b', 'root2');
      seen.push(current.b.validating);
      await sleep(100);
      seen.push(current.b.validating);
    }
    await sleep(500);
    assert.deepEqual(
      { checks: calls.length - before, validatingSeen: seen.includes(true) },
      { checks: 0, validatingSeen: false },
      `seen=${JSON.stringify(seen)}`
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-6 (held?): StrictMode leaves one session listener per provider, none after unmount.
// ------------------------------------------------------------------------------------------------
for (const [label, strict] of [['StrictMode', true], ['control: plain', false]]) {
  test(`RT4-6 ${label}: session listeners do not leak`, async () => {
    await mount('s', 'root', {}, strict);
    assert.equal(listeners(), 1);
    await unmount('s');
    assert.equal(listeners(), 0);
  });
}

// ------------------------------------------------------------------------------------------------
// RT4-7 (held?): a confirmation that echoes the sent refresh token with a NEW expiry (sliding
// expiry) — the expiry is not stored with the echo rule.
// ------------------------------------------------------------------------------------------------
test('RT4-7 probe: echo with a new refreshTokenExpiresAt is not recorded', async () => {
  const setCalls = [];
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value, expires) => void (setCalls.push({ key, value, expires }), stored.set(key, value)),
    async (key) => void stored.delete(key)
  );
  storedSession();
  const at = new Date(Date.now() + 7 * 86400_000).toISOString();
  overrides = [{ auth: auth(), accessToken: token(), refreshToken: 'r1', refreshTokenExpiresAt: at }];
  await mount();
  await until(() => who() !== null);
  await sleep(50);
  const refreshSets = setCalls.filter((c) => c.key === 'refreshToken');
  // informative only: record what happened
  console.log('RT4-7 refresh token writes after echo with new expiry:', JSON.stringify(refreshSets));
});
