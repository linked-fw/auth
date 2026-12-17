// Refresh-token rotation across checks, refreshes and several providers (review round 3).
// The fake backend rotates like utils/sessions: a replaced token sent again is reuse.
// Renders the BUILT hook (lib/esm) in jsdom against a fake backend that ROTATES refresh tokens
// the way src/utils/sessions.ts does: a forced refresh replaces the presented token; presenting a
// replaced token again (outside the grace window, simulated) is reuse and is refused.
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
const token = () => {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ iat: now, exp: now + 900, jti: ++issued })}.sig`;
};
const auth = (who = 'ada') => ({
  user: { id: `https://id.test/${who}`, givenName: who },
  userAccount: { id: `https://app.test/account/${who}` },
});
// rotating store
let live = 'r1';
let nextId = 1;
let reuse = 0;
/** delays (ms) for the next validateToken calls, in order of arrival */
let delays = [];
/** literal answers for the next validateToken calls */
let overrides = [];
const calls = [];
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const send = (obj) =>
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (req.url.endsWith('/signout')) return send(true);
    if (!req.url.endsWith('/validateToken')) return send(null);
    const args = JSON.parse(body).args;
    const sent = args[0];
    const force = Boolean(args[1]?.forceRefresh);
    const delay = delays.length ? delays.shift() : 0;
    calls.push({ sent, force });
    let answer;
    if (overrides.length && force) {
      // (one-off answers are for refreshes only: a stray check must not take them)
      answer = overrides.shift();
    } else if (!force) {
      // valid access token: confirm and echo the presented refresh token (body transport)
      answer = { auth: auth(), accessToken: token(), refreshToken: sent };
    } else if (sent !== live) {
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
before(nativeStorage);
after(() => {
  server.close();
  tokens.setAuthTokenStorageMethods(undefined, undefined, undefined);
});

const current = {};
const roots = {};
function Probe({ name }) {
  current[name] = useAuth();
  return null;
}
async function mount(name = 'a', el = 'root') {
  roots[name] = createRoot(document.getElementById(el));
  await act(async () => {
    roots[name].render(
      React.createElement(
        AppContext.Provider,
        { value: {} },
        React.createElement(ProvideAuth, null, React.createElement(Probe, { name }))
      )
    );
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
  nativeStorage();
});
async function until(check, timeoutMs = 10000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out');
    await act(async () => new Promise((resolve) => setTimeout(resolve, 25)));
  }
}
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
const who = (name = 'a') => current[name]?.user?.id ?? null;
const storedSession = () => stored.set('accessToken', token()).set('refreshToken', 'r1');

// ------------------------------------------------------------------------------------------------
// RT3-1: a rotating refresh whose answer arrives after a non-rotating confirmation (validateToken,
// the load check, an online re-check) is dropped as "superseded". On native the client then keeps
// the REPLACED refresh token; the next refresh presents it and the server reads it as reuse.
// ------------------------------------------------------------------------------------------------
for (const [label, refreshDelay, confirmDelay] of [
  ['attack: confirmation answered first', 300, 30],
  ['control: refresh answered first', 30, 300],
]) {
  test(`RT3-1 ${label}: the rotated refresh token is what the client keeps`, async () => {
    storedSession();
    await mount();
    await until(() => who() !== null); // load check confirmed (echo r1)
    calls.length = 0;
    delays = [refreshDelay, confirmDelay];
    let refreshResult;
    let confirmResult;
    await act(async () => {
      const r = client.refreshAccessToken(); // scheduled refresh / focus / 401 retry
      await new Promise((res) => setTimeout(res, 10)); // the refresh request is sent first
      const v = current.a.validateToken(); // readme pattern, an online re-check, ...
      [refreshResult, confirmResult] = await Promise.all([r, v]);
    });
    assert.equal(calls.length, 2);
    assert.equal(live, 'r2', 'the server rotated r1 -> r2');
    const kept = stored.get('refreshToken');
    // the next refresh (e.g. the scheduled one, after the 30 s grace window)
    let next;
    await act(async () => {
      next = await client.refreshAccessToken();
    });
    assert.deepEqual(
      { kept, reuse, next, user: who() },
      { kept: 'r2', reuse: 0, next: true, user: 'https://id.test/ada' },
      'the client keeps the rotated token, so the next refresh is not reuse and keeps the user'
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT3-2: two providers both run the page-load check. Whichever is answered first bumps the
// runtime-wide generation; the other one's confirmation is dropped and that provider ends
// `validating: false` with no user, although the runtime holds a valid session.
// ------------------------------------------------------------------------------------------------
for (const [label, two] of [
  ['attack: two providers', true],
  ['control: one provider', false],
]) {
  test(`RT3-2 ${label}: every mounted provider shows the confirmed session after the load check`, async () => {
    storedSession();
    delays = [200, 20]; // provider a's check slower than b's
    await act(async () => {
      roots.a = createRoot(document.getElementById('root'));
      roots.a.render(
        React.createElement(AppContext.Provider, { value: {} },
          React.createElement(ProvideAuth, null, React.createElement(Probe, { name: 'a' })))
      );
      if (two) {
        roots.b = createRoot(document.getElementById('root2'));
        roots.b.render(
          React.createElement(AppContext.Provider, { value: {} },
            React.createElement(ProvideAuth, null, React.createElement(Probe, { name: 'b' })))
        );
      }
    });
    await until(() => current.a.validating === false && (!two || current.b.validating === false));
    await sleep(400);
    if (two) assert.equal(who('b'), 'https://id.test/ada', 'b confirmed');
    assert.equal(who('a'), 'https://id.test/ada', 'a must not show signed out with a valid session');
  });
}

// ------------------------------------------------------------------------------------------------
// RT3-3: the provider whose handler is on top of the refresh stack unmounts while its refresh is
// in flight. Another provider is still mounted and owns the runtime's tokens, but the rotated
// answer is dropped (`mounted` false), so storage keeps the replaced refresh token.
// ------------------------------------------------------------------------------------------------
for (const [label, unmountMidFlight] of [
  ['attack: top provider unmounts mid-refresh', true],
  ['control: no unmount', false],
]) {
  test(`RT3-3 ${label}: the remaining provider keeps a usable refresh token`, async () => {
    storedSession();
    await mount('a', 'root');
    await until(() => who('a') !== null);
    await mount('b', 'root2');
    await until(() => who('b') !== null);
    calls.length = 0;
    delays = [300];
    await act(async () => {
      const r = client.refreshAccessToken(); // runs b's handler (top of stack)
      await new Promise((res) => setTimeout(res, 50));
      if (unmountMidFlight) roots.b.unmount();
      await r;
    });
    if (unmountMidFlight) delete roots.b;
    assert.equal(live, 'r2');
    const kept = stored.get('refreshToken');
    let next;
    await act(async () => {
      next = await client.refreshAccessToken(); // a's handler now
    });
    assert.deepEqual(
      { kept, reuse, next, user: who('a') },
      { kept: 'r2', reuse: 0, next: true, user: 'https://id.test/ada' },
      'the remaining provider keeps the rotated token and its session'
    );
  });
}

// ------------------------------------------------------------------------------------------------
// RT3-4 (held?): StrictMode double effects leave exactly one entry on each handler stack, and the
// top refresh handler and the top ENFORCE handler belong to the same provider.
// ------------------------------------------------------------------------------------------------
const clientState = () => globalThis[Symbol.for('@_linked/auth:authClient')];
const enforceState = () => globalThis[Symbol.for('@_linked/auth:enforceSignedIn')];
for (const [label, strict] of [
  ['StrictMode', true],
  ['control: plain mount', false],
]) {
  test(`RT3-4 ${label}: one entry per provider on both stacks, none after unmount`, async () => {
    roots.s = createRoot(document.getElementById('root'));
    const tree = React.createElement(AppContext.Provider, { value: {} },
      React.createElement(ProvideAuth, null, React.createElement(Probe, { name: 's' })));
    await act(async () => {
      roots.s.render(strict ? React.createElement(React.StrictMode, null, tree) : tree);
    });
    assert.equal(clientState().refreshHandlers.length, 1);
    assert.equal(clientState().refreshHandler, clientState().refreshHandlers[0]);
    assert.equal(enforceState().handlers.length, 1);
    await unmount('s');
    assert.equal(clientState().refreshHandlers.length, 0);
    assert.equal(clientState().refreshHandler, undefined);
    assert.equal(enforceState().handlers.length, 0);
  });
}

// ------------------------------------------------------------------------------------------------
// RT3-5: the contract lists `{}` (neither auth nor error) as "no answer". The page-load check
// keeps the session on it; a refresh (scheduler, focus, 401, ENFORCE_SIGNIN) signs out on it.
// ------------------------------------------------------------------------------------------------
for (const [label, answer] of [
  ['attack: {}', {}],
  ['control: null (no answer)', null],
]) {
  test(`RT3-5 ${label} to a refresh keeps the session`, async () => {
    storedSession();
    await mount();
    await until(() => who() !== null);
    overrides = [answer];
    let ok;
    await act(async () => {
      ok = await client.refreshAccessToken();
    });
    assert.equal(ok, false);
    assert.deepEqual(
      { user: who(), refreshToken: stored.get('refreshToken') ?? null },
      { user: 'https://id.test/ada', refreshToken: 'r1' },
      'an answer that says nothing about the session keeps it'
    );
  });
}
