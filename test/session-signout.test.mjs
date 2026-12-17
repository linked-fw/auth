// A sign-out is a stop: nothing under way may sign the user back in (review round 7).
// Red-team round 7 (client, 4ead913). Harness from test/session-late-mount.test.mjs, with a
// fake backend whose 'user' methods answer 401 without a valid Authorization header (as the real
// server does for `'user'` callables) and whose signout revokes the session of the refresh token
// it is given. LIBDIR=<abs path to lib/esm/> selects the build under test.
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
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
const calls = [];
const log = [];
let whoamiMode = '401';
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const send = (obj, status = 200) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    const args = body ? JSON.parse(body).args ?? [] : [];
    if (req.url.endsWith('/signout')) {
      const sent = args[0];
      log.push({ signout: sent, authz: subOf(req.headers.authorization || '') });
      if (sent && sent === live) { live = 'revoked'; return send(true); }
      return send(Boolean(subOf(req.headers.authorization || '')));
    }
    if (req.url.includes('/whoami')) {
      const sub = subOf(req.headers.authorization || '');
      log.push({ whoami: sub });
      if (sub) return send({ sub });
      return whoamiMode === '401' ? send({}, 401) : send({ __action: 'ENFORCE_SIGNIN', args: [] });
    }
    if (!req.url.endsWith('/validateToken')) return send(null);
    const sent = args[0];
    const force = Boolean(args[1]?.forceRefresh);
    calls.push({ sent, force });
    let answer;
    if (!force) answer = sent === live ? { auth: auth(), accessToken: token(), refreshToken: sent } : { error: 'Invalid refresh token' };
    else if (sent !== live) answer = { error: 'Invalid refresh token' };
    else {
      live = `r${++nextId}`;
      answer = { auth: auth(), accessToken: token(), refreshToken: live };
    }
    send(answer);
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
console.log('lib under test:', libDir.href);

const stored = new Map();
const fifoStorage = (d) => {
  let tail = Promise.resolve();
  const q = (fn) => (tail = tail.then(() => new Promise((r) => setTimeout(r, d))).then(fn));
  tokens.setAuthTokenStorageMethods(
    (key) => q(() => stored.get(key)),
    (key, value) => q(() => void stored.set(key, value)),
    (key) => q(() => void stored.delete(key))
  );
};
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
async function mount(name = 'a', el = 'root', appContext = {}) {
  roots[name] = createRoot(document.getElementById(el));
  await act(async () => {
    roots[name].render(
      React.createElement(AppContext.Provider, { value: appContext },
        React.createElement(ProvideAuth, null, React.createElement(Probe, { name })))
    );
  });
}
afterEach(async () => {
  for (const name of Object.keys(roots)) { await act(async () => roots[name].unmount()); delete roots[name]; }
  client.resetAuthClient();
  calls.length = 0; log.length = 0;
  stored.clear();
  live = 'r1'; nextId = 1; whoamiMode = '401';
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
const hdr = () => {
  const t = client.getCurrentAccessToken();
  return t ? subOf(`Bearer ${t}`) : null;
};

// ------------------------------------------------------------------------------------------------
// RT7-1: native, ordered storage. signout() now drops the Authorization header BEFORE it awaits
// the stored refresh token. An app call made in that window (e.g. a screen reacting to the
// sign-out, or a request already queued) goes out with no header; the server's 'user' method
// answers 401 (or ENFORCE_SIGNIN); the 401 hook refreshes (lastRefreshAtMs was reset to 0); the
// refresh's storage read is queued BEFORE signout's removals, reads the live refresh token, the
// server rotates it, and the refresh -- which started after signout's generation bump -- is taken
// as the current session: the user is signed back in, and signout revokes nothing (it sends the
// rotated-out token).
// ------------------------------------------------------------------------------------------------
for (const mode of ['401', 'enforce']) {
  for (const [label, inWindow] of [
    ['attack: an app call goes out while signout awaits storage', true],
    ['control: the same call after signout finished', false],
  ]) {
    test(`RT7-1 [${mode}] ${label}: signed out stays signed out`, async () => {
      whoamiMode = mode;
      stored.set('accessToken', token()).set('refreshToken', 'r1');
      await mount('a', 'root');
      await until(() => who('a') !== null && current.a.validating === false);
      fifoStorage(30);
      let res;
      const p = current.a.signout();
      let call;
      if (inWindow) call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
      await act(async () => { res = await p; });
      if (!inWindow) call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
      await act(async () => { await call; });
      await sleep(400);
      const outcome = {
        a: who('a'),
        header: hdr(),
        stored: [...stored.keys()].sort(),
        serverSessionLive: live !== 'revoked',
      };
      console.log(`RT7-1 [${mode}] ${label}:`, JSON.stringify({ res, outcome, log, calls }));
      assert.deepEqual(
        outcome,
        { a: null, header: null, stored: [], serverSessionLive: false },
        'the sign-out is undone by a refresh that started after it'
      );
    });
  }
}

// RT7-1u: the same with unordered native storage (reads immediate, writes/removals land 150 ms
// later): the call goes out 10 ms into signout, after both versions dropped the header.
const slowStorage = (d) =>
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => { await new Promise((r) => setTimeout(r, d)); stored.set(key, value); },
    async (key) => { await new Promise((r) => setTimeout(r, d)); stored.delete(key); }
  );
for (const [label, inWindow] of [
  ['attack: an app call 10 ms into signout (removals pending)', true],
  ['control: the same call after signout finished', false],
]) {
  test(`RT7-1u ${label}: signed out stays signed out`, async () => {
    stored.set('accessToken', token()).set('refreshToken', 'r1');
    await mount('a', 'root');
    await until(() => who('a') !== null && current.a.validating === false);
    slowStorage(150);
    const p = current.a.signout();
    let call;
    if (inWindow) {
      await new Promise((r) => setTimeout(r, 10));
      call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
    }
    await act(async () => { await p; });
    if (!inWindow) call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
    await act(async () => { await call; });
    await sleep(400);
    const outcome = { a: who('a'), header: hdr(), stored: [...stored.keys()].sort() };
    console.log(`RT7-1u ${label}:`, JSON.stringify({ outcome, log, calls }));
    assert.deepEqual(outcome, { a: null, header: null, stored: [] });
  });
}

// RT7-3 (held?): native StrictMode mount: the first effect run is stopped before its storage read
// resolves; the second run must still set the header, and the first must not set it after cleanup.
for (const [label, strict] of [['probe: StrictMode double effect', true], ['control: plain mount', false]]) {
  test(`RT7-3 ${label}: the stored token becomes the header once, the user is shown`, async () => {
    stored.set('accessToken', token()).set('refreshToken', 'r1');
    fifoStorage(20);
    const seen = [];
    const orig = client.setAccessToken;
    roots.a = createRoot(document.getElementById('root'));
    const tree = React.createElement(AppContext.Provider, { value: {} },
      React.createElement(ProvideAuth, null, React.createElement(Probe, { name: 'a' })));
    await act(async () => { roots.a.render(strict ? React.createElement(React.StrictMode, null, tree) : tree); });
    await until(() => who('a') !== null && current.a.validating === false);
    await sleep(200);
    const r = await Server.call('@_linked/auth-test', 'whoami');
    console.log(`RT7-3 ${label}:`, JSON.stringify({ calls, log, r }));
    assert.deepEqual({ a: who('a'), header: hdr(), whoami: r?.sub, refresh: stored.get('refreshToken') },
      { a: 'https://id.test/ada', header: 'ada', whoami: 'ada', refresh: 'r1' });
  });
}
