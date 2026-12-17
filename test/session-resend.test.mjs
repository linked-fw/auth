// A call goes out, or out again, only for the user it was made for (review round 10).
// (Probes of review round 10, kept as regression tests.)
import { test, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', { url: 'http://localhost/' });
globalThis.window = dom.window;
globalThis._linked = dom.window._linked = { _modules: {}, _packages: {} };
globalThis.document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
let jti = 0;
const token = (who = 'ada', extra = {}) => {
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now, exp: now + 900, jti: ++jti, ...extra })}.sig`;
};
const subOf = (authz) => {
  try { return JSON.parse(Buffer.from(String(authz).replace(/^Bearer /i, '').split('.')[1], 'base64url')).sub; } catch { return null; }
};
const auth = (who = 'ada') => ({ user: { id: `https://id.test/${who}`, givenName: who }, userAccount: { id: `https://app.test/account/${who}` } });
let serverUser = 'ada';
let whoamiFirst401 = true;
let whoamiCalls = [];
const calls = [];
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const method = req.url.split('/').pop();
    calls.push(method);
    const send = (obj, status = 200) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (method === 'whoami') {
      const sub = subOf(req.headers.authorization || '');
      whoamiCalls.push(sub);
      if (whoamiFirst401 && whoamiCalls.length === 1) return send({}, 401);
      return send({ sub });
    }
    if (method === 'validateToken') {
      return send(serverUser ? { auth: auth(serverUser), accessToken: token(serverUser), refreshToken: '' } : { error: 'Invalid refresh token' });
    }
    if (method === 'signinWithPassword') {
      const who = body.includes('bob@') ? 'bob' : 'ada';
      serverUser = who;
      return send({ auth: auth(who), accessToken: token(who), refreshToken: 'r' });
    }
    send(null);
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
console.log('lib under test:', libDir.href);
after(() => server.close());

const current = {};
const roots = {};
function Probe({ name }) { current[name] = useAuth(); return null; }
async function mount(name, el, ctx) {
  roots[name] = createRoot(document.getElementById(el));
  await act(async () => {
    roots[name].render(React.createElement(AppContext.Provider, { value: ctx }, React.createElement(ProvideAuth, null, React.createElement(Probe, { name }))));
  });
}
// server-utils 2.1+ asks the auth handler before a request goes out with changed headers
const proxyCanRefuse = typeof (await import('@_linked/server-utils/utils/LincdServerProxy')).LincdServerProxy.prototype.headersAllowed === 'function';
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
afterEach(async () => {
  for (const name of Object.keys(roots)) { await act(async () => roots[name].unmount()); delete roots[name]; }
  client.resetAuthClient();
  calls.length = 0; serverUser = 'ada'; whoamiFirst401 = true; whoamiCalls = [];
});
const who = (name) => current[name]?.user?.id ?? null;

// RT10-1 (hook path, installed server-utils): ada's call gets a 401; the refresh it triggers
// returns ANOTHER user (the shared refresh cookie now belongs to bob: another tab signed in as
// bob). onUnauthorized resolves true -> the proxy resends ada's call as bob.
for (const [label, refreshUser] of [['attack: refresh returns bob', 'bob'], ['control: refresh returns ada', 'ada']]) {
  test(`RT10-1 hook path ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    // let the FRESH_TOKEN_WINDOW (10 s after a refresh) not apply: no refresh happened yet
    serverUser = refreshUser; // another tab swapped the refresh cookie (or not)
    let result;
    await act(async () => { result = await Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ refused: String(e.message) })); });
    console.log(`RT10-1 ${label}:`, JSON.stringify({ whoamiCalls, result, shown: who('a') }));
    assert.equal(whoamiCalls[0], 'ada');
    if (refreshUser === 'ada') assert.equal(result?.sub, 'ada');
    else assert.ok(!whoamiCalls.slice(1).some((s) => s && s !== 'ada'), `ada's call was resent as ${JSON.stringify(whoamiCalls)}`);
  });
}

// RT10-1f: the same through withAuthRetry (fallback path).
for (const [label, refreshUser] of [['attack: refresh returns bob', 'bob'], ['control: refresh returns ada', 'ada']]) {
  test(`RT10-1f withAuthRetry ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    serverUser = refreshUser;
    const sent = [];
    const fetchFn = async (url, init) => { sent.push(subOf(init.headers.Authorization || '')); return { status: sent.length === 1 ? 401 : 200 }; };
    await act(async () => {
      await client.withAuthRetry(fetchFn)('/call/app/x', { headers: { Authorization: `Bearer ${client.getCurrentAccessToken()}` } });
    });
    console.log(`RT10-1f ${label}:`, JSON.stringify(sent));
    assert.equal(sent[0], 'ada');
    if (refreshUser === 'ada') assert.deepEqual(sent, ['ada', 'ada']);
    else assert.ok(!sent.slice(1).some((s) => s !== 'ada'), `retried as ${JSON.stringify(sent)}`);
  });
}

// RT10-2 (fallback path, unit level): a call sent with no Authorization header (web after a
// server-rendered load: the httpOnly cookie authenticates) gets a 401 after another call's
// same-user refresh set client.accessToken. dd5f392 retried with the new token; f687a19's
// sameSubject(undefined, token) is false -> the 401 goes to the caller.
// Control: the same call sent WITH ada's header -> retried (sameSubject true).
for (const [label, withHeader] of [['attack: cookie-authenticated call (no header)', false], ['control: call with ada\'s header', true]]) {
  test(`RT10-2 ${label}`, async () => {
    let first = true;
    if (withHeader) client.setAccessToken(token('ada'));
    const init = { headers: withHeader ? { Authorization: `Bearer ${client.getCurrentAccessToken()}` } : {} };
    const sent = [];
    const fetchFn = async (url, i) => {
      sent.push(i.headers.Authorization ? subOf(i.headers.Authorization) : 'cookie');
      if (first) { first = false; client.setAccessToken(token('ada')); return { status: 401 }; } // concurrent same-user refresh
      return { status: 200 };
    };
    const res = await client.withAuthRetry(fetchFn)('/call/app/x', init);
    console.log(`RT10-2 ${label}:`, JSON.stringify({ sent, status: res.status }));
    assert.equal(res.status, 200, `same-user call not retried: ${JSON.stringify(sent)}`);
  });
}

// RT10-3 (fallback, unit): header variants of the same user after a same-user refresh.
for (const [label, mk] of [
  ['opaque (non-JWT) tokens', () => 'opaque-' + (++jti)],
  ['lower-case "bearer"', null],
  ['Headers object', null],
  ['control: plain JWT', () => token('ada')],
]) {
  test(`RT10-3 ${label}`, async () => {
    const t0 = mk ? mk() : token('ada');
    client.setAccessToken(t0);
    let init;
    if (label.startsWith('lower')) init = { headers: { Authorization: `bearer ${t0}` } };
    else if (label.startsWith('Headers')) init = { headers: new Headers({ Authorization: `Bearer ${t0}` }) };
    else init = { headers: { Authorization: `Bearer ${t0}` } };
    let first = true;
    const sent = [];
    const fetchFn = async (url, i) => {
      sent.push(i.headers instanceof Headers ? i.headers.get('Authorization') : i.headers.Authorization);
      if (first) { first = false; client.setAccessToken(mk ? mk() : token('ada')); return { status: 401 }; }
      return { status: 200 };
    };
    const res = await client.withAuthRetry(fetchFn)('/call/app/x', init);
    console.log(`RT10-3 ${label}:`, JSON.stringify({ n: sent.length, status: res.status }));
    assert.equal(res.status, 200);
  });
}

// RT10-4: a sign-in in flight when the app calls resetAuthClient(): applies (explicit sign-in).
// Control: no reset. Both must end consistent (user shown == header user).
for (const [label, reset] of [['reset during sign-in', true], ['control: no reset', false]]) {
  test(`RT10-4 ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => {
      const p = current.a.signinWithPassword('ada@x', 'pw');
      if (reset) client.resetAuthClient();
      await p;
    });
    await sleep(20);
    const out = { shown: who('a'), header: subOf('Bearer ' + (client.getCurrentAccessToken() || '')), validating: current.a.validating };
    console.log(`RT10-4 ${label}:`, JSON.stringify(out));
    assert.equal(out.shown ? out.shown.split('/').pop() : null, out.header);
    assert.equal(out.validating, false);
  });
}

// RT10-5: inFlight guard — a handler that throws synchronously, and reset during a refresh then a
// new refresh: callers after the reset share the new refresh; a third call after the old one
// settles still shares it. Control: a single refresh shared by two callers.
test('RT10-5 sync-throwing handler: resolves false, inFlight cleared', async () => {
  const un = client.setRefreshHandler(() => { throw new Error('boom'); });
  const r = await client.refreshAccessToken();
  const r2 = await client.refreshAccessToken();
  un();
  assert.deepEqual([r, r2], [false, false]);
});
test('RT10-5 reset mid-refresh then new refresh shared', async () => {
  let n = 0; const res = [];
  const un = client.setRefreshHandler(() => { n++; return new Promise((r) => res.push(r)); });
  const a = client.refreshAccessToken();
  client.resetAuthClient();
  const b = client.refreshAccessToken();
  await new Promise((r) => setImmediate(r));
  res[0](true); await a;
  const c = client.refreshAccessToken();
  assert.equal(c, b, 'third caller must share the new refresh');
  await new Promise((r) => setImmediate(r));
  res[1](true); await Promise.all([b, c]);
  un();
  assert.equal(n, 2);
});
test('RT10-5 control: two callers share one', async () => {
  let n = 0; let done;
  const un = client.setRefreshHandler(() => { n++; return new Promise((r) => (done = r)); });
  const a = client.refreshAccessToken(); const b = client.refreshAccessToken();
  await new Promise((r) => setImmediate(r));
  done(true); await Promise.all([a, b]); un();
  assert.equal(n, 1);
});

// RT10-6 (hook path): ada's call made with an already expired token: beforeRequest refreshes first;
// the refresh returns bob (shared refresh cookie now bob's) and ada's call is SENT as bob.
// Control: the refresh returns ada -> sent as ada.
for (const [label, refreshUser] of [['attack: refresh before sending returns bob', 'bob'], ['control: returns ada', 'ada']]) {
  test(`RT10-6 ${label}`, { skip: label.startsWith('attack') && !proxyCanRefuse && 'needs @_linked/server-utils with allowHeaders' }, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    whoamiFirst401 = false;
    serverUser = refreshUser;
    client.scheduleRefreshAt(Date.now() - 1000); // the token expired (e.g. the laptop slept)
    let result;
    await act(async () => { result = await Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ refused: String(e.message) })); });
    console.log(`RT10-6 ${label}:`, JSON.stringify({ whoamiCalls, result }));
    if (refreshUser === 'ada') assert.deepEqual(whoamiCalls, ['ada']);
    else assert.ok(!whoamiCalls.some((s) => s !== 'ada'), `ada's call ran as ${JSON.stringify(whoamiCalls)}`);
  });
}
