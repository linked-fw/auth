// Server-rendered sessions: a call is sent, or sent again, only for the user it was made for.
import { test, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div><div id="root2"></div></body></html>', { url: 'http://localhost/' });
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
  if (!authz) return 'none';
  try { return JSON.parse(Buffer.from(String(authz).replace(/^Bearer /i, '').split('.')[1], 'base64url')).sub; } catch { return null; }
};
const auth = (who = 'ada') => ({ user: { id: `https://id.test/${who}`, givenName: who }, userAccount: { id: `https://app.test/account/${who}` } });
let serverUser = 'ada';
let whoami401 = 0; // how many whoami calls to answer 401 first
let whoamiDelay = 0;
let whoamiEnforce = false;
let actionKey = '';
let validateDelay = 0;
let whoamiCalls = [];
let validateCalls = 0;
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', async () => {
    const method = req.url.split('/').pop();
    const send = (obj, status = 200) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (method === 'whoami') {
      const sub = subOf(req.headers.authorization || '');
      whoamiCalls.push(sub);
      if (whoamiDelay) await new Promise((r) => setTimeout(r, whoamiDelay));
      if (whoami401 > 0) { whoami401--; return send({}, 401); }
      if (whoamiEnforce) { whoamiEnforce = false; return send({ [actionKey]: 'ENFORCE_SIGNIN', args: [] }); }
      return send({ sub });
    }
    if (method === 'validateToken') {
      validateCalls++;
      if (validateDelay) await new Promise((r) => setTimeout(r, validateDelay));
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
const { LincdServerProxy } = await import('@_linked/server-utils/utils/LincdServerProxy');
const libDir = new URL('../lib/esm/', import.meta.url);
const { ProvideAuth, useAuth } = await import(new URL('hooks/useAuth.js', libDir));
const client = await import(new URL('utils/authClient.js', libDir));
actionKey = LincdServerProxy.RESPONSE_ACTION_KEY;
const proxyCanRefuse = await (await import('./proxyCanRefuse.mjs')).proxyCanRefuse();
console.log('lib under test:', libDir.href, 'server-utils allowHeaders:', proxyCanRefuse);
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
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
let unauthActions = 0;
Server.registerActionHandler?.(LincdServerProxy.UNAUTHENTICATED_ACTION, () => { unauthActions++; });
afterEach(async () => {
  for (const name of Object.keys(roots)) { await act(async () => roots[name].unmount()); delete roots[name]; }
  client.resetAuthClient();
  serverUser = 'ada'; whoami401 = 0; whoamiDelay = 0; validateDelay = 0; whoamiCalls = []; validateCalls = 0; unauthActions = 0; whoamiEnforce = false;
});
const who = (name) => current[name]?.user?.id?.split('/').pop() ?? null;
const callWhoami = () => Server.call('@_linked/auth-test', 'whoami').then((r) => r, (e) => ({ refused: String(e.message) }));
const ssrAda = (extra = {}) => ({ requestObject: { auth: { ...auth('ada'), ...extra } } });

// RT11-1: a server-rendered page for ada (cookie session, no Authorization header, runtime session
// not yet known). Another tab signed in as bob (the shared refresh cookie is now bob's). ada's call
// gets a 401; the refresh names bob. previousUser is undefined ("first confirmation") so the
// generation is NOT bumped, refreshSession returns true and the call is resent as bob.
for (const [label, refreshUser] of [['attack: refresh names bob', 'bob'], ['control: refresh names ada', 'ada']]) {
  test(`RT11-1 SSR session, 401 resend: ${label}`, async () => {
    await mount('a', 'root', ssrAda());
    assert.equal(who('a'), 'ada');
    whoami401 = 1;
    serverUser = refreshUser;
    let result;
    await act(async () => { result = await callWhoami(); });
    await sleep(20);
    console.log(`RT11-1 ${label}:`, JSON.stringify({ whoamiCalls, result, shown: who('a') }));
    assert.equal(whoamiCalls[0], 'none'); // cookie-authenticated first send
    if (refreshUser === 'ada') assert.deepEqual(result, { sub: 'ada' });
    else assert.ok(!whoamiCalls.includes('bob'), `ada's call was resent as bob: ${JSON.stringify(whoamiCalls)}`);
  });
}

// RT11-1b: the same with the expiry the server rendered already passed: beforeRequest refreshes
// before the FIRST send, the refresh names bob, and ada's call goes out as bob.
for (const [label, refreshUser] of [['attack: refresh names bob', 'bob'], ['control: refresh names ada', 'ada']]) {
  test(`RT11-1b SSR session, expired, refresh before send: ${label}`, { skip: label.startsWith('attack') && !proxyCanRefuse && 'needs @_linked/server-utils with allowHeaders' }, async () => {
    const now = Math.floor(Date.now() / 1000);
    await mount('a', 'root', ssrAda({ exp: now - 5, iat: now - 905 }));
    serverUser = refreshUser;
    let result;
    await act(async () => { result = await callWhoami(); });
    console.log(`RT11-1b ${label}:`, JSON.stringify({ whoamiCalls, result, shown: who('a') }));
    if (refreshUser === 'ada') assert.deepEqual(whoamiCalls, ['ada']);
    else assert.ok(!whoamiCalls.includes('bob'), `ada's call was sent as bob: ${JSON.stringify(whoamiCalls)}`);
  });
}

// RT11-1f: RT11-1 through the withAuthRetry fallback (server-utils < 1.8).
for (const [label, refreshUser] of [['attack: refresh names bob', 'bob'], ['control: refresh names ada', 'ada']]) {
  test(`RT11-1f withAuthRetry SSR session: ${label}`, async () => {
    await mount('a', 'root', ssrAda());
    serverUser = refreshUser;
    const sent = [];
    const fetchFn = async (url, init) => { sent.push(subOf(init.headers.Authorization)); return { status: sent.length === 1 ? 401 : 200 }; };
    let res;
    await act(async () => { res = await client.withAuthRetry(fetchFn)('/call/app/x', { headers: {} }); });
    console.log(`RT11-1f ${label}:`, JSON.stringify({ sent, status: res.status }));
    if (refreshUser === 'ada') assert.deepEqual(sent, ['none', 'ada']);
    else assert.ok(!sent.includes('bob'), `resent as ${JSON.stringify(sent)}`);
  });
}

// RT11-2: SSR cookie session (no header). A call made with the rendered expiry passed waits for
// the refresh; the user signs out meanwhile. The header was never set, so made == current and
// allowHeaders is not asked: the call goes out after the sign-out (in a browser with the cookie
// the refresh renewed). The fallback refuses it. Control: no sign-out -> sent once as ada.
for (const [label, signOut] of [['attack: sign-out during the refresh', true], ['control: no sign-out', false]]) {
  test(`RT11-2 SSR session, sign-out while the call waits for its refresh: ${label}`, { skip: label.startsWith('attack') && !proxyCanRefuse && 'needs @_linked/server-utils with allowHeaders' }, async () => {
    const now = Math.floor(Date.now() / 1000);
    await mount('a', 'root', ssrAda({ exp: now - 5, iat: now - 905 }));
    validateDelay = 80;
    let result;
    await act(async () => {
      const p = callWhoami();
      if (signOut) { await new Promise((r) => setTimeout(r, 20)); current.a.signout(); }
      result = await p;
    });
    await sleep(20);
    console.log(`RT11-2 ${label}:`, JSON.stringify({ whoamiCalls, result, shown: who('a') }));
    if (!signOut) assert.deepEqual(whoamiCalls, ['ada']);
    else assert.deepEqual(whoamiCalls, [], `ada's call went out after she signed out: ${JSON.stringify(whoamiCalls)}`);
  });
}
for (const [label, signOut] of [['fallback attack: sign-out during the refresh', true], ['fallback control', false]]) {
  test(`RT11-2f ${label}`, async () => {
    const now = Math.floor(Date.now() / 1000);
    await mount('a', 'root', ssrAda({ exp: now - 5, iat: now - 905 }));
    validateDelay = 80;
    const sent = [];
    const fetchFn = async (url, init) => { sent.push(subOf(init.headers.Authorization)); return { status: 200 }; };
    let res;
    await act(async () => {
      const p = client.withAuthRetry(fetchFn)('/call/app/x', { headers: {} });
      if (signOut) { await new Promise((r) => setTimeout(r, 20)); current.a.signout(); }
      res = await p;
    });
    console.log(`RT11-2f ${label}:`, JSON.stringify({ sent, status: res.status, statusText: res.statusText }));
    if (signOut) assert.deepEqual(sent, []); else assert.equal(sent.length, 1);
  });
}

// RT11-3: same-user explicit re-sign-in while a call's 401 is in flight. The resend is refused
// ("Session changed"); the user must stay signed in, no extra refresh/sign-out/loop.
// Control: no re-sign-in -> resent as ada.
for (const [label, resign] of [['re-sign-in as ada mid-call', true], ['control: no re-sign-in', false]]) {
  test(`RT11-3 ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    whoami401 = 1; whoamiDelay = 60;
    const v0 = validateCalls;
    let result;
    await act(async () => {
      const p = callWhoami();
      if (resign) { await new Promise((r) => setTimeout(r, 20)); await current.a.signinWithPassword('ada@x', 'pw'); }
      result = await p;
    });
    await sleep(50);
    const out = { whoamiCalls, result, shown: who('a'), header: subOf('Bearer ' + client.getCurrentAccessToken()), refreshes: validateCalls - v0, unauthActions };
    console.log(`RT11-3 ${label}:`, JSON.stringify(out));
    assert.equal(out.shown, 'ada');
    assert.equal(out.header, 'ada');
    if (!resign) assert.deepEqual(result, { sub: 'ada' });
    else assert.ok(out.refreshes <= 1);
  });
}

// RT11-4 regressions: two concurrent calls, expired token -> one refresh, both sent once as ada;
// two concurrent calls both answered 401 -> both resent as ada.
test('RT11-4a two concurrent calls with an expired token (same-user refresh)', async () => {
  await mount('a', 'root', { requestObject: {} });
  await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
  await sleep(20);
  client.scheduleRefreshAt(Date.now() - 1000);
  const v0 = validateCalls;
  let r;
  await act(async () => { r = await Promise.all([callWhoami(), callWhoami()]); });
  console.log('RT11-4a:', JSON.stringify({ whoamiCalls, r, refreshes: validateCalls - v0 }));
  assert.deepEqual(r, [{ sub: 'ada' }, { sub: 'ada' }]);
  assert.deepEqual(whoamiCalls, ['ada', 'ada']);
  assert.equal(validateCalls - v0, 1);
});
test('RT11-4b two concurrent calls both answered 401 (same-user refresh)', async () => {
  await mount('a', 'root', { requestObject: {} });
  await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
  await sleep(20);
  whoami401 = 2;
  let r;
  await act(async () => { r = await Promise.all([callWhoami(), callWhoami()]); });
  console.log('RT11-4b:', JSON.stringify({ whoamiCalls, r, refreshes: validateCalls }));
  assert.deepEqual(r, [{ sub: 'ada' }, { sub: 'ada' }]);
  assert.ok(!whoamiCalls.some((s) => s !== 'ada'));
});

// RT11-5: ENFORCE_SIGNIN while the refresh names another user: refreshSession now resolves false;
// the provider must show bob with bob's header, not sign out, not loop. Control: names ada.
for (const [label, refreshUser] of [['attack: refresh names bob', 'bob'], ['control: refresh names ada', 'ada']]) {
  test(`RT11-5 ENFORCE_SIGNIN: ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    serverUser = refreshUser; whoamiEnforce = true;
    const v0 = validateCalls;
    await act(async () => { await callWhoami(); });
    await sleep(100);
    const out = { shown: who('a'), header: subOf('Bearer ' + client.getCurrentAccessToken()), refreshes: validateCalls - v0, signedOut: client.isSignedOut() };
    console.log(`RT11-5 ${label}:`, JSON.stringify(out));
    assert.deepEqual(out, { shown: refreshUser, header: refreshUser, refreshes: 1, signedOut: false });
  });
}
