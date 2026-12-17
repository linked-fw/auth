// resetAuthClient, single-flight across sessions and 401 resends across users (review round 9).
// Red-team round 9 (client, dd5f392). LIBDIR=<abs path to lib/esm/> selects the build.
import { test, after, afterEach } from 'node:test';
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

const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
let jti = 0;
const token = (who = 'ada') => {
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now, exp: now + 900, jti: ++jti })}.sig`;
};
const subOf = (authz) => {
  try { return JSON.parse(Buffer.from(authz.replace('Bearer ', '').split('.')[1], 'base64url')).sub; } catch { return null; }
};
const auth = (who = 'ada') => ({
  user: { id: `https://id.test/${who}`, givenName: who },
  userAccount: { id: `https://app.test/account/${who}` },
});
let serverUser = 'ada';
let signoutAnswer = false;
let validateQueue = []; // answers for page-load checks (non-forced), then default
let whoamiDelay = 0;
let validateDelays = [];
let inFlightNow = 0, inFlightMax = 0;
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
      if (whoamiCalls.length === 1) return void setTimeout(() => send({}, 401), whoamiDelay);
      return send({ sub });
    }
    if (method === 'validateToken') {
      if (validateQueue.length) return send(validateQueue.shift());
      const d = validateDelays.length ? validateDelays.shift() : 0;
      const ans = serverUser ? { auth: auth(serverUser), accessToken: token(serverUser), refreshToken: '' } : { error: 'Invalid refresh token' };
      inFlightNow++; inFlightMax = Math.max(inFlightMax, inFlightNow);
      return void setTimeout(() => { inFlightNow--; send(ans); }, d);
      return send(serverUser ? { auth: auth(serverUser), accessToken: token(serverUser), refreshToken: '' } : { error: 'Invalid refresh token' });
    }
    if (method === 'signout') return send(signoutAnswer);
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
const history = {};
const roots = {};
function Probe({ name }) {
  const a = useAuth();
  current[name] = a;
  (history[name] ??= []).push({ user: a.user?.id ?? null, validating: a.validating });
  return null;
}
async function mount(name, el, ctx, strict = false) {
  roots[name] = createRoot(document.getElementById(el));
  const t = React.createElement(AppContext.Provider, { value: ctx },
    React.createElement(ProvideAuth, null, React.createElement(Probe, { name })));
  await act(async () => { roots[name].render(strict ? React.createElement(React.StrictMode, null, t) : t); });
}
// server-utils 2.1+ asks the auth handler before a request goes out with changed headers
const proxyCanRefuse = typeof (await import('@_linked/server-utils/utils/LincdServerProxy')).LincdServerProxy.prototype.headersAllowed === 'function';
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
afterEach(async () => {
  for (const name of Object.keys(roots)) { await act(async () => roots[name].unmount()); delete roots[name]; }
  client.resetAuthClient();
  calls.length = 0; serverUser = 'ada'; signoutAnswer = false; validateQueue = [];
  whoamiDelay = 0; whoamiCalls = []; validateDelays = []; inFlightNow = 0; inFlightMax = 0;
  for (const k of Object.keys(history)) delete history[k];
  document.cookie = 'linkedAuthSession=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
});
const who = (name) => current[name]?.user?.id ?? null;

// ------------------------------------------------------------------------------------------------
// RT9-1: a call sent as ada whose 401 arrives after bob signed in is resent as bob.
// Controls: no switch -> resent as ada; sign-out in between (stop) -> never as another user.
// ------------------------------------------------------------------------------------------------
for (const [label, between] of [
  // the proxy itself resends a 401 call when the headers changed meanwhile: only server-utils
  // with allowHeaders lets this package refuse that
  ['attack: bob signs in while ada\'s 401 is on its way', 'bob'],
  ['control: nobody signs in', 'none'],
  ['control: ada signs out (server call fails, no reload)', 'signout'],
]) {
  test(`RT9-1 ${label}`, { skip: between === 'bob' && !proxyCanRefuse && 'needs @_linked/server-utils with allowHeaders' }, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    whoamiDelay = 300;
    let result;
    await act(async () => {
      const call = Server.call('@_linked/auth-test', 'whoami').catch((e) => ({ error: String(e) }));
      await new Promise((r) => setTimeout(r, 100));
      if (between === 'bob') await current.a.signinWithPassword('bob@x', 'pw');
      if (between === 'signout') await current.a.signout();
      result = await call;
    });
    console.log(`RT9-1 ${label}:`, JSON.stringify({ whoamiCalls, result }));
    assert.equal(whoamiCalls[0], 'ada');
    if (between === 'none') assert.equal(result?.sub, 'ada');
    else assert.ok(!whoamiCalls.slice(1).some((s) => s && s !== 'ada'), `ada's call ran as ${JSON.stringify(whoamiCalls)}`);
  });
}

// RT9-1f: the fallback path (server-utils without setAuthHandler): withAuthRetry's tokenChanged.
for (const [label, next] of [['attack: the token changed to another user', 'bob'], ['control: the token rotated for the same user', 'ada']]) {
  test(`RT9-1f ${label}`, async () => {
    client.setAccessToken(token('ada'));
    const sent = [];
    const fetchFn = async (url, init) => {
      sent.push(subOf(init.headers.Authorization || ''));
      if (sent.length === 1) { client.setAccessToken(token(next)); return { status: 401 }; }
      return { status: 200 };
    };
    const wrapped = client.withAuthRetry(fetchFn);
    await wrapped('/call/app/x', { headers: { Authorization: `Bearer ${client.getCurrentAccessToken()}` } });
    console.log(`RT9-1f ${label}:`, JSON.stringify(sent));
    assert.ok(!sent.slice(1).some((s) => s !== 'ada'), `retried as ${JSON.stringify(sent)}`);
  });
}

// ------------------------------------------------------------------------------------------------
// RT9-2: resetAuthClient while the page-load check is retrying. The providers show signed out and
// stop validating (RequireAuth would redirect to sign-in), then the check, still running (the
// generation is unchanged), signs the user back in. Control: no reset.
// ------------------------------------------------------------------------------------------------
for (const [label, reset] of [['attack: resetAuthClient during the retry pause', true], ['control: no reset', false]]) {
  test(`RT9-2 ${label}`, async () => {
    document.cookie = 'linkedAuthSession=1; path=/';
    validateQueue = [{ action: 'retry' }];
    await mount('a', 'root', { requestObject: {} });
    await sleep(100); // first attempt unanswered, in the 500 ms pause
    const before = { user: who('a'), validating: current.a.validating };
    if (reset) await act(async () => { client.resetAuthClient(); });
    const mid = { user: who('a'), validating: current.a.validating };
    await sleep(800);
    const end = { user: who('a'), validating: current.a.validating, signedOut: client.isSignedOut?.(), header: subOf(client.getCurrentAccessToken() ? 'Bearer ' + client.getCurrentAccessToken() : '') };
    const redirectFrames = history.a.filter((h) => !h.user && !h.validating).length;
    console.log(`RT9-2 ${label}:`, JSON.stringify({ before, mid, end, redirectFrames }));
    // consistency: either the reset ends the check (stays signed out), or it does not interrupt it
    // (no "signed out, not validating" frame before the user shows up)
    const consistent = end.user === null || redirectFrames === 0;
    assert.ok(consistent, `reset showed a signed-out, not-validating frame, then the check signed ${end.user} in`);
  });
}

// ------------------------------------------------------------------------------------------------
// RT9-3: a reset listener / showSession that reads the runtime while resetAuthClient runs inside
// signout(): the window where sessionKnown=false and signedOut=false. An app reset listener (the
// export is public) that calls validateToken sees the stop off.
// ------------------------------------------------------------------------------------------------
for (const [label, viaReset] of [['attack: app reset listener calls validateToken during signout', true], ['control: validateToken right after signout', false]]) {
  test(`RT9-3 ${label}`, async () => {
    await mount('a', 'root', { requestObject: { auth: auth('ada') } });
    let p;
    const listener = () => { if (viaReset && !p) p = current.a.validateToken(); };
    client.onAuthClientReset?.(listener);
    try {
      calls.length = 0;
      await act(async () => {
        await current.a.signout();
        if (!viaReset) p = current.a.validateToken();
        await p;
      });
      await sleep(50);
      const out = { who: who('a'), signedOut: client.isSignedOut(), calls: [...calls], header: client.getCurrentAccessToken() ? 'set' : null };
      console.log(`RT9-3 ${label}:`, JSON.stringify(out));
      assert.deepEqual({ who: out.who, header: out.header, validateSent: calls.includes('validateToken') }, { who: null, header: null, validateSent: false });
    } finally {
      const ls = globalThis[Symbol.for('@_linked/auth:authClient')]?.resetListeners;
      if (ls) { const i = ls.indexOf(listener); if (i >= 0) ls.splice(i, 1); }
    }
  });
}

// ------------------------------------------------------------------------------------------------
// RT9-4: two providers (one StrictMode): sign-out runs every listener (reset + publish). Every
// provider ends signed out, not validating, renders bounded, listener set stays 2 per provider
// removed on unmount.
// ------------------------------------------------------------------------------------------------
test('RT9-4 two providers, one StrictMode: sign-out then sign-in', async () => {
  await mount('a', 'root', { requestObject: { auth: auth('ada') } });
  await mount('b', 'root2', { requestObject: { auth: auth('ada') } }, true);
  await act(async () => { await current.a.signout(); });
  const out1 = [who('a'), who('b'), current.a.validating, current.b.validating];
  await act(async () => { await current.b.signinWithPassword('bob@x', 'pw'); });
  const out2 = [who('a'), who('b')];
  const size = globalThis[Symbol.for('@_linked/auth:runtimeSession')]?.listeners?.size;
  console.log('RT9-4:', JSON.stringify({ out1, out2, size }));
  assert.deepEqual({ out1, out2 }, { out1: [null, null, false, false], out2: ['https://id.test/bob', 'https://id.test/bob'] });
});

// ------------------------------------------------------------------------------------------------
// RT9-6: a refresh in flight across sign-out + sign-in: its `finally` clears client.inFlight,
// which by then is the NEW session's refresh, so a third caller starts a second concurrent
// refresh. Control: no sign-out/sign-in in between -> the callers share one refresh.
// ------------------------------------------------------------------------------------------------
for (const [label, cycle] of [['attack: old refresh settles during the new session\'s refresh', true], ['control: no sign-out in between', false]]) {
  test(`RT9-6 ${label}`, async () => {
    await mount('a', 'root', { requestObject: {} });
    await act(async () => { await current.a.signinWithPassword('ada@x', 'pw'); });
    await sleep(20);
    calls.length = 0; inFlightMax = 0;
    await act(async () => {
      validateDelays = cycle ? [200, 400, 400] : [400, 400];
      const pA = client.refreshAccessToken(); // ada's refresh, held 200 ms
      await new Promise((r) => setTimeout(r, 30));
      if (cycle) {
        await current.a.signout();
        await current.a.signinWithPassword('bob@x', 'pw');
      }
      const pB = client.refreshAccessToken(); // shares A (control) or starts B (attack)
      await new Promise((r) => setTimeout(r, 250)); // A has settled
      const pC = client.refreshAccessToken(); // must share B
      await Promise.all([pA, pB, pC]);
    });
    const refreshes = calls.filter((c) => c === 'validateToken').length;
    console.log(`RT9-6 ${label}:`, JSON.stringify({ refreshes, inFlightMax }));
    assert.ok(inFlightMax <= (cycle ? 2 : 1) && refreshes <= (cycle ? 2 : 1), JSON.stringify({ refreshes, inFlightMax }));
    if (cycle) assert.ok(!(inFlightMax === 2 && refreshes === 3), 'two refreshes of the new session ran at once');
  });
}

// RT9-7: two module copies each register a reset listener: every provider gets `undefined` once
// per copy. Control: one copy registers one.
test('RT9-7 reset listeners per copy', async () => {
  const st = globalThis[Symbol.for('@_linked/auth:authClient')];
  const n0 = st.resetListeners.length;
  await import(new URL('hooks/useAuth.js?copy=b', libDir));
  const n1 = st.resetListeners.length;
  await import(new URL('hooks/useAuth.js?copy=b', libDir)); // same module again: no new one
  const n2 = st.resetListeners.length;
  let hits = 0;
  const rs = globalThis[Symbol.for('@_linked/auth:runtimeSession')];
  const l = () => hits++;
  rs.listeners.add(l);
  client.resetAuthClient();
  rs.listeners.delete(l);
  console.log('RT9-7:', JSON.stringify({ n0, n1, n2, hitsPerReset: hits }));
  assert.equal(n2, n1);
});
