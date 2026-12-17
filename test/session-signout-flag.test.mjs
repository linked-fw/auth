// The sign-out stop, explicit sign-ins and resetAuthClient (review round 8).
// Red-team round 8 (client, 195a6e5): the signed-out flag and the useSyncExternalStore snapshot.
// Web client (no native storage) against a fake backend. LIBDIR=<abs path to lib/esm/> selects
// the build under test (default: this checkout's lib/esm).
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
const token = (who = 'ada') => {
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now, exp: now + 900 })}.sig`;
};
const auth = (who = 'ada', extra = {}) => ({
  user: { id: `https://id.test/${who}`, givenName: who, ...extra },
  userAccount: { id: `https://app.test/account/${who}` },
});
// the server-side session the cookies stand for (web): who a refresh answers for
let serverUser = 'ada';
let signoutAnswer = false; // false: the server call fails (no reload in jsdom)
let signinAnswer = (who) => ({ auth: auth(who), accessToken: token(who), refreshToken: 'rb' });
let givenNameSuffix = '';
const calls = [];
const server = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    const method = req.url.split('/').pop();
    calls.push(method);
    let body = null;
    if (method === 'validateToken') {
      body = serverUser
        ? { auth: auth(serverUser, givenNameSuffix ? { givenName: serverUser + givenNameSuffix } : {}), accessToken: token(serverUser), refreshToken: '' }
        : { error: 'Invalid refresh token' };
    } else if (method === 'signout') body = signoutAnswer;
    else if (/^(signinWithPassword|signinWithCode|signinTemporary|createAccount|signinOAuth|signinDev)$/.test(method)) {
      body = signinAnswer('bob');
      if (body?.auth) serverUser = 'bob';
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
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
console.log('lib under test:', libDir.href);
after(() => server.close());

const errors = [];
const origError = console.error;
console.error = (...a) => { errors.push(a.map(String).join(' ').slice(0, 200)); };
after(() => { console.error = origError; });

const current = {};
const renders = {};
const roots = {};
const bumpers = {};
function Probe({ name }) {
  current[name] = useAuth();
  renders[name] = (renders[name] ?? 0) + 1;
  return null;
}
function Parent({ name, ctx }) {
  const [, setN] = React.useState(0);
  bumpers[name] = () => setN((n) => n + 1);
  return React.createElement(AppContext.Provider, { value: ctx },
    React.createElement(ProvideAuth, null, React.createElement(Probe, { name })));
}
async function mount(name, el, ctx) {
  roots[name] = createRoot(document.getElementById(el));
  await act(async () => { roots[name].render(React.createElement(Parent, { name, ctx })); });
}
afterEach(async () => {
  for (const name of Object.keys(roots)) { await act(async () => roots[name].unmount()); delete roots[name]; }
  client.resetAuthClient();
  calls.length = 0; errors.length = 0;
  serverUser = 'ada'; signoutAnswer = false; givenNameSuffix = '';
  signinAnswer = (who) => ({ auth: auth(who), accessToken: token(who), refreshToken: 'rb' });
  for (const k of Object.keys(renders)) delete renders[k];
});
const who = (name) => current[name]?.user?.id ?? null;
const ssrAda = { requestObject: { auth: auth('ada') } };

// ------------------------------------------------------------------------------------------------
// RT8-1: after a sign-out (whose server call failed, so no reload) every explicit sign-in path
// ends the stop: the user is shown and the next refresh goes out. Negative: without a sign-in the
// refresh is dropped and nothing is sent.
// ------------------------------------------------------------------------------------------------
const signins = {
  signinWithPassword: (a) => a.signinWithPassword('b@x', 'pw'),
  signinWithCode: (a) => a.signinWithCode('b@x', '123456'),
  signinTemporary: (a) => a.signinTemporary(),
  createAccount: (a) => a.createAccount({ firstName: 'b', lastName: 'b', email: 'b@x', password: 'pw' }),
  signinOAuth: (a) => a.signinOAuth('google', {}),
  signinDev: (a) => a.signinDev({ webId: 'https://id.test/bob', accessToken: 'x', refreshToken: 'y' }),
  updateAuth: (a) => (serverUser = 'bob', a.updateAuth({ auth: auth('bob'), accessToken: token('bob'), refreshToken: 'rb' })),
};
test('RT8-1 negative: after sign-out a refresh is dropped and sends nothing', async () => {
  await mount('a', 'root', ssrAda);
  await act(async () => { await current.a.signout(); });
  calls.length = 0;
  let ok;
  await act(async () => { ok = await client.refreshAccessToken(); });
  const v = await current.a.validateToken();
  assert.deepEqual({ who: who('a'), ok, v, calls }, { who: null, ok: false, v: false, calls: [] });
});
for (const [name, signin] of Object.entries(signins)) {
  test(`RT8-1 control: ${name} after sign-out ends the stop`, async () => {
    await mount('a', 'root', ssrAda);
    await act(async () => { await current.a.signout(); });
    serverUser = null;
    await act(async () => { await signin(current.a); });
    calls.length = 0;
    let ok;
    await act(async () => { ok = await client.refreshAccessToken(); });
    assert.deepEqual({ who: who('a'), ok, calls: [...calls], signedOut: client.isSignedOut?.() ?? false },
      { who: 'https://id.test/bob', ok: true, calls: ['validateToken'], signedOut: false });
  });
}
test('RT8-1b: a failing sign-in after sign-out keeps the stop', async () => {
  await mount('a', 'root', ssrAda);
  await act(async () => { await current.a.signout(); });
  signinAnswer = () => ({ error: 'Wrong code', action: 'invalid_code' });
  let r;
  await act(async () => { r = await current.a.signinWithCode('b@x', '000000'); });
  calls.length = 0;
  let ok;
  await act(async () => { ok = await client.refreshAccessToken(); });
  assert.deepEqual({ who: who('a'), err: r.error, ok, calls }, { who: null, err: 'Wrong code', ok: false, calls: [] });
});

// ------------------------------------------------------------------------------------------------
// RT8-3: snapshot stability. A sign-in, three refreshes and a sign-out render a bounded number of
// times, with no "getSnapshot should be cached" / "Maximum update depth" error. The user object
// keeps its identity across a refresh with the same content, and changes with new content.
// ------------------------------------------------------------------------------------------------
test('RT8-3 renders are bounded, user identity is stable, no snapshot errors', async () => {
  await mount('a', 'root', { requestObject: {} });
  await act(async () => { await current.a.signinWithPassword('b@x', 'pw'); });
  const u0 = current.a.user;
  const r0 = { ...renders };
  for (let i = 0; i < 3; i++) await act(async () => { await client.refreshAccessToken(); client._resetForTest?.(); });
  // the refresh throttle may coalesce; force fresh refreshes through the handler
  const sameAfterRefresh = current.a.user === u0;
  const r1 = { ...renders };
  givenNameSuffix = '!';
  await act(async () => { await current.a.validateToken(); });
  const changed = current.a.user !== u0 && current.a.user.givenName === 'bob!';
  await act(async () => { await current.a.signout(); });
  const r2 = { ...renders };
  const snapErrors = errors.filter((e) => /getSnapshot|Maximum update depth|infinite/i.test(e));
  console.log('RT8-3:', JSON.stringify({ r0, r1, r2, sameAfterRefresh, changed, snapErrors, calls }));
  assert.deepEqual({ sameAfterRefresh, changed, snapErrors, who: who('a') },
    { sameAfterRefresh: true, changed: true, snapErrors: [], who: null });
  assert.ok(r2.a < 20, 'bounded renders');
});

