// Session races and handler registration for the page-load check and refresh (two independent
// review rounds). Each case pairs an attack with a control. Renders the BUILT hook in jsdom.
// Renders the BUILT hook (lib/esm) in jsdom against a fake backend, like test/boot-validate.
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

// --- fake backend: queue entries are a mode or {mode, delay} -----------------------------------
let answers = [];
let fallback = 'ok';
const validateCalls = [];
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
let signouts = 0;
let signoutMode = 'ok';
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const send = (obj) =>
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (req.url.endsWith('/signinWithPassword')) {
      const who = body.includes('bob@') ? 'bob' : 'ada';
      return send({ auth: auth(who), accessToken: token(), refreshToken: `r-${who}` });
    }
    if (req.url.endsWith('/signout')) {
      signouts++;
      if (signoutMode === 'drop') return req.socket.destroy();
      return send(true);
    }
    if (req.url.endsWith('/protected')) return send({ __action: 'ENFORCE_SIGNIN' });
    if (!req.url.endsWith('/validateToken')) return send(null);
    validateCalls.push({ at: Date.now(), body });
    const entry = answers.length ? answers.shift() : fallback;
    const { mode, delay = 0 } = typeof entry === 'string' ? { mode: entry } : entry;
    if (delay) return void setTimeout(() => answer(mode, send, req), delay);
    answer(mode, send, req);
  });
});
function answer(mode, send, req) {
  switch (mode) {
    case 'ok':
      return send({ auth: auth(), accessToken: token(), refreshToken: 'r2' });
    case 'refused':
      return send({ error: 'Invalid refresh token' });
    case 'empty':
      return send(null);
    case 'retry':
      return send({ error: 'Token decoding error', action: 'retry' });
    case 'rate3':
      return send({ error: 'Too many attempts.', action: 'rate_limited', retryAfter: 3 });
    case 'drop':
      return req.socket.destroy();
    default:
      throw new Error(`unknown mode ${mode}`);
  }
}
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
const { Server } = await import('@_linked/server-utils/utils/Server');
const { packageName } = await import(new URL('package.js', libDir));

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
/** `onMount` runs in a child effect, the way the readme's validateToken example does. */
function Probe({ name, onMount }) {
  current[name] = useAuth();
  React.useEffect(() => {
    onMount?.(current[name]);
  }, []);
  return null;
}
async function mount(name = 'a', el = 'root', onMount) {
  roots[name] = createRoot(document.getElementById(el));
  await act(async () => {
    roots[name].render(
      React.createElement(
        AppContext.Provider,
        { value: {} },
        React.createElement(ProvideAuth, null, React.createElement(Probe, { name, onMount }))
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
  answers = [];
  fallback = 'ok';
  validateCalls.length = 0;
  stored.clear();
  signouts = 0;
  signoutMode = 'ok';
  nativeStorage();
});
async function until(check, timeoutMs = 15000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out');
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 25));
    });
  }
}
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
const who = (name = 'a') => current[name]?.user?.id ?? null;
const storedSession = () => stored.set('accessToken', token()).set('refreshToken', 'r1');

// ------------------------------------------------------------------------------------------------
// RT2-1: validateToken() called by the app (readme pattern) resolves `false` when the
// ProvideAuth load check answered first: 'superseded' is mapped to false although the session
// was confirmed at that very moment.
// ------------------------------------------------------------------------------------------------
for (const [label, firstDelay, expectTruthy] of [
  ['attack: the app check is answered after the load check', 300, true],
  ['control: the app check is answered first', 0, true],
]) {
  test(`RT2-1 ${label}: the readme validateToken() call reports the session`, async () => {
    storedSession();
    // first request = the app's (child effect runs first), second = ProvideAuth's load check
    answers = [{ mode: 'ok', delay: firstDelay }, { mode: 'ok', delay: firstDelay ? 0 : 200 }];
    let appResult;
    await mount('a', 'root', (a) => a.validateToken().then((r) => (appResult = r)));
    await until(() => appResult !== undefined && current.a.validating === false);
    assert.equal(who(), 'https://id.test/ada', 'the session IS confirmed');
    assert.equal(validateCalls.length, 2);
    assert.equal(Boolean(appResult), expectTruthy,
      `validateToken() resolved ${JSON.stringify(appResult)?.slice(0, 40)} while signed in -> the readme example navigates to the sign-in page`);
  });
}

// ------------------------------------------------------------------------------------------------
// RT2-2: ENFORCE_SIGNIN single dispatcher: a second ProvideAuth that mounts later and unmounts
// first clears the dispatcher (and the refresh handler) while the first provider is still mounted.
// ------------------------------------------------------------------------------------------------
test('RT2-2 attack: after a second provider unmounts, ENFORCE_SIGNIN reaches no provider', async () => {
  await mount('a', 'root');
  await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
  const beforeB = validateCalls.length;
  await mount('b', 'root2');
  // let B's own page-load check be answered first, so the refusal below goes to A's refresh
  await until(() => validateCalls.length > beforeB);
  await sleep(50);
  await unmount('b');
  answers = ['refused'];
  let data;
  await act(async () => { data = await Server.call(packageName, 'protected').catch((e) => e); });
  await until(() => signouts > 0).catch(() => {});
  await sleep(200);
  // the server said "not signed in" and refuses the session: provider A should refresh and sign out
  assert.deepEqual(
    { signouts, user: who('a'), data },
    { signouts: 1, user: null, data: undefined },
    'provider A is mounted but nothing handled ENFORCE_SIGNIN (raw action returned as data)'
  );
});
test('RT2-2 control: the same flow without the second provider signs out once', async () => {
  await mount('a', 'root');
  await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
  answers = ['refused'];
  let data;
  await act(async () => { data = await Server.call(packageName, 'protected').catch((e) => e); });
  await until(() => signouts > 0);
  await sleep(200);
  assert.deepEqual({ signouts, user: who('a'), data }, { signouts: 1, user: null, data: undefined });
});

// ------------------------------------------------------------------------------------------------
// RT2-3: signout() does not bump sessionGeneration, so a gave-up load check re-signs the user
// in when the browser comes back online (web: the httpOnly refresh cookie survives an offline
// sign-out whose server call failed).
// ------------------------------------------------------------------------------------------------
for (const [label, doSignout] of [['attack', true], ['control (no sign-out)', false]]) {
  test(`RT2-3 ${label}: online after a gave-up load check`, async () => {
    tokens.setAuthTokenStorageMethods(undefined, undefined, undefined); // web
    document.cookie = 'linkedAuthSession=1; path=/';
    try {
      assert.ok(client.hasSessionHint());
      fallback = 'empty';
      await mount('a', 'root');
      await until(() => current.a.validating === false, 20000);
      assert.equal(who(), null);
      if (doSignout) {
        signoutMode = 'drop'; // offline: the server never hears the sign-out
        await act(async () => { await current.a.signout().catch(() => {}); });
        assert.equal(who(), null);
      }
      fallback = 'ok';
      await act(async () => { window.dispatchEvent(new window.Event('online')); });
      await sleep(400);
      if (doSignout) {
        assert.equal(who(), null, 'the user signed out, yet the re-check signed them back in');
      } else {
        assert.equal(who(), 'https://id.test/ada');
      }
    } finally {
      document.cookie = 'linkedAuthSession=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
    }
  });
}

// ------------------------------------------------------------------------------------------------
// RT2-4: a session confirmed during a retry pause (a refresh, a sign-in) keeps `validating`
// true until the pause ends: RequireAuth shows the loading screen for a signed-in user.
// ------------------------------------------------------------------------------------------------
test('RT2-4 attack: a refresh that succeeds during a 3 s pause leaves validating true', async () => {
  storedSession();
  answers = ['rate3'];
  await mount('a', 'root');
  await until(() => validateCalls.length >= 1);
  await sleep(100);
  await act(async () => { assert.equal(await client.refreshAccessToken(), true); });
  assert.equal(who(), 'https://id.test/ada', 'signed in');
  await sleep(200);
  assert.equal(current.a.validating, false, 'signed in, but still "validating" until the pause ends');
});
test('RT2-4 control: without the pause the check ends validating as soon as it is confirmed', async () => {
  storedSession();
  answers = ['ok'];
  await mount('a', 'root');
  await until(() => current.a.validating === false);
  assert.equal(who(), 'https://id.test/ada');
});

// ------------------------------------------------------------------------------------------------
// RT2-5: sessionGeneration is per provider instance, but tokens and the auth client are per
// runtime. A provider that unmounted with its load check in flight applies the late answer to the
// runtime's tokens after a NEW provider signed someone else in.
// ------------------------------------------------------------------------------------------------
for (const late of ['refused', 'ok']) {
  test(`RT2-5 attack (${late}): a remounted provider's sign-in survives the old instance's late check`, async () => {
    storedSession();
    answers = [{ mode: late, delay: 400 }];
    await mount('a', 'root');
    await until(() => validateCalls.length >= 1);
    await unmount('a');
    answers = [];
    fallback = 'refused'; // the new instance's own check: the old token is refused
    await mount('b', 'root');
    await until(() => current.b.validating === false);
    await act(async () => { await current.b.signinWithPassword('bob@example.test', 'pw'); });
    assert.equal(stored.get('refreshToken'), 'r-bob');
    await sleep(600);
    assert.deepEqual(
      { refresh: stored.get('refreshToken') ?? null, header: client.getCurrentAccessToken() ? 'set' : 'none' },
      { refresh: 'r-bob', header: 'set' },
      `the unmounted instance's late '${late}' answer rewrote bob's tokens`
    );
  });
}
test('RT2-5 control: same remount, the old check answered before the sign-in', async () => {
  storedSession();
  answers = [{ mode: 'refused', delay: 50 }];
  await mount('a', 'root');
  await until(() => validateCalls.length >= 1);
  await unmount('a');
  await sleep(150);
  fallback = 'refused';
  await mount('b', 'root');
  await until(() => current.b.validating === false);
  await act(async () => { await current.b.signinWithPassword('bob@example.test', 'pw'); });
  await sleep(200);
  assert.equal(stored.get('refreshToken'), 'r-bob');
  assert.ok(client.getCurrentAccessToken());
});

// ------------------------------------------------------------------------------------------------
// RT2-6: refreshSession (scheduler / focus / 401 / ENFORCE_SIGNIN) has no session-generation guard:
// a refresh for the previous session answered after a new sign-in is applied to the new session.
// ------------------------------------------------------------------------------------------------
for (const late of ['refused', 'ok']) {
  test(`RT2-6 attack (${late}): a refresh of the old session answered after a new sign-in`, async () => {
    await mount('a', 'root');
    await until(() => current.a.validating === false);
    await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
    answers = [{ mode: late, delay: 300 }];
    let refreshed;
    await act(async () => { refreshed = client.refreshAccessToken(); });
    await sleep(50);
    await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
    await act(async () => { await refreshed; });
    await sleep(50);
    assert.deepEqual(
      { user: who(), refresh: stored.get('refreshToken') ?? null },
      { user: 'https://id.test/bob', refresh: 'r-bob' },
      `the old session's late '${late}' refresh answer replaced bob's sign-in`
    );
  });
}
test('RT2-6 control: the refresh answered before the new sign-in', async () => {
  await mount('a', 'root');
  await until(() => current.a.validating === false);
  await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
  answers = [{ mode: 'refused', delay: 0 }];
  await act(async () => { await client.refreshAccessToken(); });
  await act(async () => { await current.a.signinWithPassword('bob@example.test', 'pw'); });
  await sleep(50);
  assert.equal(who(), 'https://id.test/bob');
  assert.equal(stored.get('refreshToken'), 'r-bob');
});

// A provider that unmounts with its page-load check in flight: its answer is about the runtime's
// session (one set of tokens), so a late refusal of that same session still ends it.
test('unmounted provider: its late refusal of the same session still signs out', async () => {
  await mount('a', 'root');
  await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
  const beforeB = validateCalls.length;
  answers = [{ mode: 'refused', delay: 300 }];
  await mount('b', 'root2');
  await until(() => validateCalls.length > beforeB);
  await unmount('b');
  await sleep(500);
  assert.equal(who('a'), null, 'the remaining provider shows the session ended');
  assert.equal(stored.has('refreshToken'), false, 'the refused tokens are gone');
});
test('unmounted provider: control, the same check answered while B is mounted signs out', async () => {
  await mount('a', 'root');
  await act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });
  const beforeB = validateCalls.length;
  answers = ['refused'];
  await mount('b', 'root2');
  await until(() => validateCalls.length > beforeB);
  await sleep(200);
  assert.equal(stored.has('refreshToken'), false, 'a refusal answered in time ends the session');
});
