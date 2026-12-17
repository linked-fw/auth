// The session check a page load runs (ProvideAuth's init -> validateToken) must sign the user out
// only when the server refuses the session. A dropped request, an empty answer, a rate limit or
// a server-side failure says nothing about the session: keep the tokens and try again, as the
// running app's refresh already does. Renders the BUILT hook in jsdom against a fake backend.
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
  url: 'http://localhost/',
});
globalThis.window = dom.window;
globalThis._linked = dom.window._linked = { _modules: {}, _packages: {} };
globalThis.document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

// --- fake backend -----------------------------------------------------------------------------
/** Answers for successive validateToken calls; `fallback` once the queue is empty. */
let answers = [];
let fallback = 'ok';
const validateCalls = [];
let issued = 0;
const token = () => {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ iat: now, exp: now + 900, jti: ++issued })}.sig`;
};
const auth = () => ({
  user: { id: 'https://id.test/ada', givenName: 'Ada' },
  userAccount: { id: 'https://app.test/account/ada' },
});
const server = http.createServer((req, res) => {
  req.on('data', () => {});
  req.on('end', () => {
    const send = (obj) =>
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (req.url.endsWith('/signinWithPassword')) return send({ auth: auth(), accessToken: token(), refreshToken: 'r1' });
    if (!req.url.endsWith('/validateToken')) return send(null);
    validateCalls.push(Date.now());
    const mode = answers.length ? answers.shift() : fallback;
    switch (mode) {
      case 'ok':
        return send({ auth: auth(), accessToken: token(), refreshToken: 'r2' });
      case 'refused':
        return send({ error: 'Invalid refresh token' });
      case 'empty':
        return send(null);
      case 'retry':
        return send({ error: 'Token decoding error', action: 'retry' });
      case 'rate':
        return send({ error: 'Too many attempts.', action: 'rate_limited', retryAfter: 1 });
      case 'drop':
        return req.socket.destroy();
      default:
        throw new Error(`unknown mode ${mode}`);
    }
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

/** Native token storage, so the page-load check runs and removals are visible. */
const stored = new Map();
before(() => {
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => void stored.set(key, value),
    async (key) => void stored.delete(key)
  );
});
after(() => {
  server.close();
  tokens.setAuthTokenStorageMethods(undefined, undefined, undefined);
});

let current;
let root;
function Probe() {
  current = useAuth();
  return null;
}
async function mount() {
  root = createRoot(document.getElementById('root'));
  await act(async () => {
    root.render(
      React.createElement(
        AppContext.Provider,
        { value: {} },
        React.createElement(ProvideAuth, null, React.createElement(Probe))
      )
    );
  });
}
afterEach(async () => {
  if (root) await act(async () => root.unmount());
  root = undefined;
  client.resetAuthClient();
  answers = [];
  fallback = 'ok';
  validateCalls.length = 0;
  stored.clear();
});

/** Wait (outside act) until `check()` holds, flushing React updates as they arrive. */
async function until(check, timeoutMs = 15000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out');
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 25));
    });
  }
}
const signedIn = () => current?.user?.id === 'https://id.test/ada';
const storedSession = () => stored.set('accessToken', token()).set('refreshToken', 'r1');

for (const mode of ['drop', 'empty', 'retry']) {
  test(`page load: a ${mode} answer keeps the session and the check retries until it is confirmed`, async () => {
    storedSession();
    // Server.call itself makes three attempts on a dropped connection before it throws
    answers = mode === 'drop' ? ['drop', 'drop', 'drop'] : [mode];
    const firstCall = answers.length;
    await mount();
    await until(() => validateCalls.length >= firstCall);
    assert.equal(current.validating, true, 'still checking, not signed out');
    assert.equal(stored.get('refreshToken'), 'r1', 'the stored refresh token is kept');
    await until(signedIn);
    assert.equal(current.validating, false);
    assert.equal(current.userAccount?.id, 'https://app.test/account/ada');
  });
}

test('page load: a rate-limited check waits for retryAfter, then signs in', async () => {
  storedSession();
  answers = ['rate'];
  await mount();
  await until(signedIn);
  assert.ok(validateCalls.length >= 2);
  assert.ok(validateCalls[1] - validateCalls[0] >= 900, 'the retry honours retryAfter (1s)');
  assert.equal(stored.get('refreshToken'), 'r2');
});

test('page load: a refused session signs out at once and forgets the tokens (control)', async () => {
  storedSession();
  answers = ['refused'];
  await mount();
  await until(() => current.validating === false);
  assert.equal(current.user, null);
  assert.equal(current.userAccount, null);
  assert.equal(stored.has('refreshToken'), false, 'a refused session removes the refresh token');
  assert.equal(validateCalls.length, 1, 'no retry after a definite answer');
});

test('page load: when every attempt fails the check ends signed out but keeps the tokens, and coming back online recovers', async () => {
  storedSession();
  fallback = 'empty';
  await mount();
  await until(() => current.validating === false, 20000);
  const attempts = validateCalls.length;
  assert.ok(attempts >= 2 && attempts <= 8, `bounded retries (${attempts})`);
  assert.equal(current.user ?? null, null);
  assert.equal(stored.get('refreshToken'), 'r1', 'tokens survive an unanswered check');
  // no endless loop once it gave up
  await act(async () => new Promise((resolve) => setTimeout(resolve, 600)));
  assert.equal(validateCalls.length, attempts);
  fallback = 'ok';
  await act(async () => {
    window.dispatchEvent(new window.Event('online'));
  });
  await until(signedIn);
});

for (const mode of ['retry', 'rate']) {
  test(`running app: a ${mode} answer to a refresh keeps the session`, async () => {
    await mount();
    await act(async () => {
      await current.signinWithPassword('ada@example.test', 'pw');
    });
    assert.ok(signedIn());
    answers = [mode];
    await act(async () => {
      assert.equal(await client.refreshAccessToken(), false);
    });
    assert.ok(signedIn(), 'still signed in');
    assert.ok(stored.has('refreshToken'), 'refresh token kept');
  });
}

test('running app: a refused refresh still signs out (control)', async () => {
  await mount();
  await act(async () => {
    await current.signinWithPassword('ada@example.test', 'pw');
  });
  answers = ['refused'];
  await act(async () => {
    assert.equal(await client.refreshAccessToken(), false);
  });
  assert.equal(current.user, null);
  assert.equal(stored.has('refreshToken'), false);
});
