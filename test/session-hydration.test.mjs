// Hydrating a provider after the runtime session changed (review round 7).
// Red-team round 7: a second server-rendered root that hydrates after the runtime session became
// known. 4ead913 starts it from the runtime session (validating false, the runtime's user) during
// the HYDRATION render, so it no longer matches the server's HTML. LIBDIR selects the build.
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
const auth = (who = 'ada') => ({
  user: { id: `https://id.test/${who}`, givenName: who },
  userAccount: { id: `https://app.test/account/${who}` },
});
let answer = () => ({ auth: auth(), accessToken: token(), refreshToken: '' });
const server = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(req.url.endsWith('/validateToken') ? answer() : null));
  });
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
process.env.NODE_ENV = 'test';
process.env.SITE_ROOT = `http://127.0.0.1:${server.address().port}`;

const React = (await import('react')).default;
const { act } = await import('react');
const { hydrateRoot } = await import('react-dom/client');
const { renderToString } = await import('react-dom/server');
const { AppContext } = await import('@_linked/server-utils/components/AppContext');
const libDir = new URL('../lib/esm/', import.meta.url);
const { ProvideAuth, useAuth } = await import(new URL('hooks/useAuth.js', libDir));
const client = await import(new URL('utils/authClient.js', libDir));
console.log('lib under test:', libDir.href);
after(() => server.close());

function View() {
  const a = useAuth();
  return React.createElement('span', null, a.validating ? 'loading' : a.user?.id ?? 'signed-out');
}
const tree = (ctx) =>
  React.createElement(AppContext.Provider, { value: ctx },
    React.createElement(ProvideAuth, null, React.createElement(View)));
const roots = [];
afterEach(async () => {
  for (const r of roots.splice(0)) await act(async () => r.unmount());
  client.resetAuthClient();
  document.cookie = 'linkedAuthSession=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
});
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));

// Web page whose access cookie expired (SSR: no auth, a session-hint cookie). Root A's check
// renews the session; root B (an island hydrated later, e.g. on idle/visibility) hydrates then.
for (const [label, late] of [
  ['attack: root B hydrates after root A confirmed the session', true],
  ['control: both roots hydrate before any session is known', false],
]) {
  test(`RT7-2 ${label}: both roots end on the runtime session`, async () => {
    const ctx = { requestObject: {} };
    // the "server" render (runtime session unknown, as in a fresh server process)
    const html = renderToString(tree(ctx));
    document.getElementById('root').innerHTML = html;
    document.getElementById('root2').innerHTML = html;
    document.cookie = 'linkedAuthSession=1';
    const errors = [];
    const opts = { onRecoverableError: (e) => errors.push(String(e.message).slice(0, 160)) };
    await act(async () => { roots.push(hydrateRoot(document.getElementById('root'), tree(ctx), opts)); });
    if (late) await sleep(200); // root A's page-load check confirms ada
    await act(async () => { roots.push(hydrateRoot(document.getElementById('root2'), tree(ctx), opts)); });
    await sleep(200);
    const shown = [document.getElementById('root').textContent, document.getElementById('root2').textContent];
    console.log(`RT7-2 ${label}:`, JSON.stringify({ html, known: client.isRuntimeSessionKnown(), shown, errors }));
    // Known limit for an 'attack' case: a root that hydrates after the session changed renders
    // that session (a fresh mount must never show a user the runtime no longer has, and React
    // cannot tell the two apart), so React reports a recoverable mismatch. Both roots end right.
    assert.deepEqual(shown, ['https://id.test/ada', 'https://id.test/ada']);
    if (!label.startsWith('attack')) assert.deepEqual(errors, []);
  });
}

// Same, server-rendered signed in as ada (the request carried ada's access cookie); ada signs out
// in root A before root B hydrates.
for (const [label, late] of [
  ['attack: ada signed out in root A before root B hydrates', true],
  ['control: root B hydrates first', false],
]) {
  test(`RT7-2b ${label}: both roots end on the runtime session`, async () => {
    const ctx = { requestObject: { auth: auth('ada') } };
    const html = renderToString(tree(ctx));
    document.getElementById('root').innerHTML = html;
    document.getElementById('root2').innerHTML = html;
    const errors = [];
    const opts = { onRecoverableError: (e) => errors.push(String(e.message).slice(0, 160)) };
    let a;
    function Grab() { a = useAuth(); return React.createElement(View); }
    const treeA = React.createElement(AppContext.Provider, { value: ctx },
      React.createElement(ProvideAuth, null, React.createElement(Grab)));
    await act(async () => { roots.push(hydrateRoot(document.getElementById('root'), treeA, opts)); });
    if (!late) await act(async () => { roots.push(hydrateRoot(document.getElementById('root2'), tree(ctx), opts)); });
    // undoSignin path (no reload): the server refuses a refresh
    answer = () => ({ error: 'Invalid refresh token' });
    await act(async () => { await client.refreshAccessToken(); });
    answer = () => ({ auth: auth(), accessToken: token(), refreshToken: '' });
    if (late) await act(async () => { roots.push(hydrateRoot(document.getElementById('root2'), tree(ctx), opts)); });
    await sleep(100);
    const shown = [document.getElementById('root').textContent, document.getElementById('root2').textContent];
    console.log(`RT7-2b ${label}:`, JSON.stringify({ html, shown, errors }));
    // known limit, as above: the late root ends signed out, with a recoverable mismatch
    assert.deepEqual(shown, ['signed-out', 'signed-out']);
    if (!label.startsWith('attack')) assert.deepEqual(errors, []);
  });
}
