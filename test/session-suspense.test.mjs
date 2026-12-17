// Session updates while a lazy Suspense boundary is still dehydrated (review round 8).
// Red-team round 8 (client, 195a6e5): a session change while a Suspense boundary of the page is
// still dehydrated (its lazy chunk not loaded yet). useSyncExternalStore updates are SyncLane;
// the old listener's setState was DefaultLane. Does the boundary lose its server HTML (client
// render with a recoverable error) or show its fallback? LIBDIR selects the build.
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
const token = (who = 'ada') => {
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now, exp: now + 900 })}.sig`;
};
const auth = (who = 'ada', g = who) => ({
  user: { id: `https://id.test/${who}`, givenName: g },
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

function Inner() {
  const a = useAuth();
  return React.createElement('b', null, 'inner:' + (a.user?.givenName ?? 'none'));
}
function Shell() {
  const a = useAuth();
  return React.createElement('i', null, 'shell:' + (a.user?.givenName ?? 'none'));
}
const tree = (ctx, InnerC) =>
  React.createElement(AppContext.Provider, { value: ctx },
    React.createElement(ProvideAuth, null,
      React.createElement('div', null,
        React.createElement(Shell),
        React.createElement(React.Suspense, { fallback: React.createElement('em', null, 'FALLBACK') },
          React.createElement(InnerC)))));
const roots = [];
afterEach(async () => {
  for (const r of roots.splice(0)) await act(async () => r.unmount());
  client.resetAuthClient();
  answer = () => ({ auth: auth(), accessToken: token(), refreshToken: '' });
});
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));

for (const [label, change] of [
  ['known limit: a refresh with new content lands while the boundary is dehydrated', 'content'],
  ['attack: a refresh with the same content lands while the boundary is dehydrated', 'same'],
  ['attack: the refresh scheduled from the page\'s exp (token in its last minute) fires before the chunk loads', 'scheduled'],
  ['control: no session change before the chunk loads', 'none'],
]) {
  test(`RT8-5 ${label}`, async () => {
    const now = Math.floor(Date.now() / 1000);
    const ctx = { requestObject: { auth: change === 'scheduled' ? { ...auth('ada'), iat: now - 870, exp: now + 30 } : auth('ada') } };
    const html = renderToString(tree(ctx, Inner));
    const el = document.getElementById('root');
    el.innerHTML = html;
    let resolveChunk;
    const Lazy = React.lazy(() => new Promise((r) => { resolveChunk = () => r({ default: Inner }); }));
    const errors = [];
    const frames = [];
    const obs = new dom.window.MutationObserver(() => frames.push(el.textContent));
    obs.observe(el, { subtree: true, childList: true, characterData: true });
    const innerB = () => el.querySelector('b');
    await act(async () => {
      roots.push(hydrateRoot(el, tree(ctx, Lazy), { onRecoverableError: (e) => errors.push(String(e.message).slice(0, 140)) }));
    });
    const serverNode = innerB();
    if (change === 'content') answer = () => ({ auth: auth('ada', 'Ada L.'), accessToken: token(), refreshToken: '' });
    if (change === 'content' || change === 'same') await act(async () => { await client.refreshAccessToken(); });
    if (change === 'scheduled') await sleep(1300);
    await sleep(50);
    const mid = el.textContent;
    await act(async () => { resolveChunk(); });
    await sleep(50);
    obs.disconnect();
    const out = { mid, final: el.textContent, keptServerNode: innerB() === serverNode, errors, sawFallback: frames.some((f) => f.includes('FALLBACK')) };
    console.log(`RT8-5 ${label}:`, JSON.stringify(out));
    const g = change === 'content' ? 'Ada L.' : 'ada';
    if (change === 'content') {
      // new content must render on the client (a mismatch React recovers from): it ends right
      assert.equal(out.final, `shell:${g}inner:${g}`);
      return;
    }
    assert.deepEqual({ final: out.final, errors, sawFallback: out.sawFallback }, { final: `shell:${g}inner:${g}`, errors: [], sawFallback: false });
  });
}
