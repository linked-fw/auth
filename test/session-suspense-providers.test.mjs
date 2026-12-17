// Default-priority session updates with nested providers and two roots (review round 9).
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

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div><div id="root2"></div></body></html>', { url: 'http://localhost/' });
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

const P = (children) => React.createElement(ProvideAuth, null, children);
const boundary = (InnerC) => React.createElement(React.Suspense, { fallback: React.createElement('em', null, 'FALLBACK') }, React.createElement(InnerC));
// layout: 'nested' = two ProvideAuth nested in one root; each wraps a shell and a lazy boundary
const tree = (ctx, InnerC, strict) => {
  const t = React.createElement(AppContext.Provider, { value: ctx },
    P(React.createElement('div', null, React.createElement(Shell), boundary(InnerC),
      P(React.createElement('section', null, React.createElement(Shell), boundary(InnerC))))));
  return strict ? React.createElement(React.StrictMode, null, t) : t;
};
const roots = [];
afterEach(async () => {
  for (const r of roots.splice(0)) await act(async () => r.unmount());
  client.resetAuthClient();
  answer = () => ({ auth: auth(), accessToken: token(), refreshToken: '' });
});
const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));

for (const layout of ['nested', 'two-roots']) for (const strict of [false, true]) for (const change of ['same', 'content', 'none']) {
  const label = `${layout}${strict ? ' StrictMode' : ''} ${change === 'same' ? 'attack: same-content refresh while dehydrated' : change === 'content' ? 'known limit: new content' : 'control: no change'}`;
  test(`RT9-5 ${label}`, async () => {
    const ctx = { requestObject: { auth: auth('ada') } };
    const els = layout === 'nested' ? [document.getElementById('root')] : [document.getElementById('root'), document.getElementById('root2')];
    for (const el of els) el.innerHTML = renderToString(tree(ctx, Inner, false));
    const resolvers = [];
    const Lazy = React.lazy(() => new Promise((r) => { resolvers.push(() => r({ default: Inner })); }));
    const errors = []; const frames = [];
    const obs = els.map((el) => { const o = new dom.window.MutationObserver(() => frames.push(el.textContent)); o.observe(el, { subtree: true, childList: true, characterData: true }); return o; });
    const serverNodes = els.flatMap((el) => [...el.querySelectorAll('b')]);
    await act(async () => {
      for (const el of els) roots.push(hydrateRoot(el, tree(ctx, Lazy, strict), { onRecoverableError: (e) => errors.push(String(e.message).slice(0, 120)) }));
    });
    if (change === 'content') answer = () => ({ auth: auth('ada', 'Ada L.'), accessToken: token(), refreshToken: '' });
    if (change !== 'none') await act(async () => { await client.refreshAccessToken(); });
    await sleep(50);
    await act(async () => { for (const r of resolvers) r(); });
    await sleep(50);
    obs.forEach((o) => o.disconnect());
    const finalNodes = els.flatMap((el) => [...el.querySelectorAll('b')]);
    const kept = serverNodes.length === finalNodes.length && serverNodes.every((n, i) => n === finalNodes[i]);
    const g = change === 'content' ? 'Ada L.' : 'ada';
    const out = { final: els.map((e) => e.textContent), kept, errors, sawFallback: frames.some((f) => f.includes('FALLBACK')) };
    console.log(`RT9-5 ${label}:`, JSON.stringify(out));
    const want = `shell:${g}inner:${g}shell:${g}inner:${g}`;
    assert.ok(out.final.every((f) => f === want), JSON.stringify(out.final));
    if (change !== 'content') assert.deepEqual({ kept, errors, sawFallback: out.sawFallback }, { kept: true, errors: [], sawFallback: false });
  });
}
