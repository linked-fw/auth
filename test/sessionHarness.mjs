// Shared harness for the client session tests: the BUILT hook (lib/esm) rendered in jsdom
// against a fake auth backend on a local port. Import it first: it sets up the DOM and SITE_ROOT
// before React and server-utils load. Every test starts from a fresh backend, client and storage.
import { after, afterEach } from 'node:test';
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

const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
let issued = 0;
/** An access token for `who`, expiring `lifetime` seconds from now (negative: expired). */
export const token = (who = 'ada', lifetime = 900) => {
  const now = Math.floor(Date.now() / 1000);
  return `${enc({ alg: 'HS256' })}.${enc({ sub: who, iat: now - 1000, exp: now + lifetime, jti: ++issued })}.sig`;
};
/** The subject of an Authorization header; 'none' without one. */
export const subOf = (authorization) => {
  if (!authorization) return 'none';
  try {
    return JSON.parse(Buffer.from(String(authorization).replace(/^Bearer /i, '').split('.')[1], 'base64url')).sub;
  } catch {
    return null;
  }
};
export const auth = (who = 'ada', extra = {}) => ({
  user: { id: `https://id.test/${who}`, givenName: who, ...extra },
  userAccount: { id: `https://app.test/account/${who}` },
});
/** A sign-in's answer for `who`. */
export const signinAnswer = (who) => ({ auth: auth(who), accessToken: token(who), refreshToken: `r-${who}` });

const initialBackend = () => ({
  /** Who a session check or refresh answers for (the session the cookies stand for); null: none. */
  serverUser: 'ada',
  /** Answers for the next validateToken calls: a mode, `{ mode, delay }` or `{ answer }`. */
  answers: [],
  /** The mode once `answers` is empty. */
  fallback: 'ok',
  /** Replaces the `ok` answer: `(sent, force) => answer` (a rotating store, say). */
  ok: undefined,
  /** Every validateToken call: `{ at, sent, force }`. */
  validateCalls: [],
  /** Every RPC method called, in order. */
  calls: [],
  /** What a sign-in answers, from the request body. */
  signin: (body) => signinAnswer(body.includes('bob@') ? 'bob' : 'ada'),
  /** Arguments of every signout call; `signoutMode`: 'ok' (true), 'fail' (false), 'drop'. */
  signouts: [],
  signoutMode: 'ok',
  /** Replaces the signout answer: `(refreshToken) => answer`. */
  signout: undefined,
  /** whoami: the subjects it was called as, answers 401 `unauthorized` times first. */
  whoamiCalls: [],
  whoamiUnauthorized: 0,
  whoamiDelay: 0,
  /** whoami answers ENFORCE_SIGNIN once. */
  whoamiEnforce: false,
  /** What whoami answers a request without an access token: 'ok', '401' or 'enforce'. */
  whoamiAnonymous: 'ok',
});
export const backend = initialBackend();
let actionKey = '__action';

function answerFor(mode, sent, force) {
  switch (mode) {
    case 'ok':
      if (backend.ok) return backend.ok(sent, force);
      return backend.serverUser
        ? { auth: auth(backend.serverUser), accessToken: token(backend.serverUser), refreshToken: 'r2' }
        : { error: 'Invalid refresh token' };
    case 'refused':
      return { error: 'Invalid refresh token' };
    case 'empty':
      return null;
    case 'no-auth':
      return {};
    case 'retry':
      return { error: 'Token decoding error', action: 'retry' };
    case 'rate':
      return { error: 'Too many attempts.', action: 'rate_limited', retryAfter: 1 };
    case 'rate3':
      return { error: 'Too many attempts.', action: 'rate_limited', retryAfter: 3 };
    case 'rate-long':
      return { error: 'Too many attempts.', action: 'rate_limited', retryAfter: 60 };
    case 'rate-garbled':
      return { error: 'Too many attempts.', action: 'rate_limited', retryAfter: 'soon' };
    default:
      throw new Error(`unknown mode ${mode}`);
  }
}

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', async () => {
    const method = req.url.split('/').pop();
    backend.calls.push(method);
    const args = body ? (JSON.parse(body).args ?? []) : [];
    const send = (obj, status = 200) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (/^(signinWithPassword|signinWithCode|signinTemporary|createAccount|signinOAuth|signinDev)$/.test(method)) {
      const answer = backend.signin(body);
      if (answer?.auth) backend.serverUser = answer.auth.user.id.split('/').pop();
      return send(answer);
    }
    if (method === 'signout') {
      backend.signouts.push(args[0]);
      if (backend.signoutMode === 'drop') return req.socket.destroy();
      return send(backend.signout ? backend.signout(args[0]) : backend.signoutMode === 'ok');
    }
    if (method === 'protected') return send({ [actionKey]: 'ENFORCE_SIGNIN', args: [] });
    if (method === 'whoami') {
      const sub = subOf(req.headers.authorization);
      backend.whoamiCalls.push(sub);
      if (backend.whoamiDelay) await new Promise((r) => setTimeout(r, backend.whoamiDelay));
      if (backend.whoamiUnauthorized > 0) {
        backend.whoamiUnauthorized--;
        return send({}, 401);
      }
      const enforce = { [actionKey]: 'ENFORCE_SIGNIN', args: [] };
      if (backend.whoamiEnforce) {
        backend.whoamiEnforce = false;
        return send(enforce);
      }
      if (sub === 'none' && backend.whoamiAnonymous !== 'ok') {
        return backend.whoamiAnonymous === '401' ? send({}, 401) : send(enforce);
      }
      return send({ sub });
    }
    if (method !== 'validateToken') return send(null);
    const [sent, options] = args;
    const force = Boolean(options?.forceRefresh);
    backend.validateCalls.push({ at: Date.now(), sent, force });
    const entry = backend.answers.length ? backend.answers.shift() : backend.fallback;
    const { mode, delay = 0, answer } = typeof entry === 'string' ? { mode: entry } : entry;
    if (mode === 'drop') return req.socket.destroy();
    const result = answer !== undefined ? answer : answerFor(mode, sent, force);
    if (delay) await new Promise((r) => setTimeout(r, delay));
    send(result);
  });
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
process.env.NODE_ENV = 'test';
process.env.SITE_ROOT = `http://127.0.0.1:${server.address().port}`;

export const React = (await import('react')).default;
export const { act } = await import('react');
const { createRoot } = await import('react-dom/client');
const { AppContext } = await import('@_linked/server-utils/components/AppContext');
export const { Server } = await import('@_linked/server-utils/utils/Server');
const { LincdServerProxy } = await import('@_linked/server-utils/utils/LincdServerProxy');
actionKey = LincdServerProxy.RESPONSE_ACTION_KEY;
const libDir = new URL('../lib/esm/', import.meta.url);
export const { ProvideAuth, useAuth } = await import(new URL('hooks/useAuth.js', libDir));
export const client = await import(new URL('utils/authClient.js', libDir));
export const tokens = await import(new URL('utils/token.js', libDir));
export const { packageName } = await import(new URL('package.js', libDir));

// --- token storage: native (both tokens in `stored`) or web (cookies, nothing stored) ----------
export const stored = new Map();
let storage = 'web';
/** Use native (or web) storage in every test of this file, unless a test switches. */
export function storageByDefault(mode) {
  storage = mode;
  if (mode === 'native') nativeStorage();
  else webStorage();
}
export function nativeStorage() {
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => void stored.set(key, value),
    async (key) => void stored.delete(key)
  );
}
export function webStorage() {
  tokens.setAuthTokenStorageMethods(undefined, undefined, undefined);
}
/** Native storage whose operations run in order, each `delayMs` after the one before. */
export function orderedSlowStorage(delayMs) {
  let tail = Promise.resolve();
  const queue = (fn) => (tail = tail.then(() => new Promise((r) => setTimeout(r, delayMs))).then(fn));
  tokens.setAuthTokenStorageMethods(
    (key) => queue(() => stored.get(key)),
    (key, value) => queue(() => void stored.set(key, value)),
    (key) => queue(() => void stored.delete(key))
  );
}
/** Native storage that reads at once and writes or removes `delayMs` later. */
export function slowWritingStorage(delayMs) {
  const later = () => new Promise((r) => setTimeout(r, delayMs));
  tokens.setAuthTokenStorageMethods(
    async (key) => stored.get(key),
    async (key, value) => { await later(); stored.set(key, value); },
    async (key) => { await later(); stored.delete(key); }
  );
}
/** A stored native session; `lifetime` of the access token in seconds (negative: expired). */
export const storedSession = (lifetime = 900) =>
  stored.set('accessToken', token('ada', lifetime)).set('refreshToken', 'r1');
/** The cookie that tells a web client a refresh cookie exists. */
export const setSessionHint = () => (document.cookie = 'linkedAuthSession=1; path=/');

// --- rendering ----------------------------------------------------------------------------------
/** The latest `useAuth()` value of each mounted probe, and how often each rendered. */
export const current = {};
export const renders = {};
/** What each probe rendered: `{ user, validating }` per render. */
export const history = {};
const roots = {};
function Probe({ name, onMount }) {
  const value = useAuth();
  current[name] = value;
  renders[name] = (renders[name] ?? 0) + 1;
  (history[name] ??= []).push({ user: value.user?.id ?? null, validating: value.validating });
  React.useEffect(() => {
    onMount?.(value);
  }, []);
  return null;
}
/**
 * Render `ProvideAuth` with a probe named `name`. `context`: the app context (a server-rendered
 * session is `{ requestObject: { auth } }`); `onMount` runs in the probe's first effect; `strict`
 * wraps it in StrictMode.
 */
export async function mount(name = 'a', { context = {}, onMount, strict = false } = {}) {
  roots[name] = createRoot(document.getElementById('root'));
  const tree = React.createElement(
    AppContext.Provider,
    { value: context },
    React.createElement(ProvideAuth, null, React.createElement(Probe, { name, onMount }))
  );
  await act(async () => {
    roots[name].render(strict ? React.createElement(React.StrictMode, null, tree) : tree);
  });
}
export async function unmount(name = 'a') {
  await act(async () => roots[name].unmount());
  delete roots[name];
}
/** The user id the probe shows, or null. */
export const who = (name = 'a') => current[name]?.user?.id ?? null;
/** The subject of the Authorization header the client sends now, or null. */
export const header = () => {
  const t = client.getCurrentAccessToken();
  return t ? subOf(`Bearer ${t}`) : null;
};
export const sleep = (ms) => act(async () => new Promise((r) => setTimeout(r, ms)));
/** Wait until `check()` holds, flushing React updates as they arrive. */
export async function until(check, timeoutMs = 15000) {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out');
    await sleep(25);
  }
}
/** A server call made as the app makes it; a refused one resolves `{ refused }`. */
export const callWhoami = () =>
  Server.call('@_linked/auth-test', 'whoami').then((r) => r, (e) => ({ refused: String(e.message) }));

afterEach(async () => {
  for (const name of Object.keys(roots)) await unmount(name);
  client.resetAuthClient();
  Object.assign(backend, initialBackend());
  stored.clear();
  for (const store of [current, renders, history]) for (const k of Object.keys(store)) delete store[k];
  document.cookie = 'linkedAuthSession=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  storageByDefault(storage);
});
after(() => {
  server.close();
  webStorage();
});
