// Concurrent refreshes of one token and refusals on the grace path (review round 6).
// Red-team round 6 (server): the per-token queue and refusals in prepare. Harness from session-rotation-server.
import { test, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serving } from './serving.mjs';

process.env.NODE_ENV = 'test';
process.env.SITE_ROOT = 'https://app.test';
process.env.JWT_SECRET = 'unit-test-secret-unit-test-secret';
process.env.SESSION_SECRET = 'unit-test-session-secret';
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt5-auth-'));
fs.mkdirSync(path.join(workDir, 'data'));
process.chdir(workDir);

const libDir = new URL('../lib/esm/', import.meta.url);
const { Auth } = await import(new URL('utils/auth.js', libDir));
const { default: AuthBackendProvider } = await import(new URL('backend.js', libDir));
const sessions = await import(new URL('utils/sessions.js', libDir));
const { hashRefreshToken } = await import(new URL('utils/tokens.js', libDir)).catch(() => ({}));

const PERSON = { id: 'https://id.test/person/ada' };
const ACCOUNT = { id: 'https://app.test/account/ada', email: 'ada@example.test', accountOf: PERSON };
let accountGone = false;
let accountDelay = 0;
let accountReads = 0;
let hook = null;
const fakeLincdServer = { callGenericBackendProvidersMethod: async () => {} };
class TestProvider extends AuthBackendProvider {
  async loadAccountForSession(id) {
    accountReads++;
    if (hook) { const r = await hook(accountReads, this.request?.headers?.['x-n']); if (r !== undefined) return r; }
    if (accountDelay) await new Promise((r) => setTimeout(r, accountDelay));
    if (accountGone) return null;
    return id === ACCOUNT.id ? { ...ACCOUNT } : null;
  }
  async loadUserForSession() { return { ...PERSON }; }
}
const BODY = { 'x-linked-auth-transport': 'body' };
const provider = (headers = {}) =>
  serving(new TestProvider(null, fakeLincdServer), { headers: { ...BODY, ...headers }, cookies: {} });
const signin = () => Auth.onSigninSuccessful(provider(), { ...PERSON }, { ...ACCOUNT });
const refresh = (t, n) => provider(n ? { 'x-n': n } : {}).validateToken(t, { forceRefresh: true });
const active = (store) =>
  [...store.records.values()].filter((r) => !r.revokedAt && r.expiresAt > new Date());

let store, errSpy, warnSpy;
beforeEach(() => {
  store = new sessions.MemoryRefreshSessionStore();
  sessions.setRefreshSessionStore(store);
  accountGone = false; accountDelay = 0; accountReads = 0; hook = null;
  errSpy = mock.method(console, 'error', () => {});
  warnSpy = mock.method(console, 'warn', () => {});
});
afterEach(() => { errSpy.mock.restore(); warnSpy.mock.restore(); });

/** Make the next store.create fail (after a delay, so the first refresh stays in flight). */
function failNextCreate(delay = 60) {
  const create = store.create.bind(store);
  let failed = false;
  store.create = async (record) => {
    if (!failed) {
      failed = true;
      await new Promise((r) => setTimeout(r, delay));
      throw new Error('store blip on create');
    }
    return create(record);
  };
}
/** Count the commits (update with replacedBy) on one record. */
function countCommits(tokenHashOf) {
  const update = store.update.bind(store);
  const commits = [];
  store.update = async (record, patch) => {
    if (record.tokenHash === tokenHashOf && patch.replacedBy) commits.push(patch.replacedBy);
    return update(record, patch);
  };
  return commits;
}
const hashOf = (store, raw) =>
  [...store.records.values()].find((r) => !r.replacedBy && !r.revokedAt)?.tokenHash;

const inFlight = () => globalThis[Symbol.for('@_linked/auth:sessions')]?.inFlight;
const within = (p, ms) => Promise.race([p.then((v) => ({ done: true, v })), new Promise((r) => setTimeout(() => r({ done: false }), ms))]);

// RT6-S1: a chain of 6 concurrent refreshes of one token: each answered, one commit, map emptied.
for (const n of [6, 1]) {
  test(`RT6-S1 ${n === 1 ? 'control: one refresh' : 'chain of ' + n}: answered in order, one commit, queue emptied`, async () => {
    const { refreshToken } = await signin();
    const commits = countCommits(hashOf(store, refreshToken));
    accountDelay = 10;
    const order = [];
    const answers = await Promise.all(
      Array.from({ length: n }, (_, i) => refresh(refreshToken).then((a) => (order.push(i), a)))
    );
    assert.ok(answers.every((a) => a.accessToken && a.refreshToken), JSON.stringify(answers.map((a) => a.error)));
    assert.equal(new Set(answers.map((a) => a.refreshToken)).size, n);
    assert.deepEqual(order, [...Array(n).keys()]);
    assert.equal(commits.length, 1);
    assert.equal(inFlight()?.size ?? 0, 0, 'the in-flight map still holds the token');
  });
}

// (A refresh whose store call never returns holds up later refreshes of the same token: only a
// timeout would help, and the hung request itself would not be answered either. Not tested.)

test('RT6-S3 middle waiter throws: retry for it, the next one is answered', async () => {
  const { refreshToken } = await signin();
  hook = (n) => { if (n === 2) throw new Error('blip'); };
  const [a, b, c] = await Promise.all([refresh(refreshToken), refresh(refreshToken), refresh(refreshToken)]);
  assert.ok(a.accessToken);
  assert.equal(b.action, 'retry');
  assert.ok(c.accessToken, JSON.stringify(c));
  assert.equal(inFlight()?.size ?? 0, 0);
});

// RT6-S4: grace-path refusal: the first request rotated, then the account is gone for the waiter:
// refused (no action), and the whole session is revoked, the first request's successor included.
for (const [label, gone] of [['attack: account gone for the waiter', true], ['control: account still there', false]]) {
  test(`RT6-S4 ${label}`, async () => {
    const { refreshToken } = await signin();
    hook = (n) => (gone && n === 2 ? null : undefined);
    const [a, b] = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
    assert.ok(a.accessToken);
    if (gone) {
      assert.deepEqual({ error: b.error, action: b.action, at: b.accessToken }, { error: 'Invalid refresh token', action: undefined, at: undefined });
      assert.equal(active(store).length, 0, 'a token of the refused session is still active');
      const again = await refresh(a.refreshToken);
      assert.ok(!again.accessToken, 'the successor still refreshes');
    } else {
      assert.ok(b.accessToken);
      assert.equal(active(store).length, 2);
    }
  });
}

// RT6-S5: grace-path refusal with revokeSession failing: retry, and nothing written.
test('RT6-S5 grace-path refusal + revoke fails: retry, store unchanged', async () => {
  const { refreshToken } = await signin();
  await refresh(refreshToken);
  const before = JSON.stringify([...store.records.values()]);
  accountGone = true;
  const orig = store.findBySessionId;
  store.findBySessionId = async () => { throw new Error('store blip on revoke'); };
  try {
    const answer = await refresh(refreshToken);
    assert.equal(answer.action, 'retry', JSON.stringify(answer));
    assert.equal(JSON.stringify([...store.records.values()]), before);
  } finally { store.findBySessionId = orig; }
});
