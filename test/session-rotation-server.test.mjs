// Refresh-token rotation on the server under store failures and concurrency (review round 5).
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
const fakeLincdServer = { callGenericBackendProvidersMethod: async () => {} };
class TestProvider extends AuthBackendProvider {
  async loadAccountForSession(id) {
    accountReads++;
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
const refresh = (t) => provider().validateToken(t, { forceRefresh: true });
const active = (store) =>
  [...store.records.values()].filter((r) => !r.revokedAt && r.expiresAt > new Date());

let store, errSpy, warnSpy;
beforeEach(() => {
  store = new sessions.MemoryRefreshSessionStore();
  sessions.setRefreshSessionStore(store);
  accountGone = false; accountDelay = 0; accountReads = 0;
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

// RT5-1: single flight covers only the second request. The first fails (before replacing), the
// second and third then both run the normal path concurrently and both replace the same record.
test('RT5-1 attack: three concurrent refreshes, the first fails: one normal-path replacement', async () => {
  const { refreshToken } = await signin();
  const original = hashOf(store, refreshToken);
  failNextCreate();
  const commits = countCommits(original);
  const answers = await Promise.all([refresh(refreshToken), refresh(refreshToken), refresh(refreshToken)]);
  assert.ok(commits.length <= 1,
    `the old record was replaced ${commits.length} times (replacedBy overwritten); active tokens: ${active(store).length}`);
});
test('RT5-1 control: two concurrent refreshes, the first fails: the second replaces once', async () => {
  const { refreshToken } = await signin();
  const original = hashOf(store, refreshToken);
  failNextCreate();
  const commits = countCommits(original);
  const answers = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
  assert.equal(answers[0].action, 'retry');
  assert.ok(answers[1].refreshToken, JSON.stringify(answers[1]));
  assert.equal(commits.length, 1);
  assert.equal(active(store).length, 1);
});

// RT5-2: account gone and revokeSession failing: the answer is `retry`, but the token was
// already replaced (an unsent active token in the family, the presented one revoked).
test('RT5-2 attack: account gone + revoke fails: retry answer leaves the token state unchanged', async () => {
  const { refreshToken } = await signin();
  const before = JSON.stringify([...store.records.values()]);
  accountGone = true;
  store.findBySessionId = async () => { throw new Error('store blip on revoke'); };
  const answer = await refresh(refreshToken);
  const after = JSON.stringify([...store.records.values()]);
  if (answer.action === 'retry') {
    assert.equal(after, before,
      `answered retry, but the store changed: ${store.records.size} records, ${active(store).length} active (the unsent replacement)`);
  } else {
    assert.ok(!answer.accessToken, 'a refusal');
  }
});
test('RT5-2 control: account gone, healthy store: refused, whole family revoked', async () => {
  const { refreshToken } = await signin();
  accountGone = true;
  const answer = await refresh(refreshToken);
  assert.equal(answer.error, 'Invalid refresh token');
  assert.equal(answer.action, undefined);
  assert.equal(active(store).length, 0);
});

// RT5-3: a failure AFTER the commit (setAuthentication throws) answers retry; the retry within the
// grace window works; after the window it is reuse (documented residual).
test('RT5-3 post-commit failure: retry answered, immediate retry succeeds (grace path)', async () => {
  const { refreshToken } = await signin();
  const orig = Auth.setAuthentication;
  let thrown = false;
  Auth.setAuthentication = function (req, a) {
    if (!thrown && a?.sid) { thrown = true; throw new Error('boom after commit'); }
    return orig.call(this, req, a);
  };
  try {
    const first = await refresh(refreshToken);
    assert.equal(first.action, 'retry', JSON.stringify(first));
    const second = await refresh(refreshToken);
    assert.ok(second.accessToken && second.refreshToken, JSON.stringify(second));
    const late = await sessions.rotateRefreshToken(refreshToken, new Date(Date.now() + 60_000));
    assert.deepEqual(late, { ok: false, reason: 'reused' }, 'documented residual: >30 s is reuse');
  } finally { Auth.setAuthentication = orig; }
});

// RT5-4: prepare does not run (no account load, no hooks) on refusals; idle refusal still revokes.
test('RT5-4 idle session: refused before prepare, family revoked', async () => {
  const { refreshToken } = await signin();
  const limits = sessions.getSessionLimits();
  sessions.setSessionLimits({ idleTtl: 1 });
  try {
    for (const r of store.records.values()) r.lastUsedAt = new Date(Date.now() - 5_000);
    const answer = await refresh(refreshToken);
    assert.equal(answer.error, 'Invalid refresh token');
    assert.equal(accountReads, 0, 'prepare must not run for a refused token');
    assert.equal(active(store).length, 0);
  } finally { sessions.setSessionLimits(limits); }
});
test('RT5-4 reuse after the window: refused without prepare', async () => {
  const { refreshToken } = await signin();
  const ok = await refresh(refreshToken);
  accountReads = 0;
  const late = await sessions.rotateRefreshToken(refreshToken, new Date(Date.now() + 60_000), async () => { accountReads++; return 1; });
  assert.deepEqual(late, { ok: false, reason: 'reused' });
  assert.equal(accountReads, 0);
  assert.ok(ok.refreshToken);
});

// RT5-5: the waiter takes the grace path and gets a consistent session (same sid, own prepare).
test('RT5-5 concurrent pair, first succeeds: second gets a fresh token in the same session', async () => {
  const { refreshToken } = await signin();
  accountDelay = 30;
  const [a, b] = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
  assert.ok(a.refreshToken && b.refreshToken && a.refreshToken !== b.refreshToken);
  assert.equal(accountReads, 2, 'each request builds its own session');
  const sid = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString()).sid;
  assert.equal(sid(a.accessToken), sid(b.accessToken));
});

// RT5-6: prepare throwing on the grace path writes nothing.
test('RT5-6 grace path + prepare fails: no new token stored', async () => {
  const { refreshToken } = await signin();
  await refresh(refreshToken);
  const size = store.records.size;
  await assert.rejects(sessions.rotateRefreshToken(refreshToken, new Date(), async () => { throw new Error('x'); }));
  assert.equal(store.records.size, size);
});
