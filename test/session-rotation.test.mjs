// A refresh replaces its token only after everything else succeeded: a failure before that
// answers `retry` and leaves the token valid, however late the client retries. Refreshes of one
// token in one process are queued; a refusal in `prepare` revokes the session. Server side,
// against an in-memory refresh token store.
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
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-rotation-'));
fs.mkdirSync(path.join(workDir, 'data'));
process.chdir(workDir);

const libDir = new URL('../lib/esm/', import.meta.url);
const { Auth } = await import(new URL('utils/auth.js', libDir));
const { default: AuthBackendProvider } = await import(new URL('backend.js', libDir));
const sessions = await import(new URL('utils/sessions.js', libDir));

const PERSON = { id: 'https://id.test/person/ada' };
const ACCOUNT = { id: 'https://app.test/account/ada', email: 'ada@example.test', accountOf: PERSON };
let accountGone = false;
let accountDelay = 0;
let accountReads = 0;
/** Runs on every account read (`n`: its number): throw to fail it, return a value to answer it. */
let onAccountRead = null;
const fakeLincdServer = { callGenericBackendProvidersMethod: async () => {} };
class TestProvider extends AuthBackendProvider {
  async loadAccountForSession(id) {
    accountReads++;
    if (onAccountRead) {
      const answer = await onAccountRead(accountReads);
      if (answer !== undefined) return answer;
    }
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
const aMinuteLater = () => new Date(Date.now() + 60_000);
const failOnce = () => (onAccountRead = (n) => { if (n === 1) throw new Error('store blip'); });

let store;
const active = () => [...store.records.values()].filter((r) => !r.revokedAt && r.expiresAt > new Date());
const snapshot = () => JSON.stringify([...store.records.values()]);
const inFlight = () => globalThis[Symbol.for('@_linked/auth:sessions')]?.inFlight;
let consoleSpies = [];
beforeEach(() => {
  store = new sessions.MemoryRefreshSessionStore();
  sessions.setRefreshSessionStore(store);
  accountGone = false; accountDelay = 0; accountReads = 0; onAccountRead = null;
  consoleSpies = [mock.method(console, 'error', () => {}), mock.method(console, 'warn', () => {})];
});
afterEach(() => consoleSpies.forEach((spy) => spy.mock.restore()));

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
/** The successors written to the record of the only active token (each `replacedBy`). */
function replacementsOfActiveToken() {
  const original = active()[0].tokenHash;
  const update = store.update.bind(store);
  const replacements = [];
  store.update = async (record, patch) => {
    if (record.tokenHash === original && patch.replacedBy) replacements.push(patch.replacedBy);
    return update(record, patch);
  };
  return replacements;
}

// --- a failure before the token is replaced -----------------------------------------------------

test('a store failure while building the session answers retry; the same token refreshes a minute later', async () => {
  const { refreshToken } = await signin();
  failOnce();
  const failed = await refresh(refreshToken);
  assert.equal(failed.action, 'retry');
  const later = await sessions.rotateRefreshToken(refreshToken, aMinuteLater());
  assert.equal(later.ok, true, JSON.stringify(later));
});

test('control: a token that was replaced is reuse a minute later', async () => {
  const { refreshToken } = await signin();
  const ok = await refresh(refreshToken);
  assert.ok(ok.refreshToken && ok.refreshToken !== refreshToken);
  assert.deepEqual(await sessions.rotateRefreshToken(refreshToken, aMinuteLater()), { ok: false, reason: 'reused' });
});

test('the same token asked again after the first pause of the page-load check refreshes', async () => {
  const { refreshToken } = await signin();
  failOnce();
  await refresh(refreshToken);
  await new Promise((r) => setTimeout(r, 500));
  const again = await refresh(refreshToken);
  assert.ok(again.accessToken && again.refreshToken, JSON.stringify(again));
});

test('a failure after the token was replaced answers retry; a retry within the grace window works', async () => {
  const { refreshToken } = await signin();
  const setAuthentication = Auth.setAuthentication;
  let thrown = false;
  Auth.setAuthentication = function (req, a) {
    if (!thrown && a?.sid) { thrown = true; throw new Error('failure after the token was replaced'); }
    return setAuthentication.call(this, req, a);
  };
  try {
    assert.equal((await refresh(refreshToken)).action, 'retry');
    const second = await refresh(refreshToken);
    assert.ok(second.accessToken && second.refreshToken, JSON.stringify(second));
    // after the window it is reuse: the one case left to the grace window
    assert.deepEqual(await sessions.rotateRefreshToken(refreshToken, aMinuteLater()), { ok: false, reason: 'reused' });
  } finally {
    Auth.setAuthentication = setAuthentication;
  }
});

for (const [label, lookupFails] of [['fails', true], ['works (control)', false]]) {
  test(`a valid access token is confirmed when the refresh token expiry lookup ${label}`, async () => {
    const { accessToken, refreshToken } = await signin();
    if (lookupFails) store.findByTokenHash = async () => { throw new Error('session store blip'); };
    const answer = await provider({ authorization: `Bearer ${accessToken}` }).validateToken(refreshToken);
    assert.ok(answer.auth && answer.accessToken, JSON.stringify(answer));
  });
}

test('prepare that throws on the grace path stores no new token', async () => {
  const { refreshToken } = await signin();
  await refresh(refreshToken);
  const size = store.records.size;
  await assert.rejects(sessions.rotateRefreshToken(refreshToken, new Date(), async () => { throw new Error('x'); }));
  assert.equal(store.records.size, size);
});

// --- refusals ------------------------------------------------------------------------------------

test('an account that is gone refuses the refresh and revokes the session', async () => {
  const { refreshToken } = await signin();
  accountGone = true;
  const answer = await refresh(refreshToken);
  assert.equal(answer.error, 'Invalid refresh token');
  assert.equal(answer.action, undefined);
  assert.equal(active().length, 0);
});

test('an account that is gone while revoking fails: retry, and nothing written', async () => {
  const { refreshToken } = await signin();
  const before = snapshot();
  accountGone = true;
  store.findBySessionId = async () => { throw new Error('store blip on revoke'); };
  const answer = await refresh(refreshToken);
  assert.equal(answer.action, 'retry', JSON.stringify(answer));
  assert.equal(snapshot(), before);
});

test('an idle session is refused before prepare runs, and revoked', async () => {
  const { refreshToken } = await signin();
  const limits = sessions.getSessionLimits();
  sessions.setSessionLimits({ idleTtl: 1 });
  try {
    for (const r of store.records.values()) r.lastUsedAt = new Date(Date.now() - 5_000);
    assert.equal((await refresh(refreshToken)).error, 'Invalid refresh token');
    assert.equal(accountReads, 0, 'prepare must not run for a refused token');
    assert.equal(active().length, 0);
  } finally {
    sessions.setSessionLimits(limits);
  }
});

test('a reused token after the grace window is refused before prepare runs', async () => {
  const { refreshToken } = await signin();
  assert.ok((await refresh(refreshToken)).refreshToken);
  accountReads = 0;
  const late = await sessions.rotateRefreshToken(refreshToken, aMinuteLater(), async () => { accountReads++; return 1; });
  assert.deepEqual(late, { ok: false, reason: 'reused' });
  assert.equal(accountReads, 0);
});

// --- concurrent refreshes of one token -----------------------------------------------------------

for (const n of [2, 3]) {
  test(`${n} concurrent refreshes, the first fails before replacing: the token is replaced once`, async () => {
    const { refreshToken } = await signin();
    failNextCreate();
    const replacements = replacementsOfActiveToken();
    const answers = await Promise.all(Array.from({ length: n }, () => refresh(refreshToken)));
    assert.equal(answers[0].action, 'retry');
    assert.ok(answers.slice(1).every((a) => a.refreshToken), JSON.stringify(answers));
    assert.equal(replacements.length, 1);
  });
}

test('two concurrent refreshes, the first fails while building the session: the second succeeds', async () => {
  const { refreshToken } = await signin();
  failOnce();
  const [first, second] = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
  assert.equal(first.action, 'retry');
  assert.ok(second.accessToken && second.refreshToken, JSON.stringify(second));
});

for (const n of [6, 1]) {
  test(`${n} concurrent refresh${n === 1 ? '' : 'es'}: each answered in order, one replacement, the queue emptied`, async () => {
    const { refreshToken } = await signin();
    const replacements = replacementsOfActiveToken();
    accountDelay = 10;
    const order = [];
    const answers = await Promise.all(
      Array.from({ length: n }, (_, i) => refresh(refreshToken).then((a) => (order.push(i), a)))
    );
    assert.ok(answers.every((a) => a.accessToken && a.refreshToken));
    assert.equal(new Set(answers.map((a) => a.refreshToken)).size, n);
    assert.deepEqual(order, [...Array(n).keys()]);
    assert.equal(replacements.length, 1);
    assert.equal(inFlight()?.size ?? 0, 0);
  });
}

test('a waiter in the middle fails: it gets retry, the next one is answered', async () => {
  const { refreshToken } = await signin();
  onAccountRead = (n) => { if (n === 2) throw new Error('blip'); };
  const [a, b, c] = await Promise.all([refresh(refreshToken), refresh(refreshToken), refresh(refreshToken)]);
  assert.ok(a.accessToken);
  assert.equal(b.action, 'retry');
  assert.ok(c.accessToken, JSON.stringify(c));
  assert.equal(inFlight()?.size ?? 0, 0);
});

test('the waiter takes the grace path: a fresh token in the same session, its own session built', async () => {
  const { refreshToken } = await signin();
  accountDelay = 30;
  const [a, b] = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
  assert.ok(a.refreshToken && b.refreshToken && a.refreshToken !== b.refreshToken);
  assert.equal(accountReads, 2);
  const sid = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString()).sid;
  assert.equal(sid(a.accessToken), sid(b.accessToken));
});

for (const [label, gone] of [
  ['the account is gone for the waiter: refused, the whole session revoked', true],
  ['control: the account is still there: both answered', false],
]) {
  test(`grace path: ${label}`, async () => {
    const { refreshToken } = await signin();
    onAccountRead = (n) => (gone && n === 2 ? null : undefined);
    const [a, b] = await Promise.all([refresh(refreshToken), refresh(refreshToken)]);
    assert.ok(a.accessToken);
    if (gone) {
      assert.deepEqual(
        { error: b.error, action: b.action, accessToken: b.accessToken },
        { error: 'Invalid refresh token', action: undefined, accessToken: undefined }
      );
      assert.equal(active().length, 0);
      assert.ok(!(await refresh(a.refreshToken)).accessToken, 'the successor is revoked too');
    } else {
      assert.ok(b.accessToken);
      assert.equal(active().length, 2);
    }
  });
}

test('grace path: a refusal whose revocation fails answers retry and writes nothing', async () => {
  const { refreshToken } = await signin();
  await refresh(refreshToken);
  const before = snapshot();
  accountGone = true;
  store.findBySessionId = async () => { throw new Error('store blip on revoke'); };
  const answer = await refresh(refreshToken);
  assert.equal(answer.action, 'retry', JSON.stringify(answer));
  assert.equal(snapshot(), before);
});
