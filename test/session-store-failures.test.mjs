// What validateToken answers when a store read fails (independent review round 2).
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
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt2-auth-'));
fs.mkdirSync(path.join(workDir, 'data'));
process.chdir(workDir);

const libDir = new URL('../lib/esm/', import.meta.url);
const { Auth } = await import(new URL('utils/auth.js', libDir));
const { default: AuthBackendProvider } = await import(new URL('backend.js', libDir));
const sessions = await import(new URL('utils/sessions.js', libDir));

const PERSON = { id: 'https://id.test/person/ada' };
const ACCOUNT = { id: 'https://app.test/account/ada', email: 'ada@example.test', accountOf: PERSON };
let accountReads = 0;
let accountFailsOnce = false;
const fakeLincdServer = { callGenericBackendProvidersMethod: async () => {} };
class TestProvider extends AuthBackendProvider {
  async loadAccountForSession(id) {
    accountReads++;
    if (accountFailsOnce) { accountFailsOnce = false; throw new Error('store blip'); }
    return id === ACCOUNT.id ? { ...ACCOUNT } : null;
  }
  async loadUserForSession() { return { ...PERSON }; }
}
const BODY = { 'x-linked-auth-transport': 'body' };
const provider = (headers = {}) =>
  serving(new TestProvider(null, fakeLincdServer), { headers: { ...BODY, ...headers }, cookies: {} });
const signin = () => Auth.onSigninSuccessful(provider(), { ...PERSON }, { ...ACCOUNT });

let store;
let errSpy, warnSpy;
beforeEach(() => {
  store = new sessions.MemoryRefreshSessionStore();
  sessions.setRefreshSessionStore(store);
  accountFailsOnce = false;
  errSpy = mock.method(console, 'error', () => {});
  warnSpy = mock.method(console, 'warn', () => {});
});
afterEach(() => { errSpy.mock.restore(); warnSpy.mock.restore(); });

// RT2-7: a VALID access token is answered `retry` (no session) when the optional refresh-token
// expiry lookup fails: the client then shows the user signed out after its retries.
test('RT2-7 attack: valid access token + failing expiry lookup is still confirmed', async () => {
  const { accessToken, refreshToken } = await signin();
  store.findByTokenHash = async () => { throw new Error('session store blip'); };
  const answer = await provider({ authorization: `Bearer ${accessToken}` }).validateToken(refreshToken);
  assert.ok(answer.auth && answer.accessToken,
    `a verified access token should confirm the session, got ${JSON.stringify(answer)}`);
});
test('RT2-7 control: valid access token, store healthy: confirmed', async () => {
  const { accessToken, refreshToken } = await signin();
  const answer = await provider({ authorization: `Bearer ${accessToken}` }).validateToken(refreshToken);
  assert.ok(answer.auth && answer.accessToken);
});

// RT2-8: a transient failure (one failed account read) must not end the session.
test('RT2-8 control: the same token asked again 500 ms later (the load check\'s first pause) refreshes', async () => {
  const { refreshToken } = await signin();
  accountFailsOnce = true;
  await provider().validateToken(refreshToken, { forceRefresh: true });
  await new Promise((r) => setTimeout(r, 500));
  const again = await provider().validateToken(refreshToken, { forceRefresh: true });
  assert.ok(again.accessToken && again.refreshToken, `grace-window retry: ${JSON.stringify(again)}`);
});

// A store failure while the refresh builds its answer replaces nothing: the client's retry works
// even after the reuse grace window. A token that WAS replaced and is presented after the window
// is still reuse.
test('store failure during a refresh: the same token refreshes a minute later', async () => {
  const { refreshToken } = await signin();
  accountFailsOnce = true;
  const failed = await provider().validateToken(refreshToken, { forceRefresh: true });
  assert.equal(failed.action, 'retry', JSON.stringify(failed));
  const later = await sessions.rotateRefreshToken(refreshToken, new Date(Date.now() + 60_000));
  assert.equal(later.ok, true, JSON.stringify(later));
});
test('store failure during a refresh: control, a replaced token a minute later is reuse', async () => {
  const { refreshToken } = await signin();
  const ok = await provider().validateToken(refreshToken, { forceRefresh: true });
  assert.ok(ok.refreshToken && ok.refreshToken !== refreshToken);
  const later = await sessions.rotateRefreshToken(refreshToken, new Date(Date.now() + 60_000));
  assert.deepEqual(later, { ok: false, reason: 'reused' });
});
test('two refreshes with one token: the first fails before replacing it, the second succeeds', async () => {
  const { refreshToken } = await signin();
  accountFailsOnce = true;
  const [first, second] = await Promise.all([
    provider().validateToken(refreshToken, { forceRefresh: true }),
    provider().validateToken(refreshToken, { forceRefresh: true }),
  ]);
  assert.equal(first.action, 'retry', JSON.stringify(first));
  assert.ok(second.accessToken && second.refreshToken, JSON.stringify(second));
});
