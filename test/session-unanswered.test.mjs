// Only a refused session signs the user out. A check or refresh without an answer (a dropped
// request, an empty answer, a rate limit, a failure on the server) keeps the session and its
// tokens: the page-load check asks again after two pauses, the running app's refresh on the next
// occasion. Three refreshes in a row answered without a session, once the token has expired, sign
// out. Native client (tokens in storage) unless a test says otherwise.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  act, backend, client, current, mount, unmount, until, sleep, who, stored, storedSession,
  storageByDefault, Server, packageName,
} from './sessionHarness.mjs';

storageByDefault('native');
const ADA = 'https://id.test/ada';
const signedIn = () => who() === ADA;
const at = (i) => backend.validateCalls[i].at;
const online = () => act(async () => { window.dispatchEvent(new window.Event('online')); });
const signinAda = () => act(async () => { await current.a.signinWithPassword('ada@example.test', 'pw'); });

// --- the page-load check -------------------------------------------------------------------------

for (const mode of ['drop', 'empty', 'retry', 'no-auth']) {
  test(`page load: a ${mode} answer keeps the session and the check asks again until confirmed`, async () => {
    storedSession();
    // Server.call itself makes three attempts on a dropped connection before it throws
    backend.answers = mode === 'drop' ? ['drop', 'drop', 'drop'] : [mode];
    const firstCheck = backend.answers.length;
    await mount();
    await until(() => backend.validateCalls.length >= firstCheck);
    assert.equal(current.a.validating, true, 'still checking, not signed out');
    assert.equal(stored.get('refreshToken'), 'r1', 'the stored refresh token is kept');
    await until(signedIn);
    assert.equal(current.a.validating, false);
    assert.equal(current.a.userAccount?.id, 'https://app.test/account/ada');
  });
}

test('page load: a rate-limited check waits for retryAfter, then signs in', async () => {
  storedSession();
  backend.answers = ['rate'];
  await mount();
  await until(signedIn);
  assert.ok(at(1) - at(0) >= 900, 'the retry honours retryAfter (1 s)');
  assert.equal(stored.get('refreshToken'), 'r2');
});

test('page load: a garbled retryAfter still pauses between attempts', async () => {
  storedSession();
  backend.answers = ['rate-garbled'];
  await mount();
  await until(signedIn);
  assert.ok(at(1) - at(0) >= 900, 'the first pause, not back-to-back');
});

test('page load: a refused session signs out at once and forgets the tokens', async () => {
  storedSession();
  backend.answers = ['refused'];
  await mount();
  await until(() => current.a.validating === false);
  assert.equal(current.a.user, null);
  assert.equal(current.a.userAccount, null);
  assert.equal(stored.has('refreshToken'), false);
  assert.equal(backend.validateCalls.length, 1, 'no retry after a definite answer');
});

test('page load: without any answer the check asks three times, then stops and keeps the tokens', async () => {
  storedSession();
  backend.fallback = 'empty';
  await mount();
  await until(() => current.a.validating === false);
  assert.equal(backend.validateCalls.length, 3, 'one check and two retries');
  assert.ok(at(1) - at(0) >= 900, 'the first pause');
  assert.ok(at(2) - at(1) >= 2900, 'the second pause');
  assert.equal(who(), null);
  assert.equal(stored.get('refreshToken'), 'r1');
  await sleep(600);
  assert.equal(backend.validateCalls.length, 3, 'nothing more once it stopped');
});

test('page load: a retryAfter longer than the loading screen waits ends the check at once', async () => {
  storedSession();
  backend.answers = ['rate-long'];
  const started = Date.now();
  await mount();
  await until(() => current.a.validating === false);
  assert.ok(Date.now() - started < 2000, 'not held on the loading screen');
  assert.equal(backend.validateCalls.length, 1);
  assert.equal(stored.get('refreshToken'), 'r1');
});

test('after the check stopped, coming back online with an expired token signs in', async () => {
  storedSession(-5);
  backend.answers = ['rate-long'];
  backend.fallback = 'empty';
  await mount();
  await until(() => current.a.validating === false);
  // the scheduled refresh of the expired token gets no answer either
  await sleep(1200);
  assert.equal(who(), null);
  backend.fallback = 'ok';
  await online();
  await until(signedIn);
});

test('a session confirmed during a pause ends the loading screen at once', async () => {
  storedSession();
  backend.answers = ['rate3'];
  await mount();
  await until(() => backend.validateCalls.length >= 1);
  await sleep(100);
  await act(async () => { assert.equal(await client.refreshAccessToken(), true); });
  assert.equal(who(), ADA);
  await sleep(200);
  assert.equal(current.a.validating, false);
});

for (const [label, appAnswerDelay] of [
  ['answered after the page-load check', 300],
  ['answered first', 0],
]) {
  test(`validateToken() called by the app reports the session when ${label}`, async () => {
    storedSession();
    // first request: the app's (child effects run first); second: the page-load check
    backend.answers = [{ mode: 'ok', delay: appAnswerDelay }, { mode: 'ok', delay: appAnswerDelay ? 0 : 200 }];
    let appResult;
    await mount('a', { onMount: (a) => a.validateToken().then((r) => (appResult = r)) });
    await until(() => appResult !== undefined && current.a.validating === false);
    assert.equal(who(), ADA);
    assert.equal(backend.validateCalls.length, 2);
    assert.ok(appResult, 'the session, not false');
  });
}

// --- the running app's refresh -------------------------------------------------------------------

for (const mode of ['retry', 'rate', 'empty', 'no-auth']) {
  test(`refresh: a ${mode} answer keeps the session`, async () => {
    await mount();
    await signinAda();
    backend.answers = [mode];
    await act(async () => { assert.equal(await client.refreshAccessToken(), false); });
    assert.ok(signedIn(), 'still signed in');
    assert.equal(stored.get('refreshToken'), 'r-ada', 'refresh token kept');
  });
}

test('refresh: a refused one signs out and forgets the tokens', async () => {
  await mount();
  await signinAda();
  backend.answers = ['refused'];
  await act(async () => { assert.equal(await client.refreshAccessToken(), false); });
  assert.equal(current.a.user, null);
  assert.equal(stored.has('refreshToken'), false);
});

for (const [label, sequence, keeps] of [
  ['three answers without a session sign out', ['retry', 'empty', 'retry'], false],
  ['two answers without a session, then a session, keep it', ['retry', 'empty', 'ok'], true],
]) {
  test(`refresh with an expired token: ${label}`, async () => {
    await mount();
    await signinAda();
    client.scheduleRefreshAt(Date.now() - 1000);
    backend.answers = [...sequence];
    const results = [];
    for (const _ of sequence) await act(async () => { results.push(await client.refreshAccessToken()); });
    await sleep(50);
    assert.deepEqual(results, keeps ? [false, false, true] : [false, false, false]);
    assert.equal(who(), keeps ? ADA : null);
    assert.equal(client.isSignedOut(), !keeps);
    assert.equal(backend.signouts.length, keeps ? 0 : 1);
  });
}

test('refresh with a token still valid: three answers without a session keep it', async () => {
  await mount();
  await signinAda();
  backend.answers = ['retry', 'retry', 'retry'];
  for (let i = 0; i < 3; i++) await act(async () => { await client.refreshAccessToken(); });
  assert.equal(who(), ADA);
  assert.equal(backend.signouts.length, 0);
});

test('refresh with an expired token: three that never reach the server (offline) keep it', async () => {
  await mount();
  await signinAda();
  client.scheduleRefreshAt(Date.now() - 1000);
  backend.fallback = 'drop';
  for (let i = 0; i < 3; i++) await act(async () => { await client.refreshAccessToken(); });
  assert.equal(who(), ADA);
  assert.equal(backend.signouts.length, 0);
});

// --- ENFORCE_SIGNIN: a call the server refused as not signed in ----------------------------------

const callProtected = () => act(async () => { await Server.call(packageName, 'protected').catch(() => {}); });

for (const mode of ['retry', 'rate']) {
  test(`ENFORCE_SIGNIN: a refresh answered ${mode} keeps the session`, async () => {
    await mount();
    await signinAda();
    backend.answers = [mode];
    await callProtected();
    await sleep(300);
    assert.equal(backend.signouts.length, 0, 'no sign-out (it would revoke the session)');
    assert.ok(signedIn());
  });
}

test('ENFORCE_SIGNIN: a refused refresh signs out once', async () => {
  await mount();
  await signinAda();
  backend.answers = ['refused'];
  await callProtected();
  await until(() => backend.signouts.length > 0);
  await sleep(200);
  assert.equal(backend.signouts.length, 1);
  assert.equal(current.a.user, null);
});

// --- handlers --------------------------------------------------------------------------------------

const clientState = () => globalThis[Symbol.for('@_linked/auth:authClient')];
const enforceState = () => globalThis[Symbol.for('@_linked/auth:enforceSignedIn')];
for (const strict of [true, false]) {
  test(`${strict ? 'StrictMode' : 'a plain mount'}: the refresh and ENFORCE_SIGNIN handlers are registered while mounted, not after`, async () => {
    await mount('a', { strict });
    assert.equal(typeof clientState().refreshHandler, 'function');
    assert.equal(typeof enforceState().handler, 'function');
    await unmount();
    assert.equal(clientState().refreshHandler, undefined);
    assert.equal(enforceState().handler, undefined);
  });
}
