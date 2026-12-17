// A sign-out is a stop: nothing under way when the user signs out, or started by a call made
// meanwhile, signs them back in, and the sign-out revokes the session the client really holds.
// Only an explicit sign-in ends the stop.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import {
  act, auth, backend, callWhoami, client, current, header, mount, nativeStorage,
  orderedSlowStorage, renders, slowWritingStorage, sleep, stored, storedSession, token, until, who,
} from './sessionHarness.mjs';

const ADA = 'https://id.test/ada';
const BOB = 'https://id.test/bob';

// --- native: an app call while signout() waits for storage ---------------------------------------

/**
 * A backend that rotates like utils/sessions and whose signout revokes the session of the refresh
 * token it is sent. `revoked()` tells whether the session the client held was revoked.
 */
function rotatingBackend() {
  let live = 'r1';
  let revoked = false;
  backend.ok = (sent, force) => {
    if (revoked || sent !== live) return { error: 'Invalid refresh token' };
    if (force) live = `r${Number(live.slice(1)) + 1}`;
    return { auth: auth(), accessToken: token(), refreshToken: live };
  };
  backend.signout = (sent) => (sent === live ? (revoked = true) : false);
  return { revoked: () => revoked };
}

for (const anonymous of ['401', 'enforce']) {
  for (const [label, duringSignout] of [
    ['made while signout() waits for storage', true],
    ['made after signout() finished (control)', false],
  ]) {
    test(`a call answered ${anonymous} ${label}: signed out stays signed out`, async () => {
      nativeStorage();
      const session = rotatingBackend();
      backend.whoamiAnonymous = anonymous;
      storedSession();
      await mount();
      await until(() => who() === ADA && current.a.validating === false);
      orderedSlowStorage(30);
      const signout = current.a.signout();
      let call;
      if (duringSignout) call = callWhoami();
      await act(async () => { await signout; });
      if (!duringSignout) call = callWhoami();
      await act(async () => { await call; });
      await sleep(400);
      assert.deepEqual(
        { user: who(), header: header(), stored: [...stored.keys()], revoked: session.revoked() },
        { user: null, header: null, stored: [], revoked: true }
      );
    });
  }
}

for (const [label, duringSignout] of [
  ['made 10 ms into signout() while the removals are pending', true],
  ['made after signout() finished (control)', false],
]) {
  test(`storage that writes late: a call ${label}: signed out stays signed out`, async () => {
    nativeStorage();
    rotatingBackend();
    backend.whoamiAnonymous = '401';
    storedSession();
    await mount();
    await until(() => who() === ADA && current.a.validating === false);
    slowWritingStorage(150);
    const signout = current.a.signout();
    let call;
    if (duringSignout) {
      await new Promise((r) => setTimeout(r, 10));
      call = callWhoami();
    }
    await act(async () => { await signout; });
    if (!duringSignout) call = callWhoami();
    await act(async () => { await call; });
    await sleep(400);
    assert.deepEqual({ user: who(), header: header(), stored: [...stored.keys()] }, { user: null, header: null, stored: [] });
  });
}

for (const strict of [true, false]) {
  test(`native, ${strict ? 'StrictMode' : 'a plain mount'}: the stored token becomes the header once and the user is shown`, async () => {
    nativeStorage();
    rotatingBackend();
    storedSession();
    orderedSlowStorage(20);
    await mount('a', { strict });
    await until(() => who() === ADA && current.a.validating === false);
    await sleep(200);
    const answer = await callWhoami();
    assert.deepEqual(
      { user: who(), header: header(), whoami: answer?.sub, refresh: stored.get('refreshToken') },
      { user: ADA, header: 'ada', whoami: 'ada', refresh: 'r1' }
    );
  });
}

// --- web: only an explicit sign-in ends the stop -----------------------------------------------------

const serverRenderedAda = { context: { requestObject: { auth: auth('ada') } } };
/** Every sign-in answers bob (the server call of a sign-out fails here, so nothing reloads). */
function bobSignsIn() {
  backend.signoutMode = 'fail';
  backend.signin = () => ({ auth: auth('bob'), accessToken: token('bob'), refreshToken: 'rb' });
}
const signins = {
  signinWithPassword: (a) => a.signinWithPassword('b@example.test', 'pw'),
  signinWithCode: (a) => a.signinWithCode('b@example.test', '123456'),
  signinTemporary: (a) => a.signinTemporary(),
  createAccount: (a) => a.createAccount({ firstName: 'b', lastName: 'b', email: 'b@example.test', password: 'pw' }),
  signinOAuth: (a) => a.signinOAuth('google', {}),
  signinDev: (a) => a.signinDev({ webId: BOB, accessToken: 'x', refreshToken: 'y' }),
  updateAuth: (a) => {
    backend.serverUser = 'bob';
    return a.updateAuth({ auth: auth('bob'), accessToken: token('bob'), refreshToken: 'rb' });
  },
};

test('after a sign-out a refresh and a check are dropped and send nothing', async () => {
  bobSignsIn();
  await mount('a', serverRenderedAda);
  await act(async () => { await current.a.signout(); });
  backend.calls.length = 0;
  let refreshed;
  await act(async () => { refreshed = await client.refreshAccessToken(); });
  const checked = await current.a.validateToken();
  assert.deepEqual({ user: who(), refreshed, checked, calls: backend.calls }, { user: null, refreshed: false, checked: false, calls: [] });
});

for (const [name, signin] of Object.entries(signins)) {
  test(`${name} after a sign-out ends the stop`, async () => {
    bobSignsIn();
    await mount('a', serverRenderedAda);
    await act(async () => { await current.a.signout(); });
    backend.serverUser = null;
    await act(async () => { await signin(current.a); });
    backend.calls.length = 0;
    let refreshed;
    await act(async () => { refreshed = await client.refreshAccessToken(); });
    assert.deepEqual(
      { user: who(), refreshed, calls: backend.calls, signedOut: client.isSignedOut() },
      { user: BOB, refreshed: true, calls: ['validateToken'], signedOut: false }
    );
  });
}

test('a failing sign-in after a sign-out keeps the stop', async () => {
  bobSignsIn();
  await mount('a', serverRenderedAda);
  await act(async () => { await current.a.signout(); });
  backend.signin = () => ({ error: 'Wrong code', action: 'invalid_code' });
  let result;
  await act(async () => { result = await current.a.signinWithCode('b@example.test', '000000'); });
  backend.calls.length = 0;
  let refreshed;
  await act(async () => { refreshed = await client.refreshAccessToken(); });
  assert.deepEqual(
    { user: who(), error: result.error, refreshed, calls: backend.calls },
    { user: null, error: 'Wrong code', refreshed: false, calls: [] }
  );
});

test('a sign-in, refreshes and a sign-out render a bounded number of times; an unchanged user keeps its identity', async () => {
  bobSignsIn();
  const consoleError = mock.method(console, 'error', () => {});
  await mount();
  await act(async () => { await current.a.signinWithPassword('b@example.test', 'pw'); });
  const user = current.a.user;
  for (let i = 0; i < 3; i++) await act(async () => { await client.refreshAccessToken(); });
  const sameAfterRefresh = current.a.user === user;
  backend.ok = () => ({ auth: auth('bob', { givenName: 'bob!' }), accessToken: token('bob'), refreshToken: 'rb' });
  await act(async () => { await current.a.validateToken(); });
  const changed = current.a.user !== user && current.a.user.givenName === 'bob!';
  await act(async () => { await current.a.signout(); });
  const errors = consoleError.mock.calls.map((c) => c.arguments.map(String).join(' '));
  consoleError.mock.restore();
  assert.deepEqual(
    { sameAfterRefresh, changed, user: who(), reactErrors: errors.filter((e) => /Maximum update depth|getSnapshot/.test(e)) },
    { sameAfterRefresh: true, changed: true, user: null, reactErrors: [] }
  );
  assert.ok(renders.a < 20, `bounded renders (${renders.a})`);
});
