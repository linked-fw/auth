// A call goes out, or out again, only in the session it was made in, and an answer about an
// older session never changes the current one. Attacks pair with controls: another user signs in
// while a call waits for its 401 or its refresh, a refresh names another user (the shared refresh
// cookie now belongs to another tab's user), the user signs out meanwhile, a server-rendered page
// whose calls carry no Authorization header. Web client unless a test says otherwise.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  act, auth, backend, callWhoami, client, current, header, history, mount, nativeStorage, setSessionHint,
  sleep, stored, storedSession, token, unmount, until, who,
} from './sessionHarness.mjs';

const user = (name = 'a') => who(name)?.split('/').pop() ?? null;
const signinAs = (name) => act(async () => { await current.a.signinWithPassword(`${name}@example.test`, 'pw'); });
const serverRendered = (extra = {}) => ({ context: { requestObject: { auth: { ...auth('ada'), ...extra } } } });
/** A server-rendered page for ada whose access token has expired. */
const serverRenderedExpired = () => {
  const now = Math.floor(Date.now() / 1000);
  return serverRendered({ exp: now - 5, iat: now - 905 });
};
const refreshes = () => backend.validateCalls.length;

// --- a call resent after a 401 ---------------------------------------------------------------------

for (const [label, refreshUser] of [['names bob: not resent as bob', 'bob'], ['names ada (control): resent as ada', 'ada']]) {
  test(`a 401, and the refresh it sets off ${label}`, async () => {
    await mount();
    await signinAs('ada');
    backend.serverUser = refreshUser;
    backend.whoamiUnauthorized = 1;
    let result;
    await act(async () => { result = await callWhoami(); });
    assert.equal(backend.whoamiCalls[0], 'ada');
    if (refreshUser === 'ada') assert.deepEqual(result, { sub: 'ada' });
    else assert.deepEqual(backend.whoamiCalls.filter((s) => s !== 'ada'), []);
  });
}

for (const [label, between] of [
  ['bob signs in: not resent as bob', 'bob'],
  ['nobody signs in (control): resent as ada', 'none'],
  ['ada signs out: never resent as anyone else', 'signout'],
]) {
  test(`a 401 on its way while ${label}`, async () => {
    backend.signoutMode = 'fail';
    await mount();
    await signinAs('ada');
    backend.whoamiDelay = 300;
    backend.whoamiUnauthorized = 1;
    let result;
    await act(async () => {
      const call = callWhoami();
      await new Promise((r) => setTimeout(r, 100));
      if (between === 'bob') await current.a.signinWithPassword('bob@example.test', 'pw');
      if (between === 'signout') await current.a.signout();
      result = await call;
    });
    assert.equal(backend.whoamiCalls[0], 'ada');
    if (between === 'none') assert.deepEqual(result, { sub: 'ada' });
    else assert.deepEqual(backend.whoamiCalls.filter((s) => s !== 'ada'), []);
  });
}

for (const [label, resignin] of [['ada signs in again while the 401 is on its way', true], ['control: no new sign-in', false]]) {
  test(`${label}: ada stays signed in, at most one refresh`, async () => {
    await mount();
    await signinAs('ada');
    backend.whoamiUnauthorized = 1;
    backend.whoamiDelay = 60;
    const before = refreshes();
    let result;
    await act(async () => {
      const call = callWhoami();
      if (resignin) {
        await new Promise((r) => setTimeout(r, 20));
        await current.a.signinWithPassword('ada@example.test', 'pw');
      }
      result = await call;
    });
    await sleep(50);
    assert.equal(user(), 'ada');
    assert.equal(header(), 'ada');
    if (resignin) assert.ok(refreshes() - before <= 1);
    else assert.deepEqual(result, { sub: 'ada' });
  });
}

test('two calls answered 401 at once are both resent as the same user', async () => {
  await mount();
  await signinAs('ada');
  backend.whoamiUnauthorized = 2;
  let results;
  await act(async () => { results = await Promise.all([callWhoami(), callWhoami()]); });
  assert.deepEqual(results, [{ sub: 'ada' }, { sub: 'ada' }]);
  assert.deepEqual(backend.whoamiCalls.filter((s) => s !== 'ada'), []);
});

// --- a refresh before sending, with an expired token ---------------------------------------------

for (const [label, refreshUser] of [['names bob: not sent as bob', 'bob'], ['names ada (control): sent once as ada', 'ada']]) {
  test(`an expired token, and the refresh before sending ${label}`, async () => {
    await mount();
    await signinAs('ada');
    backend.serverUser = refreshUser;
    client.scheduleRefreshAt(Date.now() - 1000);
    await act(async () => { await callWhoami(); });
    if (refreshUser === 'ada') assert.deepEqual(backend.whoamiCalls, ['ada']);
    else assert.deepEqual(backend.whoamiCalls.filter((s) => s !== 'ada'), []);
  });
}

test('two calls with an expired token share one refresh and are sent once each', async () => {
  await mount();
  await signinAs('ada');
  client.scheduleRefreshAt(Date.now() - 1000);
  const before = refreshes();
  let results;
  await act(async () => { results = await Promise.all([callWhoami(), callWhoami()]); });
  assert.deepEqual(results, [{ sub: 'ada' }, { sub: 'ada' }]);
  assert.deepEqual(backend.whoamiCalls, ['ada', 'ada']);
  assert.equal(refreshes() - before, 1);
});

// --- server-rendered pages: the session is a cookie, the call carries no header ------------------

for (const [label, refreshUser] of [['names bob: not resent as bob', 'bob'], ['names ada (control): resent as ada', 'ada']]) {
  test(`server-rendered session: a 401, and the refresh it sets off ${label}`, async () => {
    await mount('a', serverRendered());
    assert.equal(user(), 'ada');
    backend.whoamiUnauthorized = 1;
    backend.serverUser = refreshUser;
    let result;
    await act(async () => { result = await callWhoami(); });
    assert.equal(backend.whoamiCalls[0], 'none', 'the first send is authenticated by the cookie');
    if (refreshUser === 'ada') assert.deepEqual(result, { sub: 'ada' });
    else assert.ok(!backend.whoamiCalls.includes('bob'), JSON.stringify(backend.whoamiCalls));
  });
}

for (const [label, refreshUser] of [['names bob: not sent as bob', 'bob'], ['names ada (control): sent as ada', 'ada']]) {
  test(`server-rendered session, expired: the refresh before sending ${label}`, async () => {
    await mount('a', serverRenderedExpired());
    backend.serverUser = refreshUser;
    await act(async () => { await callWhoami(); });
    if (refreshUser === 'ada') assert.deepEqual(backend.whoamiCalls, ['ada']);
    else assert.ok(!backend.whoamiCalls.includes('bob'), JSON.stringify(backend.whoamiCalls));
  });
}

// The header never changed (there was none), so only the call's session can hold it back.
for (const [label, signOut] of [['a sign-out meanwhile: the call is not sent', true], ['control: sent once as ada', false]]) {
  test(`server-rendered session, a call waiting for its refresh, ${label}`, async () => {
    backend.signoutMode = 'fail';
    await mount('a', serverRenderedExpired());
    backend.answers = [{ mode: 'ok', delay: 80 }];
    await act(async () => {
      const call = callWhoami();
      if (signOut) {
        await new Promise((r) => setTimeout(r, 20));
        current.a.signout();
      }
      await call;
    });
    await sleep(20);
    assert.deepEqual(backend.whoamiCalls, signOut ? [] : ['ada']);
  });
}

for (const [label, refreshUser] of [['names bob: bob is shown', 'bob'], ['names ada (control): ada is shown', 'ada']]) {
  test(`ENFORCE_SIGNIN, and the refresh it sets off ${label}, signed in, one refresh`, async () => {
    await mount();
    await signinAs('ada');
    backend.serverUser = refreshUser;
    backend.whoamiEnforce = true;
    const before = refreshes();
    await act(async () => { await callWhoami(); });
    await sleep(100);
    assert.deepEqual(
      { shown: user(), header: header(), refreshes: refreshes() - before, signedOut: client.isSignedOut() },
      { shown: refreshUser, header: refreshUser, refreshes: 1, signedOut: false }
    );
  });
}

// --- late answers ----------------------------------------------------------------------------------

for (const late of ['refused', 'ok']) {
  test(`a refresh of the old session answered (${late}) after a new sign-in leaves the new session`, async () => {
    nativeStorage();
    await mount();
    await until(() => current.a.validating === false);
    await signinAs('ada');
    backend.answers = [{ mode: late, delay: 300 }];
    let refreshed;
    await act(async () => { refreshed = client.refreshAccessToken(); });
    await sleep(50);
    await signinAs('bob');
    await act(async () => { await refreshed; });
    await sleep(50);
    assert.deepEqual({ user: user(), refresh: stored.get('refreshToken') }, { user: 'bob', refresh: 'r-bob' });
  });
}

test('control: a refused refresh answered before the new sign-in', async () => {
  nativeStorage();
  await mount();
  await until(() => current.a.validating === false);
  await signinAs('ada');
  backend.answers = ['refused'];
  await act(async () => { await client.refreshAccessToken(); });
  await signinAs('bob');
  await sleep(50);
  assert.deepEqual({ user: user(), refresh: stored.get('refreshToken') }, { user: 'bob', refresh: 'r-bob' });
});

for (const late of ['refused', 'ok']) {
  test(`a refresh on coming back online answered (${late}) after a new sign-in leaves the new session`, async () => {
    nativeStorage();
    storedSession(-5);
    backend.answers = ['rate-long'];
    await mount();
    await until(() => current.a.validating === false);
    backend.answers = [{ mode: late, delay: 400 }];
    await act(async () => { window.dispatchEvent(new window.Event('online')); });
    await until(() => backend.validateCalls.length >= 2);
    await signinAs('bob');
    await sleep(700);
    assert.deepEqual({ user: user(), refresh: stored.get('refreshToken') }, { user: 'bob', refresh: 'r-bob' });
  });
}

for (const late of ['refused', 'ok']) {
  test(`a remounted provider's sign-in survives the old one's late page-load check (${late})`, async () => {
    nativeStorage();
    storedSession();
    backend.answers = [{ mode: late, delay: 400 }];
    await mount('a');
    await until(() => backend.validateCalls.length >= 1);
    await unmount('a');
    backend.fallback = 'refused'; // the new provider's own check: the old token is refused
    await mount('b');
    await until(() => current.b.validating === false);
    await act(async () => { await current.b.signinWithPassword('bob@example.test', 'pw'); });
    await sleep(600);
    assert.deepEqual(
      { refresh: stored.get('refreshToken'), header: header() },
      { refresh: 'r-bob', header: 'bob' }
    );
  });
}

test('control: the old page-load check answered before the new sign-in', async () => {
  nativeStorage();
  storedSession();
  backend.answers = [{ mode: 'refused', delay: 50 }];
  await mount('a');
  await until(() => backend.validateCalls.length >= 1);
  await unmount('a');
  await sleep(150);
  backend.fallback = 'refused';
  await mount('b');
  await until(() => current.b.validating === false);
  await act(async () => { await current.b.signinWithPassword('bob@example.test', 'pw'); });
  await sleep(200);
  assert.deepEqual({ refresh: stored.get('refreshToken'), header: header() }, { refresh: 'r-bob', header: 'bob' });
});

// The backend rotates like utils/sessions: a confirmation echoes the token it was given; a refresh
// replaces it, and presenting a replaced token again is reuse.
for (const [label, refreshDelay, confirmDelay] of [
  ['a confirmation answered before the rotating refresh', 300, 30],
  ['control: the rotating refresh answered first', 30, 300],
]) {
  test(`${label}: the client keeps the rotated refresh token`, async () => {
    nativeStorage();
    let live = 'r1';
    let reuse = 0;
    backend.ok = (sent, force) => {
      if (!force) return { auth: auth(), accessToken: token(), refreshToken: sent };
      if (sent !== live) return (reuse++, { error: 'Invalid refresh token' });
      live = `r${Number(live.slice(1)) + 1}`;
      return { auth: auth(), accessToken: token(), refreshToken: live };
    };
    storedSession();
    await mount();
    await until(() => who() !== null);
    backend.answers = [{ mode: 'ok', delay: refreshDelay }, { mode: 'ok', delay: confirmDelay }];
    await act(async () => {
      const refresh = client.refreshAccessToken();
      await new Promise((r) => setTimeout(r, 10)); // the refresh is sent first
      await Promise.all([refresh, current.a.validateToken()]);
    });
    assert.equal(live, 'r2');
    const kept = stored.get('refreshToken');
    let next;
    await act(async () => { next = await client.refreshAccessToken(); });
    assert.deepEqual({ kept, reuse, next, user: user() }, { kept: 'r2', reuse: 0, next: true, user: 'ada' });
  });
}

// --- resetAuthClient and the single refresh in flight ----------------------------------------------

for (const [label, reset] of [['resetAuthClient during a sign-in: the sign-in applies', true], ['control: no reset', false]]) {
  test(`${label}, and the user shown is the one the header names`, async () => {
    await mount();
    await act(async () => {
      const signin = current.a.signinWithPassword('ada@example.test', 'pw');
      if (reset) client.resetAuthClient();
      await signin;
    });
    await sleep(20);
    assert.equal(user(), header());
    assert.equal(current.a.validating, false);
  });
}

for (const [label, reset] of [['resetAuthClient during a pause of the page-load check', true], ['control: no reset', false]]) {
  test(`${label}: never shown signed out and then signed in`, async () => {
    setSessionHint();
    backend.answers = ['retry'];
    await mount();
    await sleep(100); // the first attempt got no answer: in the first pause
    if (reset) await act(async () => { client.resetAuthClient(); });
    await sleep(1200);
    const signedOutFrames = history.a.filter((frame) => !frame.user && !frame.validating);
    assert.ok(who() === null || signedOutFrames.length === 0, JSON.stringify(history.a));
    assert.equal(current.a.validating, false);
  });
}

for (const [label, newSession] of [
  ['an old refresh settles while the new session refreshes: later callers share the new one', true],
  ['control: no sign-out in between: one refresh for every caller', false],
]) {
  test(label, async () => {
    backend.signoutMode = 'fail';
    await mount();
    await signinAs('ada');
    const before = refreshes();
    await act(async () => {
      backend.answers = newSession
        ? [{ mode: 'ok', delay: 200 }, { mode: 'ok', delay: 400 }]
        : [{ mode: 'ok', delay: 400 }];
      const first = client.refreshAccessToken();
      await new Promise((r) => setTimeout(r, 30));
      if (newSession) {
        await current.a.signout();
        await current.a.signinWithPassword('bob@example.test', 'pw');
      }
      const second = client.refreshAccessToken();
      await new Promise((r) => setTimeout(r, 250)); // the first has settled
      const third = client.refreshAccessToken();
      assert.equal(third, second, 'the third caller shares the refresh under way');
      await Promise.all([first, second, third]);
    });
    assert.equal(refreshes() - before, newSession ? 2 : 1);
  });
}

test('a refresh handler that throws resolves false for every caller', async () => {
  const unregister = client.setRefreshHandler(() => { throw new Error('boom'); });
  assert.deepEqual([await client.refreshAccessToken(), await client.refreshAccessToken()], [false, false]);
  unregister();
});
