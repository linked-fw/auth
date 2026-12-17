---
summary: >
  Review follow-up for the session-check PR: keep its fixes (no answer keeps the session, the
  refresh token is replaced only after everything else succeeded, calls go out only for their
  own session) and remove what no app needs: one session shared across several ProvideAuth, the
  fallback for server-utils before 1.8, the duplicate wrong-user guards, the overlapping state
  flags and the page-load timer machinery. About a third of the source and half of the tests go.
status: Plan
---

# 002 — Simplify the session check

## Why

The PR fixes real problems and the fixes stay. Around them it grew machinery for cases no app
has: every known app mounts one `ProvideAuth`, auth requires `@_linked/server-utils` ^2.1.0 so
the pre-1.8 fallback never runs, and the same wrong-user rule is enforced in three places. This
plan removes that, keeping every behaviour the PR promises.

## Keep as is

- `validateToken` answers `action: 'retry'` on a server-side failure; the refresh-token expiry
  lookup failing no longer fails a valid access token.
- `rotateRefreshToken(raw, now, prepare)`: `prepare` before the token is replaced, `refused`
  revokes, rotations of one token queued (`pending.then(run, run)`).
- The page-load check keeps the tokens without an answer (`isUnanswered`).
- A sign-out is a stop until the next explicit sign-in (`signedOut`).
- The session generation and the server-utils handler (fixed to `allowHeaders(url, call)`).
- `SESSION_STARTING_CALLS`, minus `'refreshSession'` (internal, never called by a client).

## Steps

### 1. One wrong-user guard, no pre-1.8 fallback

Delete from `src/utils/authClient.ts`: `withAuthRetry`, `otherSubject`, `notSentResponse`,
`withCurrentAuthIfChanged`, `CallState`, the `proto.fetchWithRetry` branch of
`installServerCallRetry` and its doc comment about server-utils 1.4–1.7. With ^2.1.0 the
`setAuthHandler` path is always taken:

```ts
export function installServerCallRetry(): boolean {
  if (client.retryInstalled) return true;
  LincdServerProxy.setAuthHandler({
    beforeRequest: (url, _init, call) => {
      if (call && call.generation === undefined) call.generation = getSessionGeneration();
      return beforeRequest(url);
    },
    onUnauthorized: (url) => onUnauthorized(url),
    allowHeaders: (url, call) => startsSession(url) || call.generation === getSessionGeneration(),
  });
  client.retryInstalled = true;
  return true;
}
```

Share the URL parsing of `isAuthCall` and `startsSession` through one `authMethodOf(url)`.
Remove the fallback's tests (`*f` cases in `session-reset`, `session-resend`, `session-ssr-resend`).
`test/proxyCanRefuse.mjs` goes: the attack cases always run.

### 2. One provider

Remove the session shared across providers from `src/hooks/useAuth.tsx`: `runtimeSession`,
`publishSession`, `showSession`, `startFromRuntime`, the `enforceSignedIn` handler stack and the
`isRuntimeSessionKnown()` branches. `ProvideAuth` keeps its own state as on `main`; `updateAuth`
sets it directly. `ENFORCE_SIGNIN` is registered once and calls the mounted provider's handler
(one slot; on unmount clear it only if it is still ours).

In `src/utils/authClient.ts` restore `main`'s single `refreshHandler` field and delete
`refreshHandlers`, `session`, `sessionKnown`, `resetListeners`, `getRuntimeSession`,
`setRuntimeSession`, `isRuntimeSessionKnown`, `onAuthClientReset` and `resetAuthClient`'s
`silent` option. Add one helper for the check written four times in `useAuth.tsx`:

```ts
/** Whether nothing changed the session since `generation` was read. */
export function isCurrent(generation: number): boolean {
  return client.sessionGeneration === generation && !client.signedOut;
}
```

Delete `session-late-mount`, `session-mounting`, `session-hydration`, `session-suspense` and
`session-suspense-providers`, and the multi-root cases in `session-races`,
`session-signout-flag` and `session-rotation`. The hydration-mismatch limit goes with them.

### 3. Refresh outcome instead of a counter

`refreshSession` returns `'ok' | 'refused' | 'unanswered'`; the refresh handler maps it to the
boolean `refreshAccessToken` needs. `ENFORCE_SIGNIN` signs out on `'refused'`, so
`refusedRefreshes` goes.

Bound the "no answer" case: when the access token has expired and three refreshes in a row got
no answer, sign out. Without this a server that keeps answering `retry` (a bug, a corrupt
account record) leaves a signed-in UI whose every call fails and sets off another refresh.

### 4. Page-load retry

Replace `LOAD_CHECK_RETRY_MS`, `MAX_LOAD_CHECK_PAUSE_MS`, `MAX_QUIET_RECHECK_MS`, `wake`,
`pause`, `quietRecheck`, `gaveUpAt`, `checking` and the `online` listener in `useAuth.tsx` with
two pauses that honour `retryAfter`, then stop validating and keep the tokens. The transport
already retries network errors and 502/503/504 twice (`fetchWithRetry`), so two pauses are
enough. Add `online` to `installVisibilityRefresh` in `authClient.ts`, the existing "page woke
up" hook:

```ts
window.addEventListener('online', onFocus);
```

### 5. Docs

- New `docs/reports/028-session-kept-without-answer.md`: the problem, the outcome model
  (confirmed / signed out / superseded / unanswered), prepare before replace, the session
  generation and the sign-out stop, the per-call guard and its server-utils hook, the bound on
  unanswered refreshes, and a test map. A session hook must return a refusal, not throw: a
  throw is answered `retry`.
- Report 003: the refresh order (prepare, then replace) and the client scheduler section.
  Report 015: the new `authClient` fields.
- `readme.md`: replace the new section with

  > `validateToken` also resolves `false` when the server could not answer; the session is then
  > kept. Only a refused session signs the user out, and after a sign-out nothing signs the user
  > back in until they sign in again. Details: docs/reports/028.

- Changeset: `minor` (new exports, `action: 'retry'`, `rotateRefreshToken`'s `prepare`, a
  required `@_linked/server-utils` ^2.1.0), in four lines:

  > Only a refused session signs the user out; when the server cannot answer, the session and
  > tokens are kept and checked again. A refresh replaces its token only after everything else
  > succeeded. Calls go out only for the session they were made in. Adds `action: 'retry'` and a
  > `prepare` step to `rotateRefreshToken`.

- Comments: one line each where they now tell the story (`useAuth.tsx` around the
  `ENFORCE_SIGNIN` registration, the page-load check and `updateAuth`; `sessions.ts` above
  `rotateRefreshToken`; `backend.ts` above `refreshSession`), and remove the two `ENFORCE_SIGNIN`
  comments that sit above unrelated code.

### 6. Tests

What remains after steps 1–2 goes into a few files named by behaviour: transient failures
(`boot-validate`, `session-store-failures`), rotation (`session-rotation-server`,
`session-queue`, `tokens`), wrong session (`session-resend`, `session-reset`,
`session-ssr-resend`, `session-races`), sign-out (`session-signout`, `session-signout-flag`).
One shared jsdom harness module instead of a copy per file. File headers and test names say the
behaviour, not the review round or a commit hash; no `console.log`; every test asserts.
Add to `test/exposure.test.mjs`:

```js
for (const m of SESSION_STARTING_CALLS) {
  assert.equal(getOwnCallableLevel(AuthBackendProvider, m), 'public', m);
}
```

## Validation

- `npm run build` and `npm test` pass; no skipped cases.
- The attack/control pairs for a resend after another user signed in, a refresh that names
  another user, and a sign-out during a refresh still fail when the `allowHeaders` check is
  removed.
- `git diff main --stat` on `src/` is about a third of the PR's current source change.
