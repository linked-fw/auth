---
date: 2026-12-17
summary: >
  Only a refused session signs the user out: a check or refresh without an answer keeps the
  session and its tokens. A refresh replaces its token only after everything else succeeded.
  A sign-out is a stop until the next sign-in, and a call goes out, or out again, only in the
  session it was made in (server-utils' allowHeaders hook, ^2.1.0). Three unanswered refreshes
  on an expired token sign out. Replaces plan 002.
packages: [auth]
---

# 028 — The session is kept without an answer

## Problem

The page-load check signed the user out whenever `validateToken` failed: offline, a server
error, a rate limit. On native clients that also deleted the stored refresh token, so a flaky
network at start-up ended the session for good. On the server, a refresh replaced the refresh
token before loading the account and signing the access token; a failure after the replacement
left the client holding a token that was already spent. And answers that arrived after the user
signed in or out were applied to the new session, so a late refresh could sign a user back in, or
resend a call as someone else.

## Outcomes

Every session check ends in one of four outcomes:

| Outcome | When | Effect |
|---|---|---|
| confirmed | the server answered with a session | tokens and user taken |
| signed out | the server refused (`error` without `action`, or a non-retry `action`) | tokens and user removed |
| superseded | a sign-in or sign-out happened while the check was under way | answer dropped |
| unanswered | the request failed, an empty answer, `action: 'retry'` or `'rate_limited'` | session and tokens kept |

`validateToken` answers `action: 'retry'` when the server fails (a store error, a hook that
throws), and a failing lookup of the refresh token's expiry no longer fails a valid access token.
A session hook (`initialAuthSession`, `extendAuthSession`) that throws is answered `retry`: to end
a session, revoke it.

The page-load check pauses twice (1 s, 3 s, at least `retryAfter`; a longer `retryAfter` ends the
check at once), then stops validating and keeps the tokens. The page waking up (visible, focused,
online) with a stale token refreshes; so does the next page load. The running app's refresh
returns `'ok' | 'refused' | 'unanswered'`; only `'refused'` signs out on `ENFORCE_SIGNIN`.

**Bound.** Once the access token has expired, three refreshes in a row that the server answered
without a session (`retry`, an empty answer) sign the user out: a server that keeps failing must
not leave a signed-in screen whose every call fails. A request that never reaches the server
(offline) and a rate limit do not count.

## Prepare, then replace

`rotateRefreshToken(raw, now, prepare)` runs `prepare` once the token is known to be valid and
before anything is written. `backend.refreshSession` loads the account and person, builds the
session and signs the access token there. If `prepare` throws, the token is untouched and a later
retry works; if it resolves `null` (the account is gone) the refresh is `refused` and the session
revoked. Rotations of one token in one process are queued (`pending.then(run, run)`), so the
second request runs after the first whether it replaced the token or failed before doing so.

## Session generation and the sign-out stop

`authClient` keeps a `sessionGeneration`, bumped by every sign-in, sign-out, `resetAuthClient` and
answer that names another user. A check or refresh compares it (`isCurrent(generation)`) before
applying its answer. `signedOut` is set by `signout()` and cleared only by an explicit sign-in: no
check or refresh started before or after the sign-out signs the user back in.

## Per-call guard

`installServerCallRetry` registers server-utils' `AuthHandler`. `beforeRequest` records the
generation a call is made in; `allowHeaders(url, call)` lets the request go out, or out again after
a 401 or a refresh, only while that generation is current. Calls that start or check a session
(`SESSION_STARTING_CALLS`: the sign-in calls, `createAccount`, `validateToken`, …) are exempt. This
covers the proxy's resend after a 401, the send after a refresh before sending, server-rendered
pages (no `Authorization` header) and cookie sessions. It needs `@_linked/server-utils` ^2.1.0.

## Removed in review

One session shared across several `ProvideAuth`, the fallback for server-utils before 1.8, the
duplicate wrong-user checks in a fetch wrapper, and the page-load timer machinery (quiet re-check,
`online` listener per provider). Apps mount one `ProvideAuth`.

## Tests

| File | Covers |
|---|---|
| `test/session-unanswered.test.mjs` | page-load check outcomes and pauses, refresh outcomes, the bound, `ENFORCE_SIGNIN`, handler registration |
| `test/session-rotation.test.mjs` | server: store failures answered `retry`, prepare before replace, `refused`, queued rotations |
| `test/session-wrong-user.test.mjs` | a call resent after another user signed in, refreshes that name another user (before sending, after a 401), server-rendered and cookie sessions, late answers, the client keeping a rotated token |
| `test/session-signout.test.mjs` | the sign-out stop, calls made during a sign-out, explicit sign-ins ending the stop |
| `test/sessionHarness.mjs` | the shared jsdom harness and fake backend of the client tests |
| `test/exposure.test.mjs` | every `SESSION_STARTING_CALLS` method is public |

Making `allowHeaders` always allow fails the attack cases where only the call's session holds it
back: a 401 resent after another user signed in or after a sign-out, a refresh before sending that
names another user (also on a server-rendered page) and a sign-out while a cookie-session call
waits for its refresh. A refresh after a 401 that names another user is also held back by the
refresh itself (it reports no answer, so nothing is resent).
