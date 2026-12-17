---
'@_linked/auth': patch
---

Only a refused session signs the user out now; a server that cannot answer keeps the session.

- The page-load check keeps the tokens when the request fails, the answer is empty or the server
  answers `action: 'retry'` or `'rate_limited'`. It asks again after short pauses (at least
  `retryAfter`, at most a few seconds) and when the browser is back online. Before, it signed the
  user out and, on native clients, deleted the stored refresh token.
- The running app's refresh, and a call answered with `ENFORCE_SIGNIN`, sign out only when the
  refresh was refused, not when it got no answer or an empty one.
- A refresh replaces the refresh token only after everything that can fail has succeeded, so a
  failed refresh leaves the token valid and `validateToken` answers it with `action: 'retry'`.
- An answer that arrives after the user signed in or out is ignored, and a rotated refresh token
  is always kept. Every mounted `ProvideAuth` shows the same session, and unmounting one no
  longer leaves the others without their refresh and `ENFORCE_SIGNIN` handlers.
- After a sign-out nothing signs the user back in until they sign in again: checks and refreshes
  still under way, or started by a call made meanwhile, are dropped.
- A call goes out, or out again after a 401, only for the user it was made for: not after another
  user signed in, a sign-out, or a refresh that came back for someone else. (With
  `@_linked/server-utils` 2.1 this also covers the proxy's own resend, the send after a refresh and
  sessions kept in cookies.) This holds from the first refresh of a server-rendered page; calls
  that start a session (sign-in, token check, refresh) are not held back.
- A failing lookup of the refresh token's expiry no longer fails a valid access token.
