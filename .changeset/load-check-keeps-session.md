---
'@_linked/auth': patch
---

The session check at page load no longer signs the user out when the server could not answer.
Before, a dropped connection, an empty answer, a rate limit or a server-side failure during that
check signed the user out and, on native clients, deleted the stored refresh token. Now only a
refused session signs out; otherwise the tokens are kept and the check asks again (after a short
pause, at least `retryAfter`, or when the browser is back online). The running app's refresh no
longer signs out on a rate limit either, and a call answered with `ENFORCE_SIGNIN` signs out only
when the refresh was refused. A check or refresh answered after the user signed in or out is ignored, and `validateToken()`
then resolves with the current session. Every mounted `ProvideAuth` shows the same session, and a
rotated refresh token is always kept, even when another request was answered first or the
provider that asked has unmounted. An empty answer to a refresh keeps the session. The
page waits at most a few seconds for the check: a longer `retryAfter` ends it, keeping the tokens,
and checks again quietly afterwards. `validateToken` answers a server-side failure with
`action: 'retry'`, except after the refresh token was rotated (the client then signs out).
With more than one `ProvideAuth` mounted, unmounting one no longer leaves the other without its
refresh and `ENFORCE_SIGNIN` handlers. A failing refresh-token expiry lookup no longer fails a
valid access token.
