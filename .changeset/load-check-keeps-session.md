---
'@_linked/auth': patch
---

The session check at page load no longer signs the user out when the server could not answer.
Before, a dropped connection, an empty answer, a rate limit or a server-side failure during that
check signed the user out and, on native clients, deleted the stored refresh token. Now only a
refused session signs out; otherwise the tokens are kept and the check asks again (after a short
pause, at least `retryAfter`, or when the browser is back online). The running app's refresh no
longer signs out on a rate limit either. `validateToken` answers a server-side failure with
`action: 'retry'`.
