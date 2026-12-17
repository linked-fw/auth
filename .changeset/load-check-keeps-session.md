---
'@_linked/auth': minor
---

Only a refused session signs the user out; when the server cannot answer, the session and
tokens are kept and checked again. A refresh replaces its token only after everything else
succeeded. Calls go out only for the session they were made in. Adds `action: 'retry'` and a
`prepare` step to `rotateRefreshToken`.
