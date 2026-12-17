/**
 * The client side of keeping a session alive (browser and native; no React).
 *
 * - **Scheduler**: refreshes the access token REFRESH_LEAD_MS (60 s) before its `exp` — or half
 *   way through its lifetime when it lives less than two minutes — and again
 *   when the page becomes visible or focused with a token that is (nearly) expired — timers are
 *   throttled or frozen in background tabs and while a laptop sleeps.
 * - **Single flight**: every caller that needs a refresh at the same moment (scheduler, focus,
 *   several failing calls) shares ONE in-flight refresh.
 * - **Retry on 401**: a `Server.call` whose response is 401 triggers one refresh and is retried
 *   once with the new token. A call about to be sent with an already expired token refreshes
 *   first. Calls to this package's own endpoints are never intercepted (they ARE the refresh).
 *
 * The refresh itself (the `validateToken` RPC and updating React state) is registered by
 * `ProvideAuth` through `setRefreshHandler`, so this module has no React dependency and can be
 * tested on its own.
 */
import { Server } from '@_linked/server-utils/utils/Server';
import { LincdServerProxy } from '@_linked/server-utils/utils/LincdServerProxy';
import type { AuthHandler } from '@_linked/server-utils/utils/LincdServerProxy';
import { decodeJwtPayload } from './token.js';
import { authCookieName } from './cookieNames.js';
import { sharedState } from '@_linked/core/utils/sharedState';

/** Refresh this long before the access token expires. */
export const REFRESH_LEAD_MS = 60 * 1000;
/** Never schedule a refresh sooner than this (guards against tight loops). */
const MIN_REFRESH_DELAY_MS = 1000;
/** The smallest lead, for very short-lived tokens. */
const MIN_LEAD_MS = 1000;

/**
 * How long before expiry to refresh a token that lives `lifetimeMs`: 60 s, or half its lifetime
 * when that is shorter. A fixed 60 s lead on a 60 s token would refresh immediately after every
 * refresh (clamped to the minimum delay): a loop.
 */
export function refreshLeadFor(lifetimeMs: number | undefined): number {
  if (lifetimeMs === undefined || !Number.isFinite(lifetimeMs) || lifetimeMs <= 0) {
    return REFRESH_LEAD_MS;
  }
  return Math.min(REFRESH_LEAD_MS, Math.max(MIN_LEAD_MS, Math.floor(lifetimeMs / 2)));
}
/** setTimeout's maximum delay (about 24.8 days); longer delays fire immediately. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;
/** The path prefix of this package's RPC endpoints — never intercepted. */
const AUTH_CALL_PATH = '/call/@_linked/auth/';
/**
 * The cookie the server sets (readable, no secret) while a refresh cookie exists. The base name:
 * the cookie carries the prefix from utils/cookieNames.ts.
 */
export const SESSION_HINT_COOKIE = 'linkedAuthSession';

/** Performs a refresh; resolves true when a new access token was obtained. */
export type RefreshHandler = () => Promise<boolean>;

/**
 * A 401 within this long after a successful refresh is not about an expired token (the app
 * refused the call for another reason), so it does not trigger yet another refresh.
 */
const FRESH_TOKEN_WINDOW_MS = 10 * 1000;

/**
 * The client's session state, shared by every copy of this module in the runtime: `ProvideAuth`
 * registers the refresh handler and sets the token through one copy, and a call or the scheduler
 * may run on another. One token, one in-flight refresh and one timer per runtime. See
 * https://github.com/linked-fw/cli/blob/main/docs/architecture/shared-state-and-error-brands.md.
 */
const client = sharedState('@_linked/auth', 'authClient', () => ({
  /** The handler a refresh runs: the latest registered one still in `refreshHandlers`. */
  refreshHandler: undefined as RefreshHandler | undefined,
  /** Registered refresh handlers, latest last: unregistering one restores the one before it. */
  refreshHandlers: [] as RefreshHandler[],
  /**
   * Bumped by every sign-in, refresh and sign-out, in any `ProvideAuth`: an answer to a session
   * request that arrives after a change is about an older session and is dropped.
   */
  sessionGeneration: 0,
  /** The session the tokens stand for, as `ProvideAuth` last took it (opaque here). */
  session: undefined as unknown,
  /** Whether `session` was set since the last reset (signed out counts: it is then undefined). */
  sessionKnown: false,
  /**
   * Set by a sign-out until the next explicit sign-in: no check or refresh may sign the user
   * back in meanwhile (a sign-out is a stop, whatever is still under way).
   */
  signedOut: false,
  /** Called after `resetAuthClient` (ProvideAuth shows the forgotten session in every provider). */
  resetListeners: [] as (() => void)[],
  inFlight: undefined as Promise<boolean> | undefined,
  lastRefreshAtMs: 0,
  accessToken: undefined as string | undefined,
  accessTokenExpiresAtMs: undefined as number | undefined,
  /** The lead in use for the current token (see refreshLeadFor). */
  currentLeadMs: REFRESH_LEAD_MS,
  timer: undefined as ReturnType<typeof setTimeout> | undefined,
  listenersInstalled: false,
  /** Whether `installServerCallRetry` has installed the retry hook. */
  retryInstalled: false,
}));

/**
 * Register what a refresh does. Returns a function that unregisters it, restoring the handler
 * registered before (a second `ProvideAuth` that unmounts leaves the first one working).
 * `undefined` removes every handler.
 */
export function setRefreshHandler(handler: RefreshHandler | undefined): () => void {
  // a copy of this module from an older release may have created the shared state
  const handlers = (client.refreshHandlers ??= []);
  if (!handler) {
    handlers.length = 0;
    client.refreshHandler = undefined;
    return () => {};
  }
  handlers.push(handler);
  client.refreshHandler = handler;
  return () => {
    const index = handlers.lastIndexOf(handler);
    if (index >= 0) handlers.splice(index, 1);
    client.refreshHandler = handlers[handlers.length - 1];
  };
}

/** The current session generation (see `client.sessionGeneration`). */
export function getSessionGeneration(): number {
  return client.sessionGeneration ?? 0;
}

/** The session the runtime's tokens stand for (set by `ProvideAuth`). */
export function getRuntimeSession(): unknown {
  return client.session;
}

/** Record the session the runtime's tokens stand for. */
export function setRuntimeSession(session: unknown): void {
  client.session = session;
  client.sessionKnown = true;
}

/**
 * Whether the runtime has taken a session or ended one since it started (or was reset). A
 * provider mounting later shows that, not the session its server render began with.
 */
export function isRuntimeSessionKnown(): boolean {
  return client.sessionKnown === true;
}

/** Run `listener` after every `resetAuthClient` (once per listener). */
export function onAuthClientReset(listener: () => void): void {
  const listeners = (client.resetListeners ??= []);
  if (!listeners.includes(listener)) listeners.push(listener);
}

/** Mark the runtime signed out until the next explicit sign-in (see `client.signedOut`). */
export function setSignedOut(signedOut: boolean): void {
  client.signedOut = signedOut;
}

/** Whether the user signed out and has not signed in since. */
export function isSignedOut(): boolean {
  return client.signedOut === true;
}

/** Record a session change: a sign-in or a sign-out. */
export function bumpSessionGeneration(): void {
  client.sessionGeneration = getSessionGeneration() + 1;
}

/**
 * Refresh the session now. Concurrent callers share one refresh (single flight). Resolves true
 * when a new access token was obtained, false when the refresh failed or nothing is registered.
 */
export function refreshAccessToken(): Promise<boolean> {
  if (client.inFlight) return client.inFlight;
  const handler = client.refreshHandler;
  if (!handler) return Promise.resolve(false);
  const refresh: Promise<boolean> = Promise.resolve()
    .then(handler)
    .then(
      (ok) => {
        if (ok) client.lastRefreshAtMs = Date.now();
        return Boolean(ok);
      },
      (err) => {
        console.warn('@_linked/auth: refresh failed', err);
        return false;
      }
    )
    .finally(() => {
      // a sign-out may have dropped this one and a later session started its own meanwhile
      if (client.inFlight === refresh) client.inFlight = undefined;
    });
  client.inFlight = refresh;
  return refresh;
}

/** The access token currently held in memory (web) or last set (native). */
export function getCurrentAccessToken(): string | undefined {
  return client.accessToken;
}

/** When the current access token expires (ms since epoch), if known. */
export function getAccessTokenExpiresAt(): number | undefined {
  return client.accessTokenExpiresAtMs;
}

/**
 * Use this access token from now on: it is sent as the `Authorization` header with every
 * `Server.call`, and the next refresh is scheduled REFRESH_LEAD_MS before its `exp`.
 * `null` forgets it (sign-out): the header is removed and nothing is scheduled.
 */
export function setAccessToken(token: string | null | undefined, nowMs: number = Date.now()) {
  if (!token) {
    client.accessToken = undefined;
    client.accessTokenExpiresAtMs = undefined;
    clearScheduledRefresh();
    try {
      Server.removeDefaultHeaders('Authorization');
    } catch {
      // older server-utils without removeDefaultHeaders
    }
    return;
  }
  const previousExpiry = client.accessTokenExpiresAtMs;
  client.accessToken = token;
  try {
    Server.addDefaultHeaders({ Authorization: `Bearer ${token}` });
  } catch {
    // no server proxy (SITE_ROOT unset)
  }
  const claims = decodeJwtPayload(token);
  const expMs = typeof claims?.exp === 'number' ? claims.exp * 1000 : undefined;
  const iatMs = typeof claims?.iat === 'number' ? claims.iat * 1000 : undefined;
  if (expMs !== undefined) {
    // A refresh that returned a token expiring no later than the one we had (the server had no
    // refresh token to rotate) must not be rescheduled ahead of that same exp — that would
    // loop. Check again at expiry instead; by then a refresh either works or signs out.
    const sameAsBefore = previousExpiry !== undefined && expMs <= previousExpiry;
    scheduleRefreshAt(expMs, nowMs, sameAsBefore ? 0 : undefined, iatMs);
  } else {
    // not a readable JWT: nothing to schedule from
    client.accessTokenExpiresAtMs = undefined;
    clearScheduledRefresh();
  }
}

/**
 * Schedule the next refresh for a token that expires at `expMs` without holding the token
 * itself — after a server-rendered page load, the access token is an httpOnly cookie and the
 * client only knows its `exp` (and `iat`) from the auth data the server rendered.
 *
 * @param leadMs how long before `exp` to refresh; by default from the token's lifetime
 *   (`expMs - iatMs`, or the time left when `iatMs` is unknown), see refreshLeadFor
 */
export function scheduleRefreshAt(
  expMs: number,
  nowMs: number = Date.now(),
  leadMs?: number,
  iatMs?: number
) {
  if (leadMs === undefined) {
    leadMs = refreshLeadFor(iatMs !== undefined ? expMs - iatMs : expMs - nowMs);
  }
  client.currentLeadMs = leadMs;
  client.accessTokenExpiresAtMs = expMs;
  clearScheduledRefresh();
  const delay = Math.min(MAX_TIMEOUT_MS, Math.max(MIN_REFRESH_DELAY_MS, expMs - leadMs - nowMs));
  client.timer = setTimeout(() => {
    client.timer = undefined;
    refreshAccessToken();
  }, delay);
  (client.timer as any)?.unref?.();
}

export function clearScheduledRefresh() {
  if (client.timer) {
    clearTimeout(client.timer);
    client.timer = undefined;
  }
}

/** Is the access token expired, or about to (within the current lead)? */
export function accessTokenNeedsRefresh(nowMs: number = Date.now()): boolean {
  const expiresAtMs = client.accessTokenExpiresAtMs;
  return expiresAtMs !== undefined && nowMs >= expiresAtMs - client.currentLeadMs;
}

/** Called on visibilitychange / focus: refresh if the token expired while the tab slept. */
export function refreshIfStale(nowMs: number = Date.now()): Promise<boolean> | undefined {
  if (!accessTokenNeedsRefresh(nowMs)) return undefined;
  return refreshAccessToken();
}

/**
 * Refresh when the page comes back (visible / focused) with a stale token. Idempotent; returns
 * a function that removes the listeners.
 */
export function installVisibilityRefresh(): () => void {
  if (
    client.listenersInstalled ||
    typeof window === 'undefined' ||
    typeof document === 'undefined'
  ) {
    return () => {};
  }
  const onVisible = () => {
    if (document.visibilityState === 'visible') refreshIfStale();
  };
  const onFocus = () => refreshIfStale();
  document.addEventListener('visibilitychange', onVisible);
  window.addEventListener('focus', onFocus);
  client.listenersInstalled = true;
  return () => {
    document.removeEventListener('visibilitychange', onVisible);
    window.removeEventListener('focus', onFocus);
    client.listenersInstalled = false;
  };
}

/** Does the browser hold a session the server could refresh? (cookie hint; web only) */
export function hasSessionHint(): boolean {
  if (typeof document === 'undefined' || typeof document.cookie !== 'string') return false;
  // the hint the server sets, or cookies written from JS by releases before server-set cookies
  const names = [SESSION_HINT_COOKIE, 'refreshToken', 'accessToken'].map(authCookieName);
  return document.cookie
    .split(';')
    .some((part) => names.includes(part.trim().split('=')[0]));
}

// ---------------------------------------------------------------------------------------------
// Retry on 401
// ---------------------------------------------------------------------------------------------

type FetchLike = (url: string, init: RequestInit, retries?: number) => Promise<Response>;

/*
 * @_linked/server-utils 1.8 calls an `AuthHandler` (registered with
 * `LincdServerProxy.setAuthHandler`) around every HTTP `Server.call` / `customPost`: before the
 * request, and after a 401 — resolving true resends the call once with the then-current default
 * headers. `installServerCallRetry` registers one. With an older server-utils (an app that
 * resolves another copy) it falls back to wrapping `LincdServerProxy.prototype.fetchWithRetry`.
 *
 * On the hook path the proxy rebuilds the retried request from the default headers, so the
 * `Authorization` default must always match the session: `setAccessToken(null)` removes it
 * (sign-out, failed refresh), and a refresh always sets the new token.
 */

function isAuthCall(url: string): boolean {
  try {
    return new URL(url, 'http://local').pathname.startsWith(AUTH_CALL_PATH);
  } catch {
    return url.includes(AUTH_CALL_PATH);
  }
}

// Calls that start or check a session rather than act within one: a session change while they
// are on their way does not make them someone else's (a sign-in after a reset still signs in;
// their answers are matched to the session where they land).
const SESSION_STARTING_CALLS = new Set([
  'signinWithPassword',
  'signinWithCode',
  'signinDev',
  'signinOAuth',
  'signinTemporary',
  'sendSigninCode',
  'createAccount',
  'createOAuthNonce',
  'startNativeOidcSignin',
  'completeNativeOidcSignin',
  'validateToken',
  'refreshSession',
]);

function startsSession(url: string): boolean {
  if (!isAuthCall(url)) return false;
  let path: string;
  try {
    path = new URL(url, 'http://local').pathname;
  } catch {
    path = url;
  }
  return SESSION_STARTING_CALLS.has(path.slice(path.lastIndexOf('/') + 1));
}

function withCurrentAuthorization(init: RequestInit): RequestInit {
  const headers: Record<string, string> = { ...((init?.headers as any) || {}) };
  if (client.accessToken) {
    headers.Authorization = `Bearer ${client.accessToken}`;
  } else {
    // web after a server-rendered load: the renewed httpOnly cookie authenticates the retry
    delete headers.Authorization;
  }
  return { ...init, headers };
}

/** Before a call: if the token is already expired, refresh first (the call would fail anyway). */
async function beforeRequest(url: string): Promise<void> {
  if (isAuthCall(url) || client.accessTokenExpiresAtMs === undefined) return;
  if (Date.now() >= client.accessTokenExpiresAtMs) {
    await refreshAccessToken();
  }
}

/** What this package keeps per server call (server-utils' per-call context). */
type CallState = { generation?: number };

/** What a call gets that was not sent because the session changed since it was made. */
function notSentResponse(): any {
  return typeof Response === 'function'
    ? new Response(null, { status: 401, statusText: 'Session changed' })
    : { ok: false, status: 401, statusText: 'Session changed' };
}

/** After a 401: refresh once; true means "retry with the new token". */
async function onUnauthorized(url: string): Promise<boolean> {
  if (isAuthCall(url) || !client.refreshHandler) return false;
  if (!client.inFlight && Date.now() - client.lastRefreshAtMs < FRESH_TOKEN_WINDOW_MS) return false;
  return refreshAccessToken();
}

/**
 * Wrap a fetch function with the refresh rules: refresh before sending with an expired token,
 * and after a 401 refresh once and retry once. The retry's response is returned as is — a second
 * 401 goes to the caller, so this cannot loop.
 */
export function withAuthRetry(fetchFn: FetchLike): FetchLike {
  return async function (this: any, url: string, init: RequestInit, ...rest: any[]) {
    const generation = getSessionGeneration();
    await beforeRequest(url);
    // the refresh before sending ended the session or changed the user: do not send it as them
    if (!startsSession(url) && getSessionGeneration() !== generation) return notSentResponse();
    const sentInit = withCurrentAuthIfChanged(init);
    const first = await fetchFn.call(this, url, sentInit, ...rest);
    if (first?.status !== 401 || isAuthCall(url)) return first;
    // The user signed in or out meanwhile: the call was made for the earlier session and must not
    // be resent as whoever is signed in now.
    if (getSessionGeneration() !== generation) return first;
    // Another call refreshed while this one was under way: just retry with the new token.
    const tokenChanged =
      client.accessToken !== undefined &&
      (sentInit?.headers as any)?.Authorization !== `Bearer ${client.accessToken}`;
    // ...but only as the same user: a token for someone else means the session changed
    if (tokenChanged && otherSubject((sentInit?.headers as any)?.Authorization, client.accessToken)) {
      return first;
    }
    if (!tokenChanged && !(await onUnauthorized(url))) return first;
    // the refresh ended the session or came back for another user: not as them either
    if (getSessionGeneration() !== generation) return first;
    return fetchFn.call(this, url, withCurrentAuthorization(init), ...rest);
  };
}

/**
 * Whether the token in an Authorization header and `token` are known to be issued to different
 * subjects. Unknown (no header, an opaque token) is not "different": the session generation
 * covers those cases.
 */
function otherSubject(authorization: unknown, token: string | undefined): boolean {
  if (typeof authorization !== 'string' || !token) return false;
  const sent = decodeJwtPayload(authorization.replace(/^Bearer /i, ''))?.sub;
  const current = decodeJwtPayload(token)?.sub;
  return sent !== undefined && current !== undefined && sent !== current;
}

/** Use the newest token if the call was prepared with an older one (it refreshed meanwhile). */
function withCurrentAuthIfChanged(init: RequestInit): RequestInit {
  const sent = (init?.headers as any)?.Authorization;
  if (sent && client.accessToken && sent !== `Bearer ${client.accessToken}`) {
    return withCurrentAuthorization(init);
  }
  return init;
}

/**
 * Make `Server.call` refresh and retry once on 401. Idempotent.
 *
 * Uses `LincdServerProxy.setAuthHandler` (server-utils 1.8+); with an older copy it falls back to
 * wrapping `LincdServerProxy.prototype.fetchWithRetry` (server-utils 1.4–1.7). With neither,
 * calls are not retried — the scheduler still refreshes ahead of expiry — and a warning is logged.
 * Returns false in that case.
 */
export function installServerCallRetry(): boolean {
  if (client.retryInstalled) return true;
  const proxyClass: any = LincdServerProxy;
  if (typeof proxyClass?.setAuthHandler === 'function') {
    // `call` and `allowHeaders` come with server-utils 2.1; an older proxy ignores them
    const handler: AuthHandler & {
      allowHeaders?: (url: string, made: unknown, current: unknown, call?: CallState) => boolean;
    } = {
      beforeRequest: (url: string, _init: unknown, call?: CallState) => {
        // the session this call is made in (before any refresh this request may trigger)
        if (call && call.generation === undefined) call.generation = getSessionGeneration();
        return beforeRequest(url);
      },
      onUnauthorized: (url: string) => onUnauthorized(url),
      // a request goes out (or out again) only within the session it was made in: never as
      // another user, nor without the session after a sign-out
      allowHeaders: (url, _made, _current, call) =>
        startsSession(url) ||
        call?.generation === undefined ||
        call.generation === getSessionGeneration(),
    };
    proxyClass.setAuthHandler(handler);
    client.retryInstalled = true;
    return true;
  }
  const proto = proxyClass?.prototype;
  if (proto && typeof proto.fetchWithRetry === 'function') {
    proto.fetchWithRetry = withAuthRetry(proto.fetchWithRetry);
    client.retryInstalled = true;
    return true;
  }
  console.warn(
    '@_linked/auth: this @_linked/server-utils has no hook for retrying calls after a refresh; ' +
      'a call made with an expired token fails once before the session is refreshed.'
  );
  return false;
}

/**
 * Reset all client state (sign-out, an ended session, tests): forget the token, remove the
 * `Authorization` default header, cancel the scheduled refresh. Does not uninstall the retry hook.
 */
export function resetAuthClient(options: { silent?: boolean } = {}) {
  // forgetting the session is a session change: answers to earlier requests are dropped
  bumpSessionGeneration();
  client.session = undefined;
  client.sessionKnown = false;
  client.signedOut = false;
  setAccessToken(null);
  clearScheduledRefresh();
  client.accessToken = undefined;
  client.accessTokenExpiresAtMs = undefined;
  client.inFlight = undefined;
  client.lastRefreshAtMs = 0;
  client.currentLeadMs = REFRESH_LEAD_MS;
  // `silent`: the caller (ProvideAuth's sign-out) sets the new state and notifies itself
  if (!options.silent) for (const listener of client.resetListeners ?? []) listener();
}
