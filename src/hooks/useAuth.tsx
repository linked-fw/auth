import React, { createContext, useContext, useEffect, useState } from 'react';
import { Server } from '@_linked/server-utils/utils/Server';
import { packageName } from '../package.js';
import { Authentication } from '../shapes/Authentication.js';
import { Person as SchemaPerson } from '@_linked/schema/shapes/Person';
import { UserAccount } from '@_linked/sioc/shapes/UserAccount';
import { Shape } from '@_linked/core/shapes/Shape';
import { sharedState } from '@_linked/core/utils/sharedState';
import { useQueryContext } from '@_linked/react/utils/useQueryContext';
import {
  ACCESS_TOKEN,
  REFRESH_TOKEN,
  getAuthToken,
  isNativeTokenStorage,
  removeAuthToken,
  storeAuthTokens,
} from '../utils/token.js';
import {
  getAccessTokenExpiresAt,
  hasSessionHint,
  installServerCallRetry,
  installVisibilityRefresh,
  refreshAccessToken,
  resetAuthClient,
  scheduleRefreshAt,
  setAccessToken,
  setRefreshHandler,
  getSessionGeneration,
  bumpSessionGeneration,
  getRuntimeSession,
  setRuntimeSession,
  isRuntimeSessionKnown,
  setSignedOut,
  isSignedOut,
  onAuthClientReset,
} from '../utils/authClient.js';
import type { RefreshTokenExpiry } from '../utils/token.js';
import {
  completeOidcSignin as completeNativeOidc,
  startNativeOidcSignin as startNativeOidc,
} from '../utils/nativeOidcSignin.js';
import type { NativeOidcSigninWaiting } from '../utils/nativeOidcSignin.js';
import { useAppContext } from '@_linked/server-utils/components/AppContext';
import type {
  OAuthProvider,
  AuthenticationResponse,
  AuthSession,
  ReauthenticationMethod,
  RemoveAccountProof,
  RemoveAccountResult,
  ResendEmailVerificationResult,
  NativeOidcSigninAnswer,
  SigninCodeError,
  VerifyEmailResult,
} from '../types/auth.js';
import { QResult } from '@_linked/core/queries/SelectQuery';
import type {
  UserData,
  UserAccountData,
  LinkOAuthIdentityResult,
} from '../types/auth.js';
import { useNavigate } from 'react-router-dom';

export const ENFORCE_SIGNED_IN = 'ENFORCE_SIGNIN';

/** Pauses between session checks at page load that got no answer (then it stops validating). */
const LOAD_CHECK_RETRY_MS = [500, 1000, 2000, 4000];
/**
 * The longest pause the page-load check waits on its loading screen. A server asking for longer
 * (`retryAfter`) ends the check at once, keeping the tokens; one quiet check follows that pause.
 */
const MAX_LOAD_CHECK_PAUSE_MS = 4000;
/** The longest wait before that quiet check. */
const MAX_QUIET_RECHECK_MS = 5 * 60_000;

/** `retryAfter` (seconds) in milliseconds: 0 when absent or not a usable number. */
function retryAfterMs(value: unknown): number {
  const seconds = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 0;
}

/**
 * What one session check learned: only `signed-out` ends the session. `superseded`: the session
 * changed (a sign-in or sign-out) while the check was under way, so its answer was dropped.
 */
type SessionCheck =
  | { outcome: 'confirmed'; result: AuthenticationResponse }
  | { outcome: 'signed-out' }
  | { outcome: 'superseded' }
  | { outcome: 'unanswered'; retryAfter?: unknown };

/**
 * `ENFORCE_SIGNIN` is registered once per runtime (server-utils cannot unregister a handler) and
 * calls the latest mounted `ProvideAuth`'s handler; when that one unmounts, the one before it
 * takes over again.
 */
/**
 * The runtime's session: the tokens are the runtime's (one store, one Authorization header), so
 * the session they stand for is too. Every mounted `ProvideAuth` mirrors it in its React state.
 */
type SessionListener = (session: AuthenticationResponse | undefined) => void;
const runtimeSession = sharedState('@_linked/auth', 'runtimeSession', () => ({
  /** The current session lives in the auth client's state, so `resetAuthClient` clears it. */
  get current() {
    return getRuntimeSession() as AuthenticationResponse | undefined;
  },
  listeners: new Set<SessionListener>(),
  /** Bumped when the server refuses a refresh (not when it gives no answer). */
  refusedRefreshes: 0,
}));

// `resetAuthClient` forgets the session: show that in every provider too
onAuthClientReset(() => {
  for (const listener of runtimeSession.listeners) listener(undefined);
});

/** Set the runtime's session and show it in every mounted provider. */
function publishSession(session: AuthenticationResponse | undefined) {
  setRuntimeSession(session);
  for (const listener of runtimeSession.listeners) listener(session);
}

const enforceSignedIn = sharedState('@_linked/auth', 'enforceSignedIn', () => ({
  registered: false,
  handlers: [] as (() => void)[],
}));

/**
 * A `validateToken` answer that says nothing about the session: none at all (a server error),
 * a rate limit, or a failure on the server (`action: 'retry'`).
 */
function isUnanswered(response: any): boolean {
  return (
    !response ||
    response.action === 'rate_limited' ||
    response.action === 'retry'
  );
}

/**
 * Keep the previous object when the new one holds the same data. Every refresh delivers a new
 * `user`/`userAccount` object; replacing an unchanged one would re-run every effect that depends
 * on it (apps key data loading on `auth.user`).
 */
export function keepIfUnchanged<T>(previous: T, next: T): T {
  if (previous === next || !previous || !next) return next;
  if ((previous as any).id !== (next as any).id) return next;
  try {
    return JSON.stringify(previous) === JSON.stringify(next) ? previous : next;
  } catch {
    return next;
  }
}

/**
 * The context objects, shared by every copy of this module in the runtime: `ProvideAuth` from one
 * copy must be seen by `useAuth` from another, which with a context per copy gets `null` and no
 * error. This holds while both copies use one React. See
 * https://github.com/linked-fw/cli/blob/main/docs/architecture/shared-state-and-error-brands.md.
 */
const { AuthContext, AuthLoadingContext } = sharedState(
  '@_linked/auth',
  'contexts',
  () => ({
    AuthContext: createContext(null),
    // Separate from AuthContext so the auth value is not rebuilt for it
    AuthLoadingContext: createContext<(() => React.ReactElement) | undefined>(
      undefined
    ),
  })
);

/** The loading element `ProvideAuth` was given, for `RequireAuth` to show while validating. */
export const useAuthRenderLoading = () => useContext(AuthLoadingContext);

interface AuthProviderProps {
  children: React.ReactNode;
  /**
   * What `RequireAuth` shows while the session is being validated, unless it is given its own
   * `renderLoading`. Rendered on the server too (a server render is always still validating).
   */
  renderLoading?: () => React.ReactElement;
  userType?: typeof Shape;
  accountType?: typeof UserAccount;
  availableAccountTypes?: (typeof UserAccount)[];
  signinRoute?: string;
}
// Provider component that wraps your app and makes auth object ...
// ... available to any child component that calls useAuth().
export function ProvideAuth({
  children,
  // accountType = UserAccount,
  signinRoute = '',
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  availableAccountTypes = [],
  renderLoading,
}: AuthProviderProps) {
  //Note: AvailableAccountTypes prop can be used to ensure that the App bundle that renders the provider
  // will include all the available account types. So that useAuth will work correctly when it uses getShapeOrSubShape to get the user account
  // we don't acutally use the property here, its just so that webpack bundles these account types
  // eslint-disable-next-line @typescript-eslint/no-use-before-define
  const auth = useProvideAuth(signinRoute);
  return (
    <AuthContext.Provider value={auth}>
      <AuthLoadingContext.Provider value={renderLoading}>
        {children}
      </AuthLoadingContext.Provider>
    </AuthContext.Provider>
  );
}

// Hook for child components to get the auth object ...
// ... and re-render when it changes.
export const useAuth = <
  UserType extends UserData = UserData,
  AccountType extends UserAccountData = UserAccountData,
>(): {
  user: UserType;
  userAccount: AccountType;
  updateAuth: ({
    auth,
    accessToken,
    refreshToken,
  }: {
    auth?: AuthSession<UserType, AccountType>;
    accessToken?: string;
    refreshToken?: string;
  } & RefreshTokenExpiry) => AuthenticationResponse;
  signinWithPassword: (
    email: string,
    password: string
  ) => Promise<AuthenticationResponse>;
  signinDev: (input: {
    webId: string;
    accessToken: string;
    refreshToken: string;
    email?: string;
  }) => Promise<AuthenticationResponse>;
  /**
   * Email a sign-in code (and a link carrying it) to `email`. Resolves to `true` for every
   * well-formed email, account or not, or to `{error, action?, retryAfter?}`.
   */
  sendSigninCode: (email: string) => Promise<true | SigninCodeError>;
  /**
   * Sign in with an emailed code. Resolves to the signed-in auth response, or to
   * `{error, action?, retryAfter?}` (`action: 'invalid_code'` for a wrong, expired or used code).
   */
  signinWithCode: (
    email: string,
    code: string
  ) => Promise<AuthenticationResponse | SigninCodeError>;
  /**
   * Native apps: sign in through the user's Solid-OIDC issuer in the system browser (see
   * `utils/nativeOidcSignin`). Resolves to the signed-in answer (with `outcome`) when the browser
   * hands back the callback URL, to `{waiting: true, state}` when the app's URL listener will pass
   * it to `completeOidcSignin`, or to `{error, action}`.
   */
  startNativeOidcSignin: (options: {
    input?: string;
    redirectUri: string;
    prompt?: 'none';
    providerHint?: string;
  }) => Promise<NativeOidcSigninAnswer | NativeOidcSigninWaiting>;
  /**
   * Native apps: finish a Solid-OIDC sign-in with the app-claimed link the issuer returned to.
   * Resolves to the signed-in answer (with `outcome`) or to `{error, action, outcome?}`.
   */
  completeOidcSignin: (callbackUrl: string) => Promise<NativeOidcSigninAnswer>;
  /**
   * Sign in with a provider credential. Resolves to the signed-in auth response, or to
   * `{error, action?}` (e.g. `action: 'sign_in_to_link'`).
   */
  signinOAuth: (
    provider: OAuthProvider,
    whatelse?: any
  ) => Promise<
    AuthenticationResponse | { error: string; action?: string } | any
  >;
  /**
   * A one-time nonce for a provider sign-in: hand it (or its SHA-256, hex) to the provider and
   * send it back as `nonce` with the identity token.
   */
  createOAuthNonce: () => Promise<{ nonce: string; expiresAt: string }>;
  /** Connect a provider identity to the signed-in account. */
  linkOAuthIdentity: (
    provider: OAuthProvider,
    whatelse?: any
  ) => Promise<LinkOAuthIdentityResult>;
  createAccount: (data) => Promise<any>;
  signinTemporary: () => Promise<any>;
  signout: () => Promise<any>;
  validateToken: () => Promise<AuthenticationResponse | boolean>;
  getAccessToken: () => Promise<string>;
  /**
   * Delete the signed-in account. Accounts with a password or a Google/Apple link need `proof`;
   * without it (or with a wrong one) the answer is `action: 'reauthenticate'` with the `methods`
   * this account can confirm with (see `getReauthenticationMethods`).
   */
  removeAccount: (proof?: RemoveAccountProof) => Promise<RemoveAccountResult>;
  /** What `removeAccount` will ask this account to confirm with; `[]`: the session is enough. */
  getReauthenticationMethods: () => Promise<{
    methods: ReauthenticationMethod[];
  }>;
  /**
   * Whether the signed-in person has proved control of their email. From the session, so it
   * can lag behind until the next refresh; re-check on the server before a sensitive action.
   */
  emailVerified: boolean;
  /** Redeem an emailed verification token. Refreshes the session when signed in. */
  verifyEmail: (token: string) => Promise<VerifyEmailResult>;
  /** Send the signed-in person a new verification email. */
  resendEmailVerification: () => Promise<ResendEmailVerificationResult>;
  validating: boolean;
} => {
  const authContext = useContext(AuthContext);
  if (!authContext) {
    throw new Error('useAuth must be used within a ProvideAuth component');
  }
  return authContext;
};

// Provider hook that creates auth object and handles state
function useProvideAuth(signinRoute: string = '') {
  // accountType: QResult = QResult<UserAccount>,
  // For the backend: get the express request from the app context
  // and set the default auth to the linked auth or the first local auth
  const { requestObject, expressRequest } = useAppContext();
  const defaultAuth = requestObject?.auth || expressRequest?.linkedAuth;

  // console.log(`defaultAuth: `, JSON.stringify(defaultAuth));
  let account, person;
  account = defaultAuth?.userAccount;
  person = defaultAuth?.user;

  //TODO? keep loadingUserData:boolean state
  //in useEffect, if userData state empty and/or if token changes
  // we execute 1 function, which executes all the queries to get the user and userAccount data
  // (many packages can defined such queries, so we need to execute them all)
  // A provider mounting after the runtime signed in, refreshed or signed out starts from that
  // session, not from the page's server render (its children render before its effects run).
  // Never on the server: the runtime there is shared by every request and its session unset.
  // (Known limit: a server-rendered root that hydrates only after such a change renders this
  // session, not the server's HTML; React reports the mismatch and renders it on the client.)
  const startFromRuntime = typeof window !== 'undefined' && isRuntimeSessionKnown();
  if (startFromRuntime) {
    const known = runtimeSession.current?.auth;
    account = known?.userAccount ?? null;
    person = known?.user ?? null;
  }
  const [auth, setAuthState] = useState<AuthSession>(
    startFromRuntime ? (runtimeSession.current?.auth ?? null) : defaultAuth
  );
  const [user, setUser] = useState(person); //{id:...}
  const [userAccount, setUserAccount] = useState(account);
  //if no default auth is set, then validating = true
  const [validating, setValidating] = useState<boolean>(
    startFromRuntime || defaultAuth ? false : true
  );
  useQueryContext('user', user, SchemaPerson);
  useQueryContext('userAccount', userAccount, UserAccount);

  // const navigate = useNavigate();

  useEffect(() => {
    //if the initial page request returned an auth object with updated tokens, then update state & tokens locally
    // Only for the runtime's first session: once it signed in, refreshed or signed out, the
    // page's server-rendered tokens are out of date (a provider mounting later must not bring
    // them back).
    if (requestObject?.linkedAuth && !isRuntimeSessionKnown()) {
      let newAccessToken = requestObject.linkedAuth.accessToken;
      let newRefreshToken = requestObject.linkedAuth.refreshToken;

      updateAuth({
        auth,
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        refreshTokenExpiresIn: requestObject.linkedAuth.refreshTokenExpiresIn,
        refreshTokenExpiresAt: requestObject.linkedAuth.refreshTokenExpiresAt,
      }, { continuing: true });
    }
  }, [
    requestObject?.linkedAuth?.accessToken,
    requestObject?.linkedAuth?.refreshToken,
  ]);

  useEffect(() => {
    // A call the server refused because the request was not signed in: most often an access
    // token that expired while the tab slept. Try one refresh, and sign out only when the server
    // refused the session: a refresh without an answer keeps it, as every refresh does.
    // mirror the runtime's session (another provider may sign in, refresh or sign out)
    const showSession: SessionListener = (session) => {
      if (session) {
        setAuthState(session.auth);
        setUser((previous) => keepIfUnchanged(previous, session.auth.user));
        setUserAccount((previous) => keepIfUnchanged(previous, session.auth.userAccount));
      } else {
        setAuthState(null);
        setUser(null);
        setUserAccount(null);
      }
      // a confirmed or ended session ends any check still under way
      setValidating(false);
    };
    runtimeSession.listeners.add(showSession);
    if (isRuntimeSessionKnown()) showSession(runtimeSession.current);

    const onEnforceSignedIn = () => {
      const refusedBefore = runtimeSession.refusedRefreshes;
      refreshAccessToken().then((ok) => {
        if (!ok && runtimeSession.refusedRefreshes !== refusedBefore) signout();
      });
    };
    enforceSignedIn.handlers.push(onEnforceSignedIn);
    if (!enforceSignedIn.registered) {
      enforceSignedIn.registered = true;
      Server.registerActionHandler(ENFORCE_SIGNED_IN, ({ preventDefault }) => {
        const handler = enforceSignedIn.handlers[enforceSignedIn.handlers.length - 1];
        if (!handler) return;
        preventDefault();
        handler();
      });
    }

    // Keep the session alive: refresh shortly before the access token expires (single flight),
    // again when the tab wakes up with a stale token, and once after a 401 (with one retry).
    const unregisterRefresh = setRefreshHandler(refreshSession);
    installServerCallRetry();
    const removeVisibilityRefresh = installVisibilityRefresh();

    // A server-rendered page knows the access token's expiry (the token itself is an httpOnly
    // cookie): schedule the refresh from it.
    const exp = (defaultAuth as any)?.exp;
    const iat = (defaultAuth as any)?.iat;
    if (typeof exp === 'number' && getAccessTokenExpiresAt() === undefined) {
      scheduleRefreshAt(
        exp * 1000,
        Date.now(),
        undefined,
        typeof iat === 'number' ? iat * 1000 : undefined
      );
    }

    // The check at page load signs out only when the server refuses the session. Without an
    // answer (offline, a server failure, a rate limit) it keeps the tokens, stays `validating`
    // and asks again: after a short pause (at least `retryAfter`), or as soon as the browser is
    // back online. After the last pause, or when the server asks for a longer one, it stops
    // validating, still keeping the tokens: coming back online, a quiet check after `retryAfter`,
    // or the next page load checks again, unless the user signed in or out in the meantime.
    let stopped = false;
    let wake: (() => void) | undefined;
    let pause: ReturnType<typeof setTimeout> | undefined;
    let quietRecheck: ReturnType<typeof setTimeout> | undefined;
    let checking = false;
    /** The session generation when the check gave up, while a re-check may still run. */
    let gaveUpAt: number | undefined;
    const waitFor = (ms: number) =>
      new Promise<void>((resolve) => {
        wake = resolve;
        pause = setTimeout(resolve, ms);
      });
    const recheck = () => {
      if (stopped || checking || gaveUpAt !== getSessionGeneration()) return;
      checkAtLoad();
    };
    const onOnline = () => {
      if (wake) wake();
      else recheck();
    };
    const checkAtLoad = async () => {
      checking = true;
      gaveUpAt = undefined;
      clearTimeout(quietRecheck);
      try {
        await retryUntilAnswered();
      } finally {
        checking = false;
      }
    };
    const retryUntilAnswered = async () => {
      const generation = getSessionGeneration();
      for (let attempt = 0; ; attempt++) {
        const check = await checkSession();
        if (stopped || check.outcome !== 'unanswered') return;
        const wanted = retryAfterMs(check.retryAfter);
        if (attempt >= LOAD_CHECK_RETRY_MS.length || wanted > MAX_LOAD_CHECK_PAUSE_MS) {
          gaveUpAt = generation;
          if (wanted > 0) {
            quietRecheck = setTimeout(recheck, Math.min(wanted, MAX_QUIET_RECHECK_MS));
          }
          return;
        }
        await waitFor(Math.max(LOAD_CHECK_RETRY_MS[attempt], wanted));
        clearTimeout(pause);
        wake = undefined;
        // stopped, or the user signed in or out meanwhile: this check has nothing left to do
        if (stopped || getSessionGeneration() !== generation) return;
      }
    };
    if (typeof window !== 'undefined') window.addEventListener('online', onOnline);

    const init = async () => {
      if (isNativeTokenStorage() && !isRuntimeSessionKnown()) {
        // native: the stored access token is sent as the Authorization header, unless the
        // runtime took or ended a session while it was read (its header is newer)
        const generation = getSessionGeneration();
        const token = await getAuthToken(ACCESS_TOKEN);
        if (token && !stopped && !isRuntimeSessionKnown() && getSessionGeneration() === generation) {
          setAccessToken(token);
        }
      }
      if (isRuntimeSessionKnown()) {
        // another provider already confirmed or ended the session: this one shows it (above)
      } else if (!auth) {
        // No auth from a server render (apps, or an access cookie that expired). With a session
        // to refresh, the check renews it; without one, the user is simply signed out.
        if (isNativeTokenStorage() || hasSessionHint()) {
          setValidating(true);
          await checkAtLoad();
        }
        if (!stopped) setValidating(false);
      }
    };
    init();

    return () => {
      stopped = true;
      runtimeSession.listeners.delete(showSession);
      clearTimeout(pause);
      clearTimeout(quietRecheck);
      wake?.();
      const enforceIndex = enforceSignedIn.handlers.lastIndexOf(onEnforceSignedIn);
      if (enforceIndex >= 0) enforceSignedIn.handlers.splice(enforceIndex, 1);
      if (typeof window !== 'undefined') window.removeEventListener('online', onOnline);
      unregisterRefresh();
      removeVisibilityRefresh();
    };
  }, []);

  /**
   * Take a session the server gave: store its tokens and show it in every provider. A sign-in
   * starts a new session, so answers to requests made before it are dropped (see
   * `getSessionGeneration`); a check, a refresh or the server-rendered page continue the current
   * one, unless they name another user.
   */
  const updateAuth = (
    {
    auth,
    accessToken,
    refreshToken,
    refreshTokenExpiresIn,
    refreshTokenExpiresAt,
  }: {
    auth: AuthSession;
    accessToken: string;
    refreshToken: string;
    // when the server says the refresh token expires (absent from older servers)
    refreshTokenExpiresIn?: number;
    refreshTokenExpiresAt?: string;
    // TODO: which better use QResult or Shape?
    // user: QResult<Person>;
    // userAccount: QResult<UserAccount>;
    },
    {
      continuing = false,
      storeRefreshToken = true,
    }: { continuing?: boolean; storeRefreshToken?: boolean } = {}
  ): AuthenticationResponse => {
    // the user this runtime is known to be signed in as; before its first sign-in, refresh or
    // sign-out, the user the page was server-rendered for
    const previousUser = isRuntimeSessionKnown()
      ? runtimeSession.current?.auth?.user?.id
      : defaultAuth?.user?.id;
    // (the first confirmation of a session is not a change: there was no other session before)
    if (!continuing || (previousUser !== undefined && previousUser !== auth?.user?.id)) {
      bumpSessionGeneration();
    }
    // an explicit sign-in ends a sign-out
    if (!continuing) setSignedOut(false);

    // save tokens to storage only if provided: the access cookie lives until the token's exp,
    // the refresh cookie until the expiry the server returned (see storeAuthTokens)
    storeAuthTokens(
      storeRefreshToken
        ? { accessToken, refreshToken, refreshTokenExpiresIn, refreshTokenExpiresAt }
        : { accessToken }
    ).catch((err) =>
      console.warn('@_linked/auth: could not store tokens', err)
    );

    if (accessToken) {
      // sent as the Authorization header; schedules the next refresh before its exp
      setAccessToken(accessToken);
    }

    const session: AuthenticationResponse = {
      auth: auth,
      accessToken: accessToken || '',
      refreshToken: refreshToken || '',
      ...(refreshTokenExpiresIn !== undefined ? { refreshTokenExpiresIn } : {}),
      ...(refreshTokenExpiresAt !== undefined ? { refreshTokenExpiresAt } : {}),
    };
    publishSession(session);
    return session;
  };

  const createAccount = (data: {
    firstName;
    lastName;
    email;
    password;
  }): Promise<{ error: string }> => {
    return Server.call(packageName, 'createAccount', data).then((response) => {
      if (response?.auth) {
        //update local auth
        updateAuth({
          auth: response.auth,
          accessToken: response.accessToken,
          refreshToken: response.refreshToken,
          refreshTokenExpiresIn: response.refreshTokenExpiresIn,
          refreshTokenExpiresAt: response.refreshTokenExpiresAt,
        });
        return;
      }
      if (!response) {
        return { error: 'Something went wrong. Please contact support' };
      }
      if (response && response.error) {
        return { error: response.error };
      }
    });
  };

  const signinWithPassword = (email: string, password: string) => {
    return Server.call(packageName, 'signinWithPassword', email, password).then(
      (response: any) => {
        if (response && response.auth) {
          return updateAuth({
            auth: response.auth,
            accessToken: response.accessToken,
            refreshToken: response.refreshToken,
            refreshTokenExpiresIn: response.refreshTokenExpiresIn,
            refreshTokenExpiresAt: response.refreshTokenExpiresAt,
          });
        } else {
          //TODO: show user feedback
          throw new Error(response?.error || "Couldn't sign in with password");
        }
      }
    );
  };

  const sendSigninCode = async (
    email: string
  ): Promise<true | SigninCodeError> => {
    const response = await Server.call(packageName, 'sendSigninCode', email);
    if (response === true) return true;
    return {
      error:
        response?.error ||
        "Sorry, we couldn't send the code, please try again later",
      ...(response?.action ? { action: response.action } : {}),
      ...(response?.retryAfter ? { retryAfter: response.retryAfter } : {}),
    };
  };

  const signinWithCode = async (
    email: string,
    code: string
  ): Promise<AuthenticationResponse | SigninCodeError> => {
    const response = await Server.call(
      packageName,
      'signinWithCode',
      email,
      code
    );
    if (response && response.auth) {
      return updateAuth({
        auth: response.auth,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken,
        refreshTokenExpiresIn: response.refreshTokenExpiresIn,
        refreshTokenExpiresAt: response.refreshTokenExpiresAt,
      });
    }
    return {
      error: response?.error || "Couldn't sign in with this code",
      ...(response?.action ? { action: response.action } : {}),
      ...(response?.retryAfter ? { retryAfter: response.retryAfter } : {}),
    };
  };

  /** Apply a native Solid-OIDC answer: on success, the session becomes this hook's state. */
  const applyNativeOidc = <
    T extends NativeOidcSigninAnswer | NativeOidcSigninWaiting,
  >(
    answer: T
  ): T => {
    if ('auth' in answer && answer.auth) {
      updateAuth({
        auth: answer.auth,
        accessToken: answer.accessToken,
        refreshToken: answer.refreshToken,
        refreshTokenExpiresIn: answer.refreshTokenExpiresIn,
        refreshTokenExpiresAt: answer.refreshTokenExpiresAt,
      });
    }
    return answer;
  };

  const startNativeOidcSignin = async (options: {
    input?: string;
    redirectUri: string;
    prompt?: 'none';
    providerHint?: string;
  }) => applyNativeOidc(await startNativeOidc(options));

  const completeOidcSignin = async (callbackUrl: string) =>
    applyNativeOidc(await completeNativeOidc(callbackUrl));

  /**
   * Dev-mode webid.email signin. The frontend Signin page opens a /auth/dev
   * iframe, receives {webId, accessToken, refreshToken} via postMessage, and
   * calls this. Backend AuthBackendProvider.signinDev validates the JWT,
   * creates the UserAccount, returns the standard auth response.
   *
   * Phase 5.3 swaps the iframe URL to the real webid.email service —
   * this hook unchanged.
   */
  const signinDev = (input: {
    webId: string;
    accessToken: string;
    refreshToken: string;
    email?: string;
  }) => {
    return Server.call(packageName, 'signinDev', input).then(
      (response: any) => {
        if (response && response.auth) {
          return updateAuth({
            auth: response.auth,
            accessToken: response.accessToken,
            refreshToken: response.refreshToken,
            refreshTokenExpiresIn: response.refreshTokenExpiresIn,
            refreshTokenExpiresAt: response.refreshTokenExpiresAt,
          });
        }
        throw new Error(response?.error || "Couldn't sign in (dev)");
      }
    );
  };

  const signinOAuth = (provider: string, source?: any) => {
    return Server.call(
      packageName,
      'signinOAuth',
      provider,
      source
      // userType,
      // accountType,
    ).then((response) => {
      if (response && response.auth) {
        return updateAuth({
          auth: response.auth,
          accessToken: response.accessToken,
          refreshToken: response.refreshToken,
          refreshTokenExpiresIn: response.refreshTokenExpiresIn,
          refreshTokenExpiresAt: response.refreshTokenExpiresAt,
        });
      }
      // e.g. action 'sign_in_to_link': the email belongs to an account the provider may not
      // be attached to on its own; sign in the way the user did before, then linkOAuthIdentity
      if (response?.error) {
        return response.action
          ? { error: String(response.error), action: String(response.action) }
          : { error: String(response.error) };
      }
      return {
        error: "Couldn't sign in. Please try again or contact support.",
      };
    });
  };

  const createOAuthNonce = (): Promise<{
    nonce: string;
    expiresAt: string;
  }> => {
    return Server.call(packageName, 'createOAuthNonce');
  };

  const linkOAuthIdentity = (
    provider: OAuthProvider,
    source?: any
  ): Promise<LinkOAuthIdentityResult> => {
    return Server.call(packageName, 'linkOAuthIdentity', provider, source).then(
      (response) =>
        response?.linked
          ? { linked: true as const }
          : {
              error: String(
                response?.error || "Couldn't connect this sign-in method."
              ),
            }
    );
  };

  const signinTemporary = () => {
    return Server.call(packageName, 'signinTemporary').then((response) => {
      if (response && response.auth) {
        return updateAuth({
          auth: response.auth,
          accessToken: response.accessToken,
          refreshToken: response.refreshToken,
          refreshTokenExpiresIn: response.refreshTokenExpiresIn,
          refreshTokenExpiresAt: response.refreshTokenExpiresAt,
        });
      } else {
        //TODO: show user feedback
        console.warn("Couldn't sign in temporary");
      }
    });
  };

  const signout = async () => {
    // a check or refresh still under way must not sign the user back in
    bumpSessionGeneration();
    // drop the Authorization header and the scheduled refresh at once, then show signed out in
    // every provider (a provider mounting now shows no user). Until the next sign-in no check or
    // refresh may sign the user back in, whatever is still under way.
    resetAuthClient({ silent: true });
    setSignedOut(true);
    publishSession(undefined);

    // native clients pass their refresh token; browsers send the httpOnly cookie, which the
    // server clears along with the access cookie
    const refreshToken = isNativeTokenStorage()
      ? await getAuthToken(REFRESH_TOKEN)
      : undefined;

    // Capacitor Preferences is asynchronous. Do not reload until both values
    // are gone, otherwise iOS can restore the refresh token on the next mount.
    await Promise.all([
      removeAuthToken(ACCESS_TOKEN),
      removeAuthToken(REFRESH_TOKEN),
    ]);

    const result = await Server.call(packageName, 'signout', refreshToken);
    if (result) {
      // hard refresh to redirect after signout
      window.location.href = '/';
    } else {
      return {
        error: 'signout failed',
      };
    }
  };

  /**
   * Forget the session locally (the server refused it). EVERYTHING goes: a half-signed-in state
   * (no userAccount but still a user) makes a sign-in page that checks `user` redirect back into
   * a RequireAuth page that checks `userAccount` — a render loop.
   */
  const undoSignin = async () => {
    bumpSessionGeneration();
    resetAuthClient({ silent: true });
    publishSession(undefined);
    removeAuthToken(ACCESS_TOKEN);
    removeAuthToken(REFRESH_TOKEN);
  };

  /**
   * Ask the server for the current session: it confirms a valid access token, or refreshes with
   * the refresh token (the httpOnly cookie, or the stored token on native clients).
   */
  const callValidateToken = async (forceRefresh = false) => {
    const refreshToken = isNativeTokenStorage()
      ? await getAuthToken(REFRESH_TOKEN)
      : undefined;
    const response = await Server.call(
      packageName,
      'validateToken',
      refreshToken,
      forceRefresh ? { forceRefresh: true } : undefined
    );
    return { response, sent: refreshToken };
  };

  /**
   * The session an answer about the current session gives. A native client sends its refresh
   * token and a confirmation echoes it back: that echo must not overwrite a token rotated
   * meanwhile by another request, so only a new token is stored.
   */
  const continueSession = (response: any, sent: string | undefined) => {
    const rotated = !!response.refreshToken && response.refreshToken !== sent;
    return updateAuth(
      {
        auth: response.auth,
        accessToken: response.accessToken,
        refreshToken: response.refreshToken,
        refreshTokenExpiresIn: response.refreshTokenExpiresIn,
        refreshTokenExpiresAt: response.refreshTokenExpiresAt,
      },
      { continuing: true, storeRefreshToken: rotated }
    );
  };

  /**
   * Ask the server about the session. Only a refusal signs out; without an answer (the request
   * failed, an empty or `retry` answer, a rate limit) the session and its tokens are kept.
   */
  const checkSession = async (): Promise<SessionCheck> => {
    // after a sign-out only an explicit sign-in starts a session again
    if (isSignedOut()) return { outcome: 'signed-out' };
    const generation = getSessionGeneration();
    let response;
    let sent: string | undefined;
    let failed = false;
    try {
      ({ response, sent } = await callValidateToken());
    } catch (err) {
      console.warn('@_linked/auth: could not check the session', err);
      failed = true;
    }
    // the user signed in or out while this was under way: the answer is about an older session.
    // (An answer about the current session applies even if this provider unmounted meanwhile:
    // it may carry the rotated refresh token, and the tokens are the runtime's.)
    if (getSessionGeneration() !== generation || isSignedOut()) return { outcome: 'superseded' };
    if (failed || isUnanswered(response) || (!response.error && !response.auth)) {
      return { outcome: 'unanswered', retryAfter: response?.retryAfter };
    }
    if (response.error) {
      await undoSignin();
      return { outcome: 'signed-out' };
    }
    return {
      outcome: 'confirmed',
      result: continueSession(response, sent),
    };
  };

  /**
   * Check whether the session is still valid (refreshing it if the access token expired).
   *
   * @returns the authentication response, or false when signed out or when the server could not
   *   answer (then the session is kept)
   */
  const validateToken = async () => {
    const check = await checkSession();
    if (check.outcome === 'confirmed') return check.result;
    // another request confirmed or ended the session meanwhile: answer with where it stands now
    if (check.outcome === 'superseded') return runtimeSession.current ?? false;
    return false;
  };

  /**
   * The refresh the scheduler, the focus handler and the 401 retry run (single flight, see
   * utils/authClient). A network error keeps the session: the next attempt may succeed.
   */
  const refreshSession = async (): Promise<boolean> => {
    // after a sign-out only an explicit sign-in starts a session again
    if (isSignedOut()) return false;
    const generation = getSessionGeneration();
    let response;
    let sent: string | undefined;
    try {
      ({ response, sent } = await callValidateToken(true));
    } catch (err) {
      console.warn('@_linked/auth: could not refresh the session', err);
      return false;
    }
    // the user signed in or out while this was under way: its answer is about an older session.
    // A call that asked for this refresh was made for that older session: it must not be resent
    // as whoever is signed in now.
    if (getSessionGeneration() !== generation || isSignedOut()) return false;
    if (isUnanswered(response) || (!response.error && !response.accessToken)) {
      // no answer (a server failure, a rate limit): keep the session, the next attempt may succeed
      return false;
    }
    if (response.error || !response.accessToken) {
      runtimeSession.refusedRefreshes++;
      await undoSignin();
      return false;
    }
    continueSession(response, sent);
    // the answer named another user (e.g. another tab signed in): a call that asked for this
    // refresh was made for the earlier one and must not be resent as them
    return getSessionGeneration() === generation;
  };

  /**
   * The access token held in memory (web) or storage (native). After a server-rendered page
   * load a web client has none until its first refresh: the token is an httpOnly cookie.
   */
  const getAccessToken = async () => {
    return getAuthToken(ACCESS_TOKEN);
  };

  const removeAccount = (
    proof?: RemoveAccountProof
  ): Promise<RemoveAccountResult> => {
    return proof === undefined
      ? Server.call(packageName, 'removeAccount')
      : Server.call(packageName, 'removeAccount', proof);
  };

  const getReauthenticationMethods = (): Promise<{
    methods: ReauthenticationMethod[];
  }> => {
    return Server.call(packageName, 'getReauthenticationMethods').then(
      (response) => ({
        methods: Array.isArray(response?.methods) ? response.methods : [],
      })
    );
  };

  /**
   * Redeem a verification token. The link works signed out too; when signed in, the session is
   * refreshed (through the single-flight refresh, so it never races a scheduled one) and
   * `emailVerified` turns true without waiting for the next scheduled refresh.
   */
  const verifyEmail = async (token: string): Promise<VerifyEmailResult> => {
    const response: VerifyEmailResult | null = await Server.call(
      packageName,
      'verifyEmail',
      token
    );
    if (!response) {
      return {
        error:
          "Couldn't verify your email. Please try again or contact support.",
      };
    }
    if ('verified' in response && response.verified === true && userAccount) {
      await refreshAccessToken();
    }
    return response;
  };

  /**
   * Send a new verification link. When the server answers `{verified:true}` (the email was
   * verified elsewhere, e.g. in another tab), the session is refreshed the same way as in
   * `verifyEmail`, so `emailVerified` turns true here too.
   */
  const resendEmailVerification =
    async (): Promise<ResendEmailVerificationResult> => {
      const response: ResendEmailVerificationResult | null = await Server.call(
        packageName,
        'resendEmailVerification'
      );
      if (!response) {
        return {
          error: "Sorry, we couldn't send the email, please try again later",
        };
      }
      if ('verified' in response && response.verified === true && userAccount) {
        await refreshAccessToken();
      }
      return response;
    };

  // Return the user object and auth methods
  return {
    user,
    userAccount,
    signinOAuth,
    linkOAuthIdentity,
    createOAuthNonce,
    signout,
    updateAuth,
    signinWithPassword,
    sendSigninCode,
    signinWithCode,
    startNativeOidcSignin,
    completeOidcSignin,
    signinDev,
    signinTemporary,
    createAccount,
    validateToken,
    getAccessToken,
    removeAccount,
    getReauthenticationMethods,
    emailVerified: auth?.emailVerified === true,
    verifyEmail,
    resendEmailVerification,
    validating,
  };
}
