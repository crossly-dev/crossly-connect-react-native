/**
 * <CrosslyConnect session={...} onResult={...} />: signs a seller in to a marketplace inside a WebView whose
 * marketplace traffic goes through the seller's own Crossly proxy (via the relay), and hands the resulting session to
 * Crossly. Headless: it draws only the WebView; every other pixel comes from the partner's render props.
 *
 * Order (the invariant is "no marketplace login ever leaves from a non-proxy IP"):
 *   1. OAuth session (`session.oauth`): open the authorize URL in the system browser / auth session, report. Done.
 *   2. canProxy(); no relay, or a device that cannot proxy -> `blocked`, the WebView never mounts.
 *   3. Renew the relay first if it is about to expire, apply it natively, optionally clear the WebView's cookies.
 *      iOS: "apply" = begin a login session, a brand-new data store with the route set before its one WebView
 *      exists (the module's own view: react-native-webview only runs on the shared default store, which WebKit bug
 *      316948 lets bypass the proxy for hosts it already reached). Cookies are read from that store.
 *   4. Mount the WebView on `session.login.url`. Each navigation is tested against `loggedInMatchers`; on a match
 *      (or the partner's "I'm signed in" control) read the cookies of `cookieDomains` and POST them with the upload
 *      token.
 *   5. Renew the relay 3 minutes before each expiry; a failed renewal unmounts the WebView (`blocked`). On iOS a
 *      renewal onto a different relay ends the session and remounts the WebView on a new one: a used store is never
 *      re-pointed.
 *   6. Unmount / blocked / done: the WebView goes first, then the proxy route is cleared (iOS: the session ends).
 */
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Platform, type StyleProp, View, type ViewStyle } from 'react-native';
import { WebView, type WebViewMessageEvent, type WebViewNavigation } from 'react-native-webview';

import { type FetchLike, renewRelay, uploadCookies } from './api';
import { canProxy } from './can-proxy';
import { clearAllWebviewCookies, readSessionCookies } from './cookie-jar';
import { compileMatchers, isLoggedInUrl } from './login-matchers';
import { clearRoute, getLoginWebView, getNative, type LoopbackAuth, purgeSessionCookies } from './native';
import { type OpenAuthSession, runOAuth } from './oauth';
import { nativeRouteOf, needsRenewalNow, renewDelayMs } from './relay';
import {
  type BlockedReason,
  type ConnectResult,
  type ConnectSession,
  type ConnectSessionRelay,
  CrosslyConnectError,
} from './types';

export type CrosslyConnectPhase = 'preparing' | 'login' | 'blocked' | 'done';

/** What the partner's controls (rendered under the WebView) get. */
export interface CrosslyConnectControlsState {
  /** The page the WebView is on. */
  currentUrl: string;
  /** A navigation matched `loggedInMatchers` (an upload follows unless `autoDetect` is off). */
  loggedInDetected: boolean;
  /** Cookies are being read / uploaded. */
  uploading: boolean;
  /** Upload the session now: the "I'm signed in" button, for when detection misses. */
  confirmLoggedIn: () => void;
}

export interface CrosslyConnectProps {
  /** The ConnectSession JSON the partner's server got from POST /v1/partner/sellers/:id/connect-sessions. */
  session: ConnectSession;
  /** Called once per session: connected, blocked, or the OAuth outcome. */
  onResult: (result: ConnectResult) => void;
  /** Recoverable problems (an upload that failed, no cookies yet, a renewal that failed). `auto` = from detection. */
  onError?: (error: CrosslyConnectError, info: { auto: boolean }) => void;
  /** Style of the outer View (it defaults to flex: 1). */
  style?: StyleProp<ViewStyle>;
  /** Shown instead of the login when the device or the session cannot proxy. No direct login exists. */
  renderBlocked?: (info: { reason: BlockedReason }) => ReactNode;
  /** Shown while preparing the route, while a page loads, and while an OAuth page is open. */
  renderLoading?: () => ReactNode;
  /** Rendered under the WebView: the partner's own header/footer/"I'm signed in" control. */
  renderControls?: (state: CrosslyConnectControlsState) => ReactNode;
  /** Shown after the session was handed over (the WebView is gone by then). */
  renderComplete?: (result: ConnectResult) => ReactNode;
  /** Sign the WebView out of every site first (a login for a NEW account). Clears the app's whole WebView jar. */
  clearCookiesFirst?: boolean;
  /** Upload as soon as a navigation matches `loggedInMatchers`. Default true. */
  autoDetect?: boolean;
  /** Wait after a logged-in match before reading cookies (some land on the redirect's first XHR). Default 1500. */
  settleMs?: number;
  /** OAuth sessions: open the authorize URL in an auth session (e.g. expo-web-browser openAuthSessionAsync). */
  openAuthSession?: OpenAuthSession;
  /** WebView user agent override (also what is reported to Crossly). Default: the WebView's own. */
  userAgent?: string;
  /** Crossly API origin + `/api`. Default https://crossly.net/api. */
  apiBaseUrl?: string;
  /** Inject a fetch (tests, custom networking). */
  fetch?: FetchLike;
}

/** Reports the WebView's own user agent to the component (a UA string only; nothing else leaves the page). */
const UA_PROBE = `(function(){try{window.ReactNativeWebView.postMessage(JSON.stringify({__crosslyConnect:'ua',ua:navigator.userAgent}))}catch(e){}})();true;`;

/** Schemes the WebView may load. Anything else (intent:, app links) would leave the proxied WebView: refused. */
function loadable(url: string): boolean {
  return /^(https?:|about:|data:|blob:)/i.test(url);
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function CrosslyConnect(props: CrosslyConnectProps) {
  const { session, style, renderBlocked, renderLoading, renderControls, renderComplete } = props;
  const autoDetect = props.autoDetect ?? true;
  const settleMs = props.settleMs ?? 1500;

  const [phase, setPhase] = useState<CrosslyConnectPhase>('preparing');
  const [blockedReason, setBlockedReason] = useState<BlockedReason>('unsupported');
  const [result, setResult] = useState<ConnectResult | null>(null);
  const [relay, setRelay] = useState<ConnectSessionRelay | null>(null);
  // Android: the loopback forwarder's own credential, answering its 407 (never the relay token).
  const [loopbackAuth, setLoopbackAuth] = useState<LoopbackAuth | null>(null);
  const [currentUrl, setCurrentUrl] = useState(session.login?.url ?? '');
  const [loggedInDetected, setLoggedInDetected] = useState(false);
  const [uploading, setUploading] = useState(false);
  // iOS: the native login session (its own proxied store) and whether its first page is still loading.
  const [nativeSession, setNativeSession] = useState<string | null>(null);
  const [firstLoad, setFirstLoad] = useState(true);
  const nativeSessionRef = useRef<string | null>(null);
  const adoptNativeSession = useCallback((next: string | null) => {
    nativeSessionRef.current = next;
    setNativeSession(next);
    setFirstLoad(true);
  }, []);

  // Latest props/state for async callbacks.
  const propsRef = useRef(props);
  propsRef.current = props;
  const phaseRef = useRef<CrosslyConnectPhase>('preparing');
  phaseRef.current = phase;
  const liveRef = useRef(true);
  const reportedRef = useRef(false);
  const uploadingRef = useRef(false);
  const uaRef = useRef<string | undefined>(props.userAgent);
  const settleTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const matchers = useMemo(() => compileMatchers(session.login?.loggedInMatchers ?? []), [session.login]);
  const apiOpts = useCallback(() => ({ baseUrl: propsRef.current.apiBaseUrl, fetch: propsRef.current.fetch }), []);

  const report = useCallback((r: ConnectResult) => {
    if (reportedRef.current) return;
    reportedRef.current = true;
    setResult(r);
    propsRef.current.onResult(r);
  }, []);

  const fail = useCallback((err: CrosslyConnectError, auto: boolean) => {
    propsRef.current.onError?.(err, { auto });
  }, []);

  const block = useCallback(
    (reason: BlockedReason) => {
      if (phaseRef.current === 'blocked' || phaseRef.current === 'done') return;
      phaseRef.current = 'blocked';
      setBlockedReason(reason);
      setPhase('blocked');
      report({ type: 'blocked', sessionId: session.id, platform: session.platform, reason });
    },
    [report, session.id, session.platform],
  );

  // 1–3: prepare once per session. The WebView mounts only after the route is applied.
  useEffect(() => {
    let live = true;
    liveRef.current = true;
    reportedRef.current = false;
    phaseRef.current = 'preparing';
    setPhase('preparing');
    setRelay(null);
    adoptNativeSession(null);
    setResult(null);
    setLoggedInDetected(false);
    setCurrentUrl(session.login?.url ?? '');

    void (async () => {
      if (session.oauth) {
        try {
          const r = await runOAuth(session.oauth.authorizeUrl, propsRef.current.openAuthSession);
          if (!live) return;
          phaseRef.current = 'done';
          setPhase('done');
          report({ type: 'oauth', sessionId: session.id, platform: session.platform, ...r });
        } catch (err) {
          if (live) fail(new CrosslyConnectError('oauth_failed', messageOf(err), { retryable: true }), false);
        }
        return;
      }

      if (!session.login?.url || !nativeRouteOf(session.relay)) return block('relay_unavailable');
      const cap = await canProxy();
      if (!live) return;
      if (!cap.ok) return block(cap.reason ?? 'unsupported');

      let current = session.relay!;
      if (needsRenewalNow(current.expiresAt)) {
        try {
          current = await renewRelay(session.id, session.uploadToken, apiOpts());
        } catch (err) {
          if (!live) return;
          fail(
            err instanceof CrosslyConnectError ? err : new CrosslyConnectError('relay_renewal_failed', messageOf(err)),
            false,
          );
          return block('relay_renewal_failed');
        }
        if (!live) return;
      }
      const route = nativeRouteOf(current);
      const native = getNative();
      if (!route || !native) return block(route ? 'unsupported' : 'relay_unavailable');
      let iosSession: string | null = null;
      let auth: LoopbackAuth | null = null;
      try {
        if (Platform.OS === 'ios') iosSession = await native.begin(route);
        else auth = await native.apply(route);
      } catch {
        await clearRoute(null);
        if (live) block('proxy_apply_failed');
        return;
      }
      if (!live) {
        void clearRoute(iosSession); // closed while applying: the cleanup already ran, so remove the route now
        return;
      }
      // iOS: the session's store is brand new, nothing to sign out of. Android: nothing to clear still works.
      if (propsRef.current.clearCookiesFirst && !iosSession) {
        await clearAllWebviewCookies().catch(() => undefined);
        if (!live) {
          void clearRoute(null);
          return;
        }
      }
      adoptNativeSession(iosSession);
      setLoopbackAuth(auth);
      setRelay(current);
      phaseRef.current = 'login';
      setPhase('login');
    })();

    return () => {
      live = false;
      liveRef.current = false;
      if (settleTimer.current) clearTimeout(settleTimer.current);
      void clearRoute(nativeSessionRef.current);
      nativeSessionRef.current = null;
      const login = propsRef.current.session.login;
      if (login) void purgeSessionCookies(login);
    };
    // Once per session: a new session id starts over.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.id]);

  // 6: the WebView is gone (blocked / done): remove the route.
  useEffect(() => {
    if (phase === 'blocked' || phase === 'done') {
      void clearRoute(nativeSessionRef.current);
      nativeSessionRef.current = null;
      // Android: the marketplace session must not stay in the app's WebView store (handed over or abandoned).
      const login = propsRef.current.session.login;
      if (login) void purgeSessionCookies(login);
    }
  }, [phase]);

  // 5: renew the relay before it expires; without a fresh route the login cannot finish on the right IP.
  useEffect(() => {
    if (!relay || phase !== 'login') return;
    const timer = setTimeout(() => {
      void (async () => {
        try {
          const next = await renewRelay(session.id, session.uploadToken, apiOpts());
          const route = nativeRouteOf(next);
          const native = getNative();
          if (!route || !native)
            throw new CrosslyConnectError('relay_renewal_failed', 'Crossly returned no usable route.');
          if (!liveRef.current || phaseRef.current !== 'login') return;
          const current = nativeSessionRef.current;
          if (Platform.OS === 'ios') {
            if (!current) throw new CrosslyConnectError('relay_renewal_failed', 'The login session has ended.');
            // Same relay: the token changes in place. A different relay: end this session (its store has
            // connection history) and remount the WebView on a new one.
            if (!(await native.renew(current, route))) {
              await native.end(current);
              const fresh = await native.begin(route);
              if (!liveRef.current || phaseRef.current !== 'login') {
                await native.end(fresh).catch(() => undefined); // closed meanwhile: the new store goes too
                return;
              }
              adoptNativeSession(fresh);
            }
          } else {
            const auth = await native.apply(route);
            if (liveRef.current) setLoopbackAuth(auth);
          }
          if (liveRef.current) setRelay(next);
        } catch (err) {
          if (!liveRef.current || phaseRef.current !== 'login') return;
          fail(
            err instanceof CrosslyConnectError ? err : new CrosslyConnectError('relay_renewal_failed', messageOf(err)),
            false,
          );
          block('relay_renewal_failed');
        }
      })();
    }, renewDelayMs(relay.expiresAt));
    return () => clearTimeout(timer);
  }, [relay, phase, session.id, session.uploadToken, apiOpts, fail, block, adoptNativeSession]);

  // 4: read the jar and hand the session over.
  const upload = useCallback(
    async (auto: boolean) => {
      const login = session.login;
      if (!login || uploadingRef.current || phaseRef.current !== 'login') return;
      uploadingRef.current = true;
      setUploading(true);
      try {
        const cookies = await readSessionCookies(login, Platform.OS === 'ios' ? nativeSessionRef.current : null);
        if (cookies.length === 0) {
          throw new CrosslyConnectError('no_cookies', 'No session cookies yet: the seller may not be signed in.', {
            retryable: true,
          });
        }
        const res = await uploadCookies(
          session.id,
          session.uploadToken,
          { cookies, userAgent: uaRef.current || 'unknown' },
          apiOpts(),
        );
        phaseRef.current = 'done';
        void purgeSessionCookies(login); // Crossly has the session now
        if (liveRef.current) setPhase('done');
        report({
          type: 'connected',
          sessionId: session.id,
          platform: session.platform,
          accountId: session.accountId,
          status: res.status ?? 'uploaded',
          cookieCount: cookies.length,
        });
      } catch (err) {
        if (auto && liveRef.current) setLoggedInDetected(false); // a later navigation may match again
        fail(
          err instanceof CrosslyConnectError
            ? err
            : new CrosslyConnectError('upload_failed', messageOf(err), { retryable: true }),
          auto,
        );
      } finally {
        uploadingRef.current = false;
        if (liveRef.current) setUploading(false);
      }
    },
    [session, apiOpts, report, fail],
  );

  const onUrl = (url: string) => {
    setCurrentUrl(url);
    if (!autoDetect || loggedInDetected || !isLoggedInUrl(matchers, url)) return;
    setLoggedInDetected(true);
    if (settleTimer.current) clearTimeout(settleTimer.current);
    settleTimer.current = setTimeout(() => void upload(true), settleMs);
  };

  const onMessage = (e: WebViewMessageEvent) => {
    try {
      const msg = JSON.parse(e.nativeEvent.data) as { __crosslyConnect?: string; ua?: unknown };
      if (msg.__crosslyConnect === 'ua' && typeof msg.ua === 'string' && !propsRef.current.userAgent) {
        uaRef.current = msg.ua.slice(0, 512);
      }
    } catch {
      // Not our message (the marketplace page may post its own): ignored.
    }
  };

  const outer: StyleProp<ViewStyle> = [{ flex: 1 }, style];

  if (phase === 'blocked') return <View style={outer}>{renderBlocked?.({ reason: blockedReason }) ?? null}</View>;
  if (phase === 'done') return <View style={outer}>{result ? (renderComplete?.(result) ?? null) : null}</View>;
  if (phase === 'preparing' || !session.login || !relay) return <View style={outer}>{renderLoading?.() ?? null}</View>;

  const controls =
    renderControls?.({
      currentUrl,
      loggedInDetected,
      uploading,
      confirmLoggedIn: () => void upload(false),
    }) ?? null;

  if (Platform.OS === 'ios') {
    // The module's own WKWebView on this login's session store (keyed by it: a new session is a new WebView).
    const LoginWebView = getLoginWebView();
    if (!LoginWebView || !nativeSession) return <View style={outer}>{renderLoading?.() ?? null}</View>;
    return (
      <View style={outer}>
        <View style={{ flex: 1 }}>
          <LoginWebView
            key={nativeSession}
            style={{ flex: 1 }}
            session={nativeSession}
            url={session.login.url}
            userAgent={props.userAgent}
            onNavigation={(e) => {
              if (!e.nativeEvent.loading) setFirstLoad(false);
              onUrl(e.nativeEvent.url);
            }}
            onUserAgent={(e) => {
              if (!propsRef.current.userAgent) uaRef.current = e.nativeEvent.userAgent.slice(0, 512);
            }}
            // The module refuses a session that ended or already had a WebView: never a login on a used store.
            onRefused={() => block('proxy_apply_failed')}
          />
          {firstLoad && renderLoading ? (
            <View style={{ position: 'absolute', top: 0, right: 0, bottom: 0, left: 0 }}>{renderLoading()}</View>
          ) : null}
        </View>
        {controls}
      </View>
    );
  }

  return (
    <View style={outer}>
      <WebView
        style={{ flex: 1 }}
        source={{ uri: session.login.url }}
        onNavigationStateChange={(e: WebViewNavigation) => onUrl(e.url)}
        onShouldStartLoadWithRequest={(req) => loadable(req.url)}
        onMessage={onMessage}
        injectedJavaScriptBeforeContentLoaded={UA_PROBE}
        userAgent={props.userAgent}
        thirdPartyCookiesEnabled
        sharedCookiesEnabled
        // Android only (iOS returned above): the process-wide proxy override routes it to the in-app loopback
        // forwarder, which holds the relay token; CookieManager holds the jar. The WebView answers the forwarder's
        // 407 with the forwarder's own per-login credential.
        cacheEnabled
        incognito={false}
        basicAuthCredential={loopbackAuth ?? undefined}
        // New-window links stay in this (proxied) WebView instead of the system browser.
        setSupportMultipleWindows={false}
        domStorageEnabled
        javaScriptEnabled
        startInLoadingState={!!renderLoading}
        renderLoading={renderLoading ? () => <View style={{ flex: 1 }}>{renderLoading()}</View> : undefined}
      />
      {controls}
    </View>
  );
}
