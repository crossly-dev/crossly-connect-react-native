/**
 * The JS face of the native module `CrosslyConnect` (ios/CrosslyConnectModule.swift,
 * android/.../CrosslyConnectModule.kt): routes the WebView's marketplace traffic through the Crossly relay.
 *
 *   iOS 17+   a login SESSION: `begin` starts an in-app loopback forwarder (127.0.0.1, random port; it opens TLS to
 *             the relay and sends the token preemptively, marketplace hosts on 443 only: WKWebView's own proxy auth
 *             is unreliable) and, once it listens, a brand-new WKWebsiteDataStore.nonPersistent() proxied through it
 *             (plain CONNECT to 127.0.0.1, no credential, matchDomains = the marketplace hosts, no failover), and
 *             the module's own view (getLoginWebView) builds
 *             the one WKWebView on it. Never the default store: WebKit bug 316948 (unfixed in shipped iOS 17/18)
 *             keeps a used store's connection pool after a proxy change, so hosts it already reached go DIRECT.
 *             `renew` swaps the forwarder's token only for the same relay (false: end, begin anew, remount); `cookies`
 *             reads that store; `end` stops the forwarder and drops the store. react-native-webview is not used on
 *             iOS: it cannot take a data store.
 *   Android   the same forwarder in Kotlin (android/.../LoopbackRelayForwarder.kt): androidx.webkit
 *             ProxyController.setProxyOverride `http://127.0.0.1:<port>` with reverse bypass (only the marketplace
 *             hosts use it). Android WebView cannot authenticate to an HTTPS proxy (ERR_PROXY_AUTH_UNSUPPORTED), so the
 *             forwarder holds the token. `apply` resolves to the forwarder's random per-login LOOPBACK credential,
 *             the WebView's `basicAuthCredential` for the forwarder's 407 (other apps cannot use the port). `apply`
 *             with the same relay + hosts swaps the token in place, a different route replaces the forwarder;
 *             `purgeCookies` deletes the login's cookies from the WebView store; `clear` removes the override and
 *             closes the forwarder.
 *
 * A build without the native half (Expo Go, an app not rebuilt after installing this package) gets null and the
 * login is refused, never run on the phone's own IP.
 */
import { requireNativeView, requireOptionalNativeModule } from 'expo';
import type { ComponentType } from 'react';
import { Platform, type StyleProp, type ViewStyle } from 'react-native';

import { cookieUrls, type JarCookie } from './cookies';
import type { NativeRoute } from './relay';
import type { ConnectSessionLogin } from './types';

export interface NativeCapability {
  supported: boolean;
  reason?: string;
}

/** Android: the loopback forwarder's own credential (answers its 407; useless off this phone and this login). */
export interface LoopbackAuth {
  username: string;
  password: string;
}

export interface CrosslyConnectNative {
  capability(): Promise<NativeCapability>;
  /** Android: route the process's WebViews through a loopback forwarder (same relay + hosts = token swap only). */
  apply(route: NativeRoute): Promise<LoopbackAuth>;
  /** Android: remove the route and close the forwarder. */
  clear(): Promise<void>;
  /** Android: expire every cookie the WebView store sends to these https URLs, then flush. */
  purgeCookies(urls: string[]): Promise<void>;
  /** iOS: a fresh proxied store for one login; returns its session id. */
  begin(route: NativeRoute): Promise<string>;
  /** iOS: true = new token applied (same relay); false = a different relay, rebuild with a new session. */
  renew(session: string, route: NativeRoute): Promise<boolean>;
  /** iOS: the cookies the session's store sends to `url`. */
  cookies(session: string, url: string): Promise<JarCookie[]>;
  /** iOS: sign the session's store out. */
  clearCookies(session: string): Promise<void>;
  /** iOS: drop the session and its store. */
  end(session: string): Promise<void>;
}

let cached: CrosslyConnectNative | null | undefined;

/** The native module, or null in a build that does not carry it. */
export function getNative(): CrosslyConnectNative | null {
  if (cached === undefined) {
    try {
      cached = requireOptionalNativeModule<CrosslyConnectNative>('CrosslyConnect');
    } catch {
      cached = null; // linked but failed to load: a device that cannot proxy
    }
  }
  return cached;
}

/**
 * The login is over. iOS: drop the session (its store and cookies go with it; null = nothing to drop). Android:
 * remove the override, every WebView goes direct again. Safe when nothing was applied.
 */
export async function clearRoute(session: string | null): Promise<void> {
  try {
    const native = getNative();
    if (Platform.OS === 'ios') {
      if (session) await native?.end(session);
    } else {
      await native?.clear();
    }
  } catch {
    // The WebView is already unmounted when this runs, and the next apply (or a new session) replaces the route.
  }
}

/**
 * Android: delete the login's cookies (`cookieDomains` + the login host) from the app's WebView store and flush, so the
 * marketplace session does not stay on the phone once Crossly has it or the login ended. iOS: nothing to do (the
 * session's own store is dropped with it). Never throws.
 */
export async function purgeSessionCookies(login: Pick<ConnectSessionLogin, 'url' | 'cookieDomains'>): Promise<void> {
  if (Platform.OS !== 'android') return;
  try {
    await getNative()?.purgeCookies(cookieUrls(login));
  } catch {
    // No WebView provider: there is no store to clean either.
  }
}

export interface LoginWebViewProps {
  style?: StyleProp<ViewStyle>;
  /** From `begin`; a session that already had a WebView (or has ended) is refused. */
  session: string;
  url: string;
  userAgent?: string;
  onNavigation?: (e: { nativeEvent: { url: string; loading: boolean } }) => void;
  onUserAgent?: (e: { nativeEvent: { userAgent: string } }) => void;
  onRefused?: (e: { nativeEvent: { reason: string } }) => void;
}

let loginView: ComponentType<LoginWebViewProps> | null | undefined;

/** iOS: the login WebView on a session's own store, or null in a build without it. */
export function getLoginWebView(): ComponentType<LoginWebViewProps> | null {
  if (loginView === undefined) {
    try {
      loginView = getNative() ? (requireNativeView<LoginWebViewProps>('CrosslyConnect') as unknown as ComponentType<LoginWebViewProps>) : null;
    } catch {
      loginView = null;
    }
  }
  return loginView;
}
