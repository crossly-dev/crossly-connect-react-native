/**
 * The WebView's cookie jar. iOS: the login session's own store, read by the native module (the login never runs on
 * WKWebsiteDataStore.default(); src/native.ts says why). Android: @preeternal/react-native-cookie-manager (the
 * seller app's library: it reads the SAME CookieManager react-native-webview writes, includes HttpOnly cookies and
 * matches `.domain` cookies properly).
 *
 * Loaded on first use (dynamic import), not at import: the library looks its native half up when loaded, and a partner app that
 * imports this package in Expo Go must not crash (canProxy() refuses there before any cookie is read).
 */
import { cookieUrls, type JarCookie, toUploadCookies } from './cookies';
import { getNative } from './native';
import type { ConnectSessionLogin, UploadCookie } from './types';

interface CookieManagerLike {
  getAsArray(url: string, opts?: { iosCookieStore?: 'webKit' | 'nsHttp' }): Promise<readonly JarCookie[]>;
  clearAll(opts?: { iosCookieStore?: 'webKit' | 'nsHttp' }): Promise<unknown>;
}

/** Where the WebView keeps cookies on iOS (WebKit's store, not NSHTTPCookieStorage). Ignored on Android. */
const WEBVIEW_STORE = { iosCookieStore: 'webKit' } as const;

async function jar(): Promise<CookieManagerLike> {
  const mod = (await import('@preeternal/react-native-cookie-manager')) as unknown as {
    default?: CookieManagerLike;
  } & CookieManagerLike;
  return mod.default ?? mod;
}

/**
 * Every cookie of the session's domains the WebView holds, in the upload shape. `iosSession`: the native login
 * session whose store holds them (iOS); null reads the shared jar (Android).
 */
export async function readSessionCookies(
  login: Pick<ConnectSessionLogin, 'url' | 'cookieDomains'>,
  iosSession: string | null = null,
): Promise<UploadCookie[]> {
  const native = getNative();
  if (iosSession && !native) throw new Error('native_module_missing');
  const get: (url: string) => Promise<readonly JarCookie[]> =
    iosSession && native
      ? (url) => native.cookies(iosSession, url)
      : async (url) => (await jar()).getAsArray(url, WEBVIEW_STORE);
  const read = await Promise.all(cookieUrls(login).map(async (url) => ({ url, cookies: await get(url) })));
  return toUploadCookies(read, login.cookieDomains);
}

/**
 * Sign the WebView out of everything (its whole cookie store, every site). Only on the partner's request
 * (`clearCookiesFirst`): a login for a NEW account must not inherit the account the WebView is already signed in to.
 */
export async function clearAllWebviewCookies(): Promise<void> {
  await (await jar()).clearAll(WEBVIEW_STORE);
}
