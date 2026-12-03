/**
 * Which URLs to read the WebView's cookie jar for, and the jar's cookies in the upload shape. Pure (no native
 * import), so it is unit-tested; cookie-jar.ts does the reading.
 */
import type { ConnectSessionLogin, UploadCookie } from './types';

/** A raw cookie as the cookie manager returns it. */
export interface JarCookie {
  name: string;
  value: string;
  domain?: string;
  path?: string;
  /** ISO string (or anything Date parses). */
  expires?: string;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: string;
}

/** `https://www.mercari.com/login/` / `.poshmark.com` / `depop.com` -> the bare host. */
export function hostOf(entry: string): string {
  const s = entry.trim().toLowerCase();
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:]+)/.exec(s);
  const host = m ? m[1]! : s.split(/[/?#:]/)[0]!;
  return host.replace(/^\.+/, '');
}

/**
 * The origins to read: one per cookie domain, plus the login page's own origin (host-only cookies such as Mercari's
 * on www.mercari.com only come back for their exact host). Deduped, https.
 */
export function cookieUrls(login: Pick<ConnectSessionLogin, 'url' | 'cookieDomains'>): string[] {
  const hosts = new Set<string>();
  for (const d of login.cookieDomains) {
    const h = hostOf(d);
    if (h) hosts.add(h);
  }
  const loginHost = hostOf(login.url);
  if (loginHost && domainAllowed(loginHost, login.cookieDomains)) hosts.add(loginHost);
  return [...hosts].map((h) => `https://${h}`);
}

/** Whether a cookie's domain sits on (or under) one of the session's cookie domains. */
export function domainAllowed(cookieDomain: string, cookieDomains: readonly string[]): boolean {
  const d = hostOf(cookieDomain);
  return cookieDomains.some((entry) => {
    const allowed = hostOf(entry);
    return !!allowed && (d === allowed || d.endsWith(`.${allowed}`));
  });
}

function sameSiteOf(raw: string | undefined): 'Strict' | 'Lax' | 'None' {
  const v = (raw ?? '').toLowerCase();
  if (v === 'strict') return 'Strict';
  if (v === 'none' || v === 'no_restriction') return 'None';
  return 'Lax';
}

/**
 * The jar's cookies for every URL, in the upload shape: deduped on (name, domain, path), restricted to the session's
 * cookie domains, a cookie without a domain taken as host-only on the URL it was read for.
 */
export function toUploadCookies(
  read: ReadonlyArray<{ url: string; cookies: readonly JarCookie[] }>,
  cookieDomains: readonly string[],
): UploadCookie[] {
  const out = new Map<string, UploadCookie>();
  for (const { url, cookies } of read) {
    const urlHost = hostOf(url);
    for (const c of cookies) {
      if (!c.name) continue;
      const domain = c.domain && c.domain.trim() ? c.domain.trim() : urlHost;
      if (!domainAllowed(domain, cookieDomains)) continue;
      const path = c.path || '/';
      const key = `${c.name}\u0000${domain.toLowerCase()}\u0000${path}`;
      if (out.has(key)) continue;
      const expires = c.expires ? new Date(c.expires).getTime() : NaN;
      out.set(key, {
        name: c.name,
        value: c.value ?? '',
        domain,
        path,
        ...(Number.isFinite(expires) ? { expires } : {}),
        httpOnly: c.httpOnly ?? false,
        secure: c.secure ?? true,
        sameSite: sameSiteOf(c.sameSite),
      });
    }
  }
  return [...out.values()];
}
