/**
 * OAuth marketplaces (`session.oauth`): no WebView and no proxy — the seller authorizes Crossly's app in the system
 * browser and the marketplace redirects to Crossly's server, which finishes the connection. The app only opens the
 * page and reports what it saw; the partner's server learns the outcome from the session status or webhook.
 *
 * `openAuthSession` lets the partner use an auth session (e.g. expo-web-browser's openAuthSessionAsync, bound to a
 * redirect URL its app handles); without one the URL goes to the system browser through Linking.
 */
import { Linking } from 'react-native';

export interface AuthSessionResult {
  type: string;
  url?: string;
}

export type OpenAuthSession = (authorizeUrl: string) => Promise<AuthSessionResult>;

export async function runOAuth(
  authorizeUrl: string,
  openAuthSession?: OpenAuthSession,
): Promise<{ outcome: 'completed' | 'dismissed' | 'opened'; url?: string }> {
  if (!/^https:\/\//i.test(authorizeUrl)) throw new Error('The authorize URL is not https.');
  if (openAuthSession) {
    const r = await openAuthSession(authorizeUrl);
    if (r.type === 'success') return { outcome: 'completed', ...(r.url ? { url: r.url } : {}) };
    if (r.type === 'opened') return { outcome: 'opened' };
    return { outcome: 'dismissed' };
  }
  await Linking.openURL(authorizeUrl);
  return { outcome: 'opened' };
}
