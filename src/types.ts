/**
 * The wire shapes of the partner connect flow (the Crossly Partner API).
 *
 * The partner's SERVER creates a ConnectSession with its partner key
 * (`POST /v1/partner/sellers/:id/connect-sessions`) and hands the JSON to its app; the app renders
 * <CrosslyConnect session={...} />. The app never holds the partner key: it only uses the session's single-purpose
 * `uploadToken`.
 */

/** Timestamps arrive as epoch milliseconds or ISO-8601 strings; both are accepted. */
export type Timestamp = number | string;

export interface ConnectSessionLogin {
  /** The marketplace login page the WebView opens. */
  url: string;
  /** Domains (or origins) whose cookies make up the session, e.g. `poshmark.com` or `https://www.mercari.com`. */
  cookieDomains: string[];
  /**
   * When the seller counts as signed in, tested against every navigated URL (lower-cased). Each entry is a regular
   * expression source, case-insensitive; an entry starting with `!` must NOT match. Signed in = no `!` entry
   * matches and (there is no positive entry, or at least one positive entry matches).
   */
  loggedInMatchers: string[];
}

export interface ConnectSessionRelay {
  host: string;
  port: number;
  scheme: 'https';
  username: string;
  /** The sealed relay token: a secret. Never log or display it. */
  password: string;
  /** Marketplace hosts that go through the relay (each also covers its subdomains). */
  hosts: string[];
  expiresAt: Timestamp;
}

export interface ConnectSession {
  id: string;
  platform: string;
  accountId: string | null;
  status: ConnectSessionStatus;
  expiresAt: Timestamp;
  login: ConnectSessionLogin | null;
  /** null only for OAuth platforms. */
  relay: ConnectSessionRelay | null;
  oauth: { authorizeUrl: string } | null;
  /** Single use for /cookies (15 min), reusable for /relay. A secret. */
  uploadToken: string;
}

export type ConnectSessionStatus = 'open' | 'uploaded' | 'active' | 'failed' | 'expired';

/** Why a device cannot route the login through the relay (canProxy). */
export type CanProxyReason = 'ios_too_old' | 'android_no_proxy_override' | 'expo_go' | 'unsupported';

export interface CanProxyResult {
  ok: boolean;
  reason?: CanProxyReason;
}

/**
 * Why <CrosslyConnect> refused to open the login. There is no direct (unproxied) path: every one of these means the
 * seller cannot connect from this device right now.
 */
export type BlockedReason =
  | CanProxyReason
  /** The session carries no relay (and is not OAuth), or the login config is missing. */
  | 'relay_unavailable'
  /** The native module refused the route. */
  | 'proxy_apply_failed'
  /** The relay token could not be renewed before it expired. */
  | 'relay_renewal_failed';

export type ConnectResult =
  | {
      type: 'connected';
      sessionId: string;
      platform: string;
      accountId: string | null;
      /** Session status the server answered with (usually `uploaded`; `active` once verified). */
      status: ConnectSessionStatus;
      cookieCount: number;
    }
  | { type: 'blocked'; sessionId: string; platform: string; reason: BlockedReason }
  | {
      type: 'oauth';
      sessionId: string;
      platform: string;
      /**
       * `completed`: the auth session returned to the redirect URL (`url` is it); `dismissed`: the seller closed it;
       * `opened`: handed to the system browser with no way to observe the end. In every case the partner's server
       * learns the outcome from GET /v1/partner/connect-sessions/:id or the `connection.active` webhook.
       */
      outcome: 'completed' | 'dismissed' | 'opened';
      url?: string;
    };

export type CrosslyConnectErrorCode =
  | 'no_cookies'
  | 'upload_failed'
  | 'relay_renewal_failed'
  | 'oauth_failed'
  | 'network';

export class CrosslyConnectError extends Error {
  readonly code: CrosslyConnectErrorCode;
  /** HTTP status of a failed Crossly call, when there was one. */
  readonly status?: number;
  /** Server error code from the `{ error: { code } }` envelope, when there was one. */
  readonly serverCode?: string;
  /** Whether trying again (e.g. the seller tapping "I'm signed in" again) can succeed. */
  readonly retryable: boolean;

  constructor(
    code: CrosslyConnectErrorCode,
    message: string,
    opts: { status?: number; serverCode?: string; retryable?: boolean } = {},
  ) {
    super(message);
    this.name = 'CrosslyConnectError';
    this.code = code;
    this.status = opts.status;
    this.serverCode = opts.serverCode;
    this.retryable = opts.retryable ?? false;
  }
}

/** A cookie in the shape POST /v1/partner/connect-sessions/:id/cookies takes. */
export interface UploadCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  /** Epoch milliseconds; absent for a session cookie. */
  expires?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None';
}
