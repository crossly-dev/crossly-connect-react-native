/**
 * Relay route helpers: timestamps, the renewal schedule and the native route. Pure, unit-tested.
 */
import type { ConnectSessionRelay, Timestamp } from './types';

/** Renew this long before the token expires (a login that outlasts the 15-minute token). */
export const RENEW_BEFORE_MS = 3 * 60_000;
/** Never renew more often than this (a clock-skewed or already-short token must not loop). */
export const MIN_RENEW_DELAY_MS = 30_000;

/** Epoch ms of a Timestamp; NaN when it does not parse. Bare numbers below 1e12 are taken as seconds. */
export function toMs(t: Timestamp | null | undefined): number {
  if (t === null || t === undefined) return NaN;
  if (typeof t === 'number') return t < 1e12 ? t * 1000 : t;
  const asNum = Number(t);
  if (t.trim() !== '' && Number.isFinite(asNum)) return toMs(asNum);
  return new Date(t).getTime();
}

/** How long from `now` until the route should be renewed. */
export function renewDelayMs(expiresAt: Timestamp, now = Date.now()): number {
  const exp = toMs(expiresAt);
  if (!Number.isFinite(exp)) return MIN_RENEW_DELAY_MS;
  return Math.max(MIN_RENEW_DELAY_MS, exp - now - RENEW_BEFORE_MS);
}

/** Whether a route is too close to expiry to apply as is (renew it first). */
export function needsRenewalNow(expiresAt: Timestamp, now = Date.now()): boolean {
  const exp = toMs(expiresAt);
  return !Number.isFinite(exp) || exp - now <= MIN_RENEW_DELAY_MS;
}

export interface NativeRoute {
  host: string;
  port: number;
  username: string;
  password: string;
  domains: string[];
}

/** The route the native module applies; null when the relay is not usable (no direct fallback exists). */
export function nativeRouteOf(relay: ConnectSessionRelay | null | undefined): NativeRoute | null {
  // Only TLS-to-relay is supported: a plain-HTTP proxy would put the token on the network in clear.
  if (!relay || (relay.scheme !== undefined && relay.scheme !== 'https')) return null;
  const domains = [
    ...new Set((relay.hosts ?? []).map((h) => h.trim().toLowerCase().replace(/^\*?\./, '')).filter(Boolean)),
  ];
  if (!relay.host || !relay.password || domains.length === 0) return null;
  return {
    host: relay.host,
    port: Number.isFinite(relay.port) && relay.port > 0 ? relay.port : 443,
    username: relay.username || 'crossly',
    password: relay.password,
    domains,
  };
}
