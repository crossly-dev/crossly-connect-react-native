import { describe, expect, it } from 'vitest';

import { canProxyReasonOf } from '../can-proxy-reason';
import { MIN_RENEW_DELAY_MS, nativeRouteOf, needsRenewalNow, RENEW_BEFORE_MS, renewDelayMs, toMs } from '../relay';
import type { ConnectSessionRelay } from '../types';

const relay: ConnectSessionRelay = {
  host: 'relay.example.net',
  port: 443,
  scheme: 'https',
  username: 'crossly',
  password: 'sealed',
  hosts: ['poshmark.com', '*.poshmark.com', ' .poshmark.com '],
  expiresAt: 0,
};

describe('toMs', () => {
  it('reads ms, seconds, numeric strings and ISO strings', () => {
    expect(toMs(1_800_000_000_000)).toBe(1_800_000_000_000);
    expect(toMs(1_800_000_000)).toBe(1_800_000_000_000);
    expect(toMs('1800000000000')).toBe(1_800_000_000_000);
    expect(toMs('2030-01-01T00:00:00.000Z')).toBe(Date.UTC(2030, 0, 1));
    expect(toMs('nope')).toBeNaN();
    expect(toMs(null)).toBeNaN();
  });
});

describe('renewDelayMs', () => {
  const now = 1_800_000_000_000;

  it('renews 3 minutes before expiry', () => {
    expect(renewDelayMs(now + 15 * 60_000, now)).toBe(15 * 60_000 - RENEW_BEFORE_MS);
  });

  it('never schedules faster than the floor', () => {
    expect(renewDelayMs(now + 60_000, now)).toBe(MIN_RENEW_DELAY_MS);
    expect(renewDelayMs(now - 1, now)).toBe(MIN_RENEW_DELAY_MS);
    expect(renewDelayMs('garbage', now)).toBe(MIN_RENEW_DELAY_MS);
  });
});

describe('needsRenewalNow', () => {
  const now = 1_800_000_000_000;
  it('is true for an expired, nearly expired or unreadable expiry', () => {
    expect(needsRenewalNow(now - 1, now)).toBe(true);
    expect(needsRenewalNow(now + 10_000, now)).toBe(true);
    expect(needsRenewalNow('x', now)).toBe(true);
    expect(needsRenewalNow(new Date(now + 10 * 60_000).toISOString(), now)).toBe(false);
  });
});

describe('nativeRouteOf', () => {
  it('builds the native route with clean, deduped domains', () => {
    expect(nativeRouteOf(relay)).toEqual({
      host: 'relay.example.net',
      port: 443,
      username: 'crossly',
      password: 'sealed',
      domains: ['poshmark.com'],
    });
  });

  it('refuses anything that is not a usable TLS relay (there is no direct path)', () => {
    expect(nativeRouteOf(null)).toBeNull();
    expect(nativeRouteOf({ ...relay, hosts: [] })).toBeNull();
    expect(nativeRouteOf({ ...relay, password: '' })).toBeNull();
    expect(nativeRouteOf({ ...relay, host: '' })).toBeNull();
    expect(nativeRouteOf({ ...relay, scheme: 'http' as 'https' })).toBeNull();
  });

  it('defaults a missing port and username', () => {
    const r = nativeRouteOf({ ...relay, port: 0, username: '' });
    expect(r?.port).toBe(443);
    expect(r?.username).toBe('crossly');
  });
});

describe('canProxyReasonOf', () => {
  it('maps native reasons to the public vocabulary', () => {
    expect(canProxyReasonOf('ios_too_old')).toBe('ios_too_old');
    expect(canProxyReasonOf('ios_below_17')).toBe('ios_too_old');
    expect(canProxyReasonOf('android_no_reverse_bypass')).toBe('android_no_proxy_override');
    expect(canProxyReasonOf('android_no_proxy_override')).toBe('android_no_proxy_override');
    expect(canProxyReasonOf(undefined)).toBe('unsupported');
    expect(canProxyReasonOf('something_new')).toBe('unsupported');
  });
});
