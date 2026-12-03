import { describe, expect, it } from 'vitest';

import { compileMatchers, isLoggedInUrl } from '../login-matchers';

describe('isLoggedInUrl', () => {
  const poshmark = ['/(closet|feed|news)\\b', '/@'];
  const facebook = ['!login|checkpoint|recover', 'facebook\\.com'];

  it('matches a positive anchor', () => {
    expect(isLoggedInUrl(poshmark, 'https://poshmark.com/feed')).toBe(true);
    expect(isLoggedInUrl(poshmark, 'https://poshmark.com/closet/someone')).toBe(true);
  });

  it('does not match the login page', () => {
    expect(isLoggedInUrl(poshmark, 'https://poshmark.com/login')).toBe(false);
  });

  it('is case-insensitive on the URL', () => {
    expect(isLoggedInUrl(poshmark, 'https://POSHMARK.com/FEED')).toBe(true);
  });

  it('lets a negative matcher veto a positive one', () => {
    expect(isLoggedInUrl(facebook, 'https://www.facebook.com/')).toBe(true);
    expect(isLoggedInUrl(facebook, 'https://www.facebook.com/login/?next=x')).toBe(false);
    expect(isLoggedInUrl(facebook, 'https://www.facebook.com/checkpoint/123')).toBe(false);
  });

  it('accepts negative-only lists (any http page not vetoed)', () => {
    expect(isLoggedInUrl(['!/login'], 'https://example.com/home')).toBe(true);
    expect(isLoggedInUrl(['!/login'], 'https://example.com/login')).toBe(false);
  });

  it('never matches with no usable matcher (auto-detection off)', () => {
    expect(isLoggedInUrl([], 'https://poshmark.com/feed')).toBe(false);
    expect(isLoggedInUrl(['', '  '], 'https://poshmark.com/feed')).toBe(false);
  });

  it('skips a matcher that does not compile instead of throwing', () => {
    expect(isLoggedInUrl(['(', '/feed'], 'https://poshmark.com/feed')).toBe(true);
    expect(isLoggedInUrl(['('], 'https://poshmark.com/feed')).toBe(false);
  });

  it('never counts non-http pages', () => {
    expect(isLoggedInUrl(['!/login'], 'about:blank')).toBe(false);
    expect(isLoggedInUrl(['.*'], 'intent://x')).toBe(false);
  });

  it('accepts precompiled matchers', () => {
    const c = compileMatchers(poshmark);
    expect(c.positive).toHaveLength(2);
    expect(isLoggedInUrl(c, 'https://poshmark.com/news')).toBe(true);
  });
});
