import { describe, expect, it } from 'vitest';

import { cookieUrls, domainAllowed, hostOf, toUploadCookies } from '../cookies';

describe('hostOf', () => {
  it('takes the host of origins, URLs, dotted and bare domains', () => {
    expect(hostOf('https://www.mercari.com/login/')).toBe('www.mercari.com');
    expect(hostOf('.poshmark.com')).toBe('poshmark.com');
    expect(hostOf('Depop.com')).toBe('depop.com');
    expect(hostOf('https://offerup.com:443/x')).toBe('offerup.com');
  });
});

describe('cookieUrls', () => {
  it('reads each cookie domain plus the login host', () => {
    expect(cookieUrls({ url: 'https://www.mercari.com/login/', cookieDomains: ['mercari.com'] })).toEqual([
      'https://mercari.com',
      'https://www.mercari.com',
    ]);
  });

  it('dedupes and ignores a login host outside the cookie domains', () => {
    expect(
      cookieUrls({ url: 'https://accounts.example.org/login', cookieDomains: ['poshmark.com', '.poshmark.com'] }),
    ).toEqual(['https://poshmark.com']);
  });
});

describe('domainAllowed', () => {
  it('allows the domain and its subdomains only', () => {
    expect(domainAllowed('.poshmark.com', ['poshmark.com'])).toBe(true);
    expect(domainAllowed('www.poshmark.com', ['poshmark.com'])).toBe(true);
    expect(domainAllowed('notposhmark.com', ['poshmark.com'])).toBe(false);
    expect(domainAllowed('poshmark.com.evil.io', ['poshmark.com'])).toBe(false);
  });
});

describe('toUploadCookies', () => {
  it('maps attributes, dedupes across URLs and drops foreign domains', () => {
    const out = toUploadCookies(
      [
        {
          url: 'https://mercari.com',
          cookies: [
            {
              name: 'sid',
              value: 'a',
              domain: '.mercari.com',
              path: '/',
              expires: '2030-01-01T00:00:00.000Z',
              httpOnly: true,
              secure: true,
              sameSite: 'no_restriction',
            },
            { name: 'tracker', value: 'x', domain: '.ads.example' },
          ],
        },
        {
          url: 'https://www.mercari.com',
          cookies: [
            { name: 'sid', value: 'a', domain: '.mercari.com', path: '/' },
            { name: '_mwus', value: 'b' },
          ],
        },
      ],
      ['mercari.com'],
    );
    expect(out).toEqual([
      {
        name: 'sid',
        value: 'a',
        domain: '.mercari.com',
        path: '/',
        expires: Date.UTC(2030, 0, 1),
        httpOnly: true,
        secure: true,
        sameSite: 'None',
      },
      // Host-only: no domain from the jar, so the host it was read for.
      { name: '_mwus', value: 'b', domain: 'www.mercari.com', path: '/', httpOnly: false, secure: true, sameSite: 'Lax' },
    ]);
  });

  it('keeps same-name cookies on different paths', () => {
    const out = toUploadCookies(
      [
        {
          url: 'https://depop.com',
          cookies: [
            { name: 't', value: '1', domain: 'depop.com', path: '/' },
            { name: 't', value: '2', domain: 'depop.com', path: '/api' },
          ],
        },
      ],
      ['depop.com'],
    );
    expect(out.map((c) => c.path)).toEqual(['/', '/api']);
  });

  it('omits an unparseable expiry (session cookie) and maps strict', () => {
    const [c] = toUploadCookies(
      [{ url: 'https://depop.com', cookies: [{ name: 'a', value: 'b', expires: 'not a date', sameSite: 'Strict' }] }],
      ['depop.com'],
    );
    expect(c).not.toHaveProperty('expires');
    expect(c!.sameSite).toBe('Strict');
  });
});
