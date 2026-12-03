import { describe, expect, it, vi } from 'vitest';

import { DEFAULT_API_BASE_URL, type FetchLike, renewRelay, uploadCookies } from '../api';
import { CrosslyConnectError } from '../types';

function fakeFetch(status: number, body: unknown) {
  return vi.fn<FetchLike>(async () => ({
    ok: status >= 200 && status < 300,
    status,
    text: async () => (body === undefined ? '' : JSON.stringify(body)),
  }));
}

const cookie = { name: 'sid', value: 'v', domain: '.depop.com', path: '/' };

describe('uploadCookies', () => {
  it('POSTs the cookies with the upload token, never anything else', async () => {
    const f = fakeFetch(200, { id: 'cs_1', status: 'uploaded' });
    const res = await uploadCookies('cs_1', 'up_tok', { cookies: [cookie], userAgent: 'UA' }, { fetch: f });
    expect(res).toEqual({ id: 'cs_1', status: 'uploaded' });
    const [url, init] = f.mock.calls[0]!;
    expect(url).toBe(`${DEFAULT_API_BASE_URL}/v1/partner/connect-sessions/cs_1/cookies`);
    expect(init.method).toBe('POST');
    expect(init.headers.Authorization).toBe('Bearer up_tok');
    expect(JSON.parse(init.body!)).toEqual({ cookies: [cookie], userAgent: 'UA' });
  });

  it('unwraps a { data } envelope and honours a custom base URL', async () => {
    const f = fakeFetch(200, { data: { id: 'cs_2', status: 'active' } });
    const res = await uploadCookies('cs/2', 't', { cookies: [cookie], userAgent: 'UA' }, {
      fetch: f,
      baseUrl: 'https://sandbox.example/api/',
    });
    expect(res.status).toBe('active');
    expect(f.mock.calls[0]![0]).toBe('https://sandbox.example/api/v1/partner/connect-sessions/cs%2F2/cookies');
  });

  it('turns an error envelope into a non-retryable CrosslyConnectError on 4xx', async () => {
    const f = fakeFetch(410, { error: { code: 'upload_token_used', message: 'Token already used' } });
    const err = await uploadCookies('cs_1', 't', { cookies: [cookie], userAgent: 'UA' }, { fetch: f }).catch((e) => e);
    expect(err).toBeInstanceOf(CrosslyConnectError);
    expect(err).toMatchObject({ code: 'upload_failed', status: 410, serverCode: 'upload_token_used', retryable: false });
    expect(err.message).toBe('Token already used');
  });

  it('marks 5xx and 429 retryable', async () => {
    for (const status of [500, 503, 429]) {
      const err = await uploadCookies('cs', 't', { cookies: [cookie], userAgent: 'UA' }, { fetch: fakeFetch(status, undefined) }).catch(
        (e) => e,
      );
      expect(err).toMatchObject({ code: 'upload_failed', status, retryable: true });
    }
  });

  it('reports a network failure as retryable', async () => {
    const f = vi.fn<FetchLike>(async () => {
      throw new Error('offline');
    });
    const err = await uploadCookies('cs', 't', { cookies: [cookie], userAgent: 'UA' }, { fetch: f }).catch((e) => e);
    expect(err).toMatchObject({ code: 'network', retryable: true });
  });

  it('accepts an empty success body', async () => {
    const res = await uploadCookies('cs', 't', { cookies: [cookie], userAgent: 'UA' }, { fetch: fakeFetch(204, undefined) });
    expect(res).toEqual({});
  });
});

describe('renewRelay', () => {
  const relay = {
    host: 'relay.example.net',
    port: 443,
    scheme: 'https',
    username: 'crossly',
    password: 'sealed2',
    hosts: ['depop.com'],
    expiresAt: 1_800_000_000_000,
  };

  it('POSTs /relay with the upload token and returns the route', async () => {
    const f = fakeFetch(200, relay);
    await expect(renewRelay('cs_1', 'up', { fetch: f })).resolves.toEqual(relay);
    expect(f.mock.calls[0]![0]).toBe(`${DEFAULT_API_BASE_URL}/v1/partner/connect-sessions/cs_1/relay`);
    expect(f.mock.calls[0]![1].headers.Authorization).toBe('Bearer up');
  });

  it('accepts { relay } and { data: { relay } }', async () => {
    await expect(renewRelay('cs', 't', { fetch: fakeFetch(200, { relay }) })).resolves.toEqual(relay);
    await expect(renewRelay('cs', 't', { fetch: fakeFetch(200, { data: { relay } }) })).resolves.toEqual(relay);
  });

  it('fails when no route comes back', async () => {
    const err = await renewRelay('cs', 't', { fetch: fakeFetch(200, { available: false, reason: 'no_proxy' }) }).catch(
      (e) => e,
    );
    expect(err).toMatchObject({ code: 'relay_renewal_failed' });
  });

  it('fails with the server code on refusal', async () => {
    const err = await renewRelay('cs', 't', {
      fetch: fakeFetch(403, { error: { code: 'partner_suspended', message: 'Suspended' } }),
    }).catch((e) => e);
    expect(err).toMatchObject({ code: 'relay_renewal_failed', status: 403, serverCode: 'partner_suspended' });
  });
});
