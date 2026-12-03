/**
 * The two Crossly calls the app makes, both authenticated by the session's upload token (never the partner key):
 *
 *   POST /v1/partner/connect-sessions/:id/cookies   the signed-in session (single use)
 *   POST /v1/partner/connect-sessions/:id/relay     a fresh relay route (renewal; reusable)
 *
 * Pure over an injectable fetch, so it is unit-tested. Responses may come bare or wrapped in `{ data }`.
 */
import { type ConnectSessionRelay, type ConnectSessionStatus, CrosslyConnectError, type UploadCookie } from './types';

export const DEFAULT_API_BASE_URL = 'https://crossly.net/api';

const TIMEOUT_MS = 20_000;

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

export interface ApiOptions {
  baseUrl?: string;
  fetch?: FetchLike;
}

function sessionUrl(baseUrl: string, sessionId: string, verb: 'cookies' | 'relay'): string {
  return `${baseUrl.replace(/\/+$/, '')}/v1/partner/connect-sessions/${encodeURIComponent(sessionId)}/${verb}`;
}

function unwrap<T>(parsed: unknown): T {
  if (parsed && typeof parsed === 'object' && 'data' in parsed) {
    const data = (parsed as { data: unknown }).data;
    if (data && typeof data === 'object' && !Array.isArray(data)) return data as T;
  }
  return parsed as T;
}

function parse(text: string): unknown {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

async function post<T>(
  url: string,
  uploadToken: string,
  body: unknown,
  failCode: 'upload_failed' | 'relay_renewal_failed',
  opts: ApiOptions,
): Promise<T> {
  const doFetch: FetchLike = opts.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const ctrl = typeof AbortController === 'function' ? new AbortController() : undefined;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), TIMEOUT_MS) : undefined;
  let res: Awaited<ReturnType<FetchLike>>;
  try {
    res = await doFetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${uploadToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      signal: ctrl?.signal,
    });
  } catch (err) {
    throw new CrosslyConnectError('network', `Could not reach Crossly: ${err instanceof Error ? err.message : 'network error'}`, {
      retryable: true,
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
  const parsed = parse(await res.text().catch(() => ''));
  if (!res.ok) {
    const envelope =
      parsed && typeof parsed === 'object' ? (parsed as { error?: { code?: string; message?: string } }).error : undefined;
    throw new CrosslyConnectError(failCode, envelope?.message ?? `Crossly answered ${res.status}`, {
      status: res.status,
      serverCode: envelope?.code,
      // 5xx / 429 can pass on a retry; a 4xx (used or expired token, closed session) cannot.
      retryable: res.status >= 500 || res.status === 429,
    });
  }
  return unwrap<T>(parsed);
}

export interface UploadBody {
  cookies: UploadCookie[];
  userAgent: string;
  platformUser?: string;
}

export interface UploadResponse {
  id?: string;
  status?: ConnectSessionStatus;
}

export function uploadCookies(
  sessionId: string,
  uploadToken: string,
  body: UploadBody,
  opts: ApiOptions = {},
): Promise<UploadResponse> {
  return post<UploadResponse | undefined>(
    sessionUrl(opts.baseUrl ?? DEFAULT_API_BASE_URL, sessionId, 'cookies'),
    uploadToken,
    body,
    'upload_failed',
    opts,
  ).then((r) => r ?? {});
}

/** A fresh route for the same session. The response is the relay object (optionally under `relay`). */
export async function renewRelay(sessionId: string, uploadToken: string, opts: ApiOptions = {}): Promise<ConnectSessionRelay> {
  const res = await post<{ relay?: ConnectSessionRelay } & Partial<ConnectSessionRelay>>(
    sessionUrl(opts.baseUrl ?? DEFAULT_API_BASE_URL, sessionId, 'relay'),
    uploadToken,
    {},
    'relay_renewal_failed',
    opts,
  );
  const relay = (res?.relay ?? res) as ConnectSessionRelay | undefined;
  if (!relay || typeof relay.host !== 'string' || typeof relay.password !== 'string') {
    throw new CrosslyConnectError('relay_renewal_failed', 'Crossly returned no relay route.');
  }
  return relay;
}
