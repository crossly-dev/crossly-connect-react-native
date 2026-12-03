/**
 * canProxy(): whether this device can route a WebView login through the Crossly relay. A partner calls it before
 * offering "Connect <marketplace>" at all; <CrosslyConnect> calls it again before mounting anything.
 */
import * as Expo from 'expo';
import { Platform } from 'react-native';

import { canProxyReasonOf } from './can-proxy-reason';
import { getLoginWebView, getNative } from './native';
import type { CanProxyResult } from './types';

function inExpoGo(): boolean {
  try {
    // `isRunningInExpoGo` is exported by recent `expo`; older ones lack it and the native-module check decides.
    const probe = (Expo as unknown as { isRunningInExpoGo?: () => boolean }).isRunningInExpoGo;
    return typeof probe === 'function' && probe();
  } catch {
    return false; // no expo runtime to ask: the native-module check below decides
  }
}

export async function canProxy(): Promise<CanProxyResult> {
  if (Platform.OS !== 'ios' && Platform.OS !== 'android') return { ok: false, reason: 'unsupported' };
  if (inExpoGo()) return { ok: false, reason: 'expo_go' };
  const native = getNative();
  if (!native) return { ok: false, reason: 'unsupported' };
  // iOS logs in on the module's own WebView (its own proxied store): a build without it cannot proxy.
  if (Platform.OS === 'ios' && !getLoginWebView()) return { ok: false, reason: 'unsupported' };
  try {
    const c = await native.capability();
    return c.supported ? { ok: true } : { ok: false, reason: canProxyReasonOf(c.reason) };
  } catch {
    return { ok: false, reason: 'unsupported' }; // a failed probe is a device that cannot proxy
  }
}
