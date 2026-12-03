/** The native module's capability reason, in the public vocabulary. Pure, unit-tested. */
import type { CanProxyReason } from './types';

export function canProxyReasonOf(native: string | undefined | null): CanProxyReason {
  switch (native) {
    case 'ios_too_old':
    case 'ios_below_17':
      return 'ios_too_old';
    case 'android_no_proxy_override':
    case 'android_no_reverse_bypass':
      return 'android_no_proxy_override';
    case 'expo_go':
      return 'expo_go';
    default:
      return 'unsupported';
  }
}
