/**
 * Logged-in detection from the session's `login.loggedInMatchers` (types.ts has the grammar): regex sources,
 * case-insensitive, `!` = must not match. Pure, so it is unit-tested without a device.
 */

interface CompiledMatchers {
  positive: RegExp[];
  negative: RegExp[];
}

function compile(source: string): RegExp | null {
  try {
    return new RegExp(source, 'i');
  } catch {
    return null; // a matcher this engine cannot parse never matches; the manual "I'm signed in" path still works
  }
}

export function compileMatchers(matchers: readonly string[]): CompiledMatchers {
  const positive: RegExp[] = [];
  const negative: RegExp[] = [];
  for (const raw of matchers) {
    const m = raw.trim();
    if (!m) continue;
    const neg = m.startsWith('!');
    const re = compile(neg ? m.slice(1) : m);
    if (!re) continue;
    (neg ? negative : positive).push(re);
  }
  return { positive, negative };
}

/**
 * Whether `url` is a signed-in page. With no usable matcher at all it is never true (auto-detection off; the partner's
 * UI confirms by hand), so an empty list cannot upload the login page's anonymous cookies.
 */
export function isLoggedInUrl(matchers: readonly string[] | CompiledMatchers, url: string): boolean {
  const c = Array.isArray(matchers) ? compileMatchers(matchers) : (matchers as CompiledMatchers);
  if (c.positive.length === 0 && c.negative.length === 0) return false;
  if (!/^https?:\/\//i.test(url)) return false; // about:blank, data:, intent: never count
  const u = url.toLowerCase();
  if (c.negative.some((re) => re.test(u))) return false;
  return c.positive.length === 0 || c.positive.some((re) => re.test(u));
}
