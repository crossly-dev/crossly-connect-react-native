/*
 * Deletes a login's marketplace cookies from the app's WebView cookie store. Identical copies live in the seller
 * app's connect-proxy module and in each Crossly Connect SDK (Android, React Native, Flutter); only the package line
 * differs.
 *
 * Once Crossly has the session (or the login was cancelled / blocked), its cookies must not stay in the app's WebView
 * profile on disk. android.webkit.CookieManager has no per-domain delete, so every cookie the store would send to each
 * URL is overwritten with an expired one under the same name, domain and path, then the store is flushed:
 *   - with GET_COOKIE_INFO (androidx.webkit CookieManagerCompat.getCookieInfo) the cookie's own Domain / Path are known;
 *   - otherwise (getCookie: names only) each name is expired host-only and on the host and each parent domain, path /.
 * Cookie values are never read into anything but the name split, and nothing is logged. Main thread.
 */
package net.crossly.connect.reactnative

import android.net.Uri
import android.webkit.CookieManager
import androidx.webkit.CookieManagerCompat
import androidx.webkit.WebViewFeature
import java.util.Locale

internal object WebViewCookiePurge {
  private const val EXPIRED = "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0"

  /** https://<domain>/ for each cookie domain (leading dot dropped) plus the login URL's host, deduplicated. */
  fun urlsFor(cookieDomains: List<String>, loginUrl: String?): List<String> {
    val hosts = cookieDomains.map { it.trim().trimStart('.').lowercase(Locale.ROOT) }.toMutableList()
    loginUrl?.let { runCatching { Uri.parse(it).host }.getOrNull() }?.let { hosts.add(it.lowercase(Locale.ROOT)) }
    return hosts.filter { it.isNotEmpty() }.distinct().map { "https://$it/" }
  }

  /** Expire every cookie the store would send to each of [urls], then flush. */
  fun purge(urls: List<String>) {
    val cm = CookieManager.getInstance()
    val withInfo = try {
      WebViewFeature.isFeatureSupported(WebViewFeature.GET_COOKIE_INFO)
    } catch (_: Throwable) {
      false
    }
    for (url in urls.distinct()) {
      val host = runCatching { Uri.parse(url).host }.getOrNull()?.lowercase(Locale.ROOT) ?: continue
      if (withInfo) {
        for (line in runCatching { CookieManagerCompat.getCookieInfo(cm, url) }.getOrDefault(emptyList())) {
          val attrs = line.split(';').map { it.trim() }
          val name = attrs.first().substringBefore('=').trim()
          if (name.isEmpty()) continue
          val domain = attrs.firstOrNull { it.startsWith("domain=", ignoreCase = true) }?.substringAfter('=')
          val path = attrs.firstOrNull { it.startsWith("path=", ignoreCase = true) }?.substringAfter('=') ?: "/"
          cm.setCookie(url, expired(name, domain?.takeIf { it.isNotBlank() }, path))
        }
      } else {
        val names = cm.getCookie(url).orEmpty().split(';').map { it.substringBefore('=').trim() }.filter { it.isNotEmpty() }
        for (name in names.distinct()) {
          cm.setCookie(url, expired(name, null, "/"))
          for (domain in parentDomains(host)) cm.setCookie(url, expired(name, domain, "/"))
        }
      }
    }
    cm.flush()
  }

  private fun expired(name: String, domain: String?, path: String): String =
    "$name=; $EXPIRED; Path=$path; Secure" + (domain?.let { "; Domain=$it" } ?: "")

  /** www.depop.com -> [www.depop.com, depop.com] (never a bare TLD). */
  private fun parentDomains(host: String): List<String> {
    val labels = host.split('.')
    return (0..labels.size - 2).map { labels.drop(it).joinToString(".") }
  }
}
