/*
 * The Android half of @crossly/connect-react-native (src/native.ts has the JS face; extracted from the seller app's
 * modules/crossly-connect-proxy).
 *
 * androidx.webkit ProxyController.setProxyOverride sets ONE proxy configuration for every WebView in the process.
 * The rule is `http://127.0.0.1:<port>`: an in-app loopback forwarder (LoopbackRelayForwarder.kt) that takes the
 * WebView's plain HTTP CONNECT, opens TLS to the relay itself and sends the relay token as a PREEMPTIVE
 * Proxy-Authorization. The WebView is never pointed at the relay directly: Android WebView cannot authenticate to an
 * HTTPS proxy (no onReceivedHttpAuthRequest, net::ERR_PROXY_AUTH_UNSUPPORTED), and the relay is one. The WebView
 * never holds the relay token: it only holds the forwarder's own random per-login loopback credential, which `apply`
 * returns and <CrosslyConnect> passes as react-native-webview's `basicAuthCredential` (the forwarder answers an
 * unauthenticated CONNECT with 407, so other apps on the phone cannot use the port).
 *
 * `purgeCookies` expires every cookie the WebView store would send to the given URLs and flushes
 * (WebViewCookiePurge.kt): the marketplace session must not stay in the host app's WebView profile.
 *
 * Reverse bypass (PROXY_OVERRIDE_REVERSE_BYPASS): the bypass list becomes the list of hosts that USE the proxy, so only
 * the marketplace's hosts go to the forwarder and everything else in the host app (CDNs, captcha and sign-in
 * providers on other domains) stays direct, as the extension's PAC does. The forwarder refuses any other host anyway
 * (403, the relay's own allowlist rule). Without reverse bypass the WebView counts as unsupported
 * (`android_no_proxy_override`).
 *
 * `apply` resolves only from the override's "applied" callback, with the forwarder already listening. A renewal for
 * the same relay and hosts swaps the token in the live forwarder without touching the override; a different route
 * gets a new forwarder, and the old one closes once the new override is in effect. `clear` removes the override, then
 * closes the forwarder and every tunnel.
 */
package net.crossly.connect.reactnative

import android.os.Handler
import android.os.Looper
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import expo.modules.kotlin.Promise
import expo.modules.kotlin.Queues
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.records.Field
import expo.modules.kotlin.records.Record
import java.util.concurrent.Executor

class CrosslyConnectRoute : Record {
  @Field val host: String = ""
  @Field val port: Int = 443
  @Field val username: String = ""
  @Field val password: String = ""
  @Field val domains: List<String> = emptyList()
}

class CrosslyConnectModule : Module() {
  /** The override's callbacks hop to the main thread, which owns [forwarder]. */
  private val main = Handler(Looper.getMainLooper())
  private val onMain = Executor { main.post(it) }

  /** The loopback forwarder the override points at; main thread only. Null when no route is applied. */
  private var forwarder: LoopbackRelayForwarder? = null

  /** Bumped by `clear`: an apply whose override lands after a clear closes its forwarder instead of keeping it. */
  private var generation = 0

  /** What the WebView answers the forwarder's 407 with (react-native-webview `basicAuthCredential`). Never logged. */
  private fun loopbackAuth(f: LoopbackRelayForwarder): Map<String, String> =
    mapOf("username" to f.loopbackUsername, "password" to f.loopbackPassword)

  private fun supported(): Boolean =
    WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE) &&
      WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)

  override fun definition() = ModuleDefinition {
    Name("CrosslyConnect")

    AsyncFunction("capability") {
      if (supported()) mapOf("supported" to true)
      else mapOf("supported" to false, "reason" to "android_no_proxy_override")
    }.runOnQueue(Queues.MAIN)

    AsyncFunction("apply") { route: CrosslyConnectRoute, promise: Promise ->
      if (!supported()) {
        promise.reject(CodedException("ERR_CROSSLY_CONNECT_UNSUPPORTED", "android_no_proxy_override", null))
        return@AsyncFunction
      }
      if (route.host.isEmpty() || route.password.isEmpty() || route.domains.isEmpty() || route.port !in 1..65535) {
        promise.reject(CodedException("ERR_CROSSLY_CONNECT_BAD_ROUTE", "The relay route is not usable.", null))
        return@AsyncFunction
      }
      val live = forwarder
      if (live != null && live.matches(route.host, route.port, route.domains)) {
        // A renewal for the same relay and hosts: new tunnels use the new token; the override stays as it is.
        live.updateToken(route.password)
        promise.resolve(loopbackAuth(live))
        return@AsyncFunction
      }
      val next = try {
        LoopbackRelayForwarder(
          relayHost = route.host,
          relayPort = route.port,
          hosts = route.domains,
          token = route.password,
          username = route.username.ifEmpty { "crossly" },
        )
      } catch (e: Exception) {
        promise.reject(CodedException("ERR_CROSSLY_CONNECT_APPLY", e.message ?: "The forwarder did not start", e))
        return@AsyncFunction
      }
      val gen = generation
      val builder = ProxyConfig.Builder().addProxyRule(next.proxyRule)
      for (domain in next.hosts) {
        builder.addBypassRule(domain)
        builder.addBypassRule("*.$domain")
      }
      builder.setReverseBypassEnabled(true)
      try {
        ProxyController.getInstance().setProxyOverride(builder.build(), onMain) {
          if (gen != generation) {
            next.close() // cleared meanwhile: the clear's own override change follows this one
            promise.resolve(null)
            return@setProxyOverride
          }
          // The WebViews now go to `next`: the previous forwarder (a different route) has nothing left to serve.
          if (forwarder !== next) {
            forwarder?.close()
            forwarder = next
          }
          promise.resolve(loopbackAuth(next))
        }
      } catch (e: Exception) {
        next.close()
        promise.reject(CodedException("ERR_CROSSLY_CONNECT_APPLY", e.message ?: "setProxyOverride failed", e))
      }
    }.runOnQueue(Queues.MAIN)

    AsyncFunction("clear") { promise: Promise ->
      val live = forwarder
      forwarder = null
      generation++
      if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
        live?.close()
        promise.resolve(null)
        return@AsyncFunction
      }
      try {
        // The forwarder closes once no WebView is routed to it any more.
        ProxyController.getInstance().clearProxyOverride(onMain) {
          live?.close()
          promise.resolve(null)
        }
      } catch (e: Exception) {
        live?.close()
        promise.resolve(null)
      }
    }.runOnQueue(Queues.MAIN)

    AsyncFunction("purgeCookies") { urls: List<String> ->
      WebViewCookiePurge.purge(urls.filter { it.startsWith("https://", ignoreCase = true) })
    }.runOnQueue(Queues.MAIN)

    OnDestroy {
      // The JS runtime is going away (reload): no login can still be using the forwarder.
      forwarder?.close()
      forwarder = null
    }
  }
}
