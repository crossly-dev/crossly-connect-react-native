//
// The iOS half of @crossly/connect-react-native (src/native.ts has the JS face; extracted from the seller app's
// modules/crossly-connect-proxy).
//
// iOS 17 added WKWebsiteDataStore.proxyConfigurations, taking Network framework ProxyConfigurations. The WebView does
// NOT talk to the relay: WKWebView proxy auth is unreliable (WebKit bug 264309, Proxy-Authorization not sent even
// after a 407; Apple DTS forum 759417; HTTPS-proxy fixes only in iOS 18). Each login runs an in-app LOOPBACK
// FORWARDER (ConnectLoopbackForwarder.swift): the store's proxy is a plain HTTP CONNECT proxy on 127.0.0.1:<random
// port>, no TLS, no credential; the forwarder opens TLS to the relay itself and sends the token preemptively
// (`Proxy-Authorization: Basic`), for the session's marketplace hosts on 443 only. No proxy challenge ever reaches
// WebKit or JS.
//
// ONE FRESH STORE PER LOGIN, never the default store. WebKit bug 316948 (fixed in WebKit main 2026-10-19, not in
// shipped iOS 17/18): a WKWebsiteDataStore keeps reusing its connection pool after proxyConfigurations change, so a
// store that already connected to a host (WKWebsiteDataStore.default(), shared by every WebView in the partner's app)
// sends that host's requests DIRECT. So a login is a session (CrosslyConnectSession.swift):
//   begin   starts the forwarder; once it listens, a brand-new WKWebsiteDataStore.nonPersistent() with
//           proxyConfigurations pointing at it, BEFORE any WKWebView exists; the store never leaves this module (no
//           API takes a store from outside).
//   view    CrosslyConnectWebView (CrosslyConnectWebView.swift) builds the ONE WKWebView on it, and refuses a session
//           a WebView already used, or one that does not exist. react-native-webview is not used on iOS: it cannot
//           take a data store.
//   renew   a new token for the SAME relay (host, port, domains): the forwarder swaps it (new tunnels use it, open
//           ones continue); the store's proxy never changes. Anything else returns false, and the component ends the
//           session and begins a new one, with a new view.
//   cookies read from that store's httpCookieStore.
//   clearCookies  signs that store out (a fresh store has nothing; kept for `clearCookiesFirst`).
//   end     stops the forwarder (every tunnel closes) and drops the session: the store and its cookies go with it.
//
// Deliberate proxy settings:
//   matchDomains   = the relay's hosts: only the marketplace's hosts go to the forwarder (it, like the relay, refuses
//                  every other host with a 403). Everything else (CDNs, captcha) stays direct, as the extension's PAC
//                  does: routing ALL of the store's traffic to a forwarder that refuses third-party hosts would break
//                  those pages, and forwarding them anywhere but the relay is not allowed.
//   allowFailover  false: if the forwarder is unreachable the login FAILS, it never falls back to the phone's IP.
//
// UNVERIFIED ON A DEVICE: that matchDomains matches by suffix (www.depop.com for depop.com), and that WebKit's
// networking process reaches the app's 127.0.0.1 listener with no local-network prompt.
//
import ExpoModulesCore
import Network
import WebKit

struct CrosslyConnectRoute: Record {
  @Field var host: String = ""
  @Field var port: Int = 443
  @Field var username: String = ""
  @Field var password: String = ""
  @Field var domains: [String] = []
}

final class CrosslyConnectUnsupportedException: Exception {
  override var reason: String { "ios_too_old" }
}

final class CrosslyConnectBadRouteException: Exception {
  override var reason: String { "The relay route is not usable." }
}

final class CrosslyConnectNoSessionException: Exception {
  override var reason: String { "The login session has ended." }
}

final class CrosslyConnectForwarderException: Exception {
  override var reason: String { "The login could not start its route through the Crossly relay." }
}

public final class CrosslyConnectModule: Module {
  public func definition() -> ModuleDefinition {
    Name("CrosslyConnect")

    AsyncFunction("capability") { () -> [String: Any] in
      if #available(iOS 17.0, *) {
        return ["supported": true]
      }
      return ["supported": false, "reason": "ios_too_old"]
    }

    // Starts the login's forwarder and, once it listens, a fresh store proxied through it; resolves the session id
    // the view and the other calls take (the view is only built after this resolves).
    AsyncFunction("begin") { (route: CrosslyConnectRoute, promise: Promise) in
      guard #available(iOS 17.0, *) else {
        promise.reject(CrosslyConnectUnsupportedException())
        return
      }
      do {
        try CrosslyConnectSessions.begin(route) { result in
          switch result {
          case .success(let id): promise.resolve(id)
          case .failure(let error): promise.reject(error as? Exception ?? CrosslyConnectForwarderException())
          }
        }
      } catch {
        promise.reject(error as? Exception ?? CrosslyConnectBadRouteException())
      }
    }.runOnQueue(.main)

    // true = the forwarder now sends the new token (same relay); false = a different relay: end this session and
    // begin a new one (never re-point a store that already connected).
    AsyncFunction("renew") { (session: String, route: CrosslyConnectRoute) throws -> Bool in
      guard #available(iOS 17.0, *) else { throw CrosslyConnectUnsupportedException() }
      return try CrosslyConnectSessions.renew(session, route)
    }.runOnQueue(.main)

    // The cookies the session's store would send to `url` (HttpOnly included), in the cookie manager's shape.
    AsyncFunction("cookies") { (session: String, url: String, promise: Promise) in
      guard let store = CrosslyConnectSessions.store(session) else {
        promise.reject(CrosslyConnectNoSessionException())
        return
      }
      let host = URL(string: url)?.host?.lowercased() ?? ""
      store.httpCookieStore.getAllCookies { all in
        promise.resolve(all.filter { crosslyCookieMatches($0, host: host) }.map(crosslyCookieRecord))
      }
    }.runOnQueue(.main)

    AsyncFunction("clearCookies") { (session: String, promise: Promise) in
      guard let store = CrosslyConnectSessions.store(session) else {
        promise.reject(CrosslyConnectNoSessionException())
        return
      }
      store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast) {
        promise.resolve(nil)
      }
    }.runOnQueue(.main)

    AsyncFunction("end") { (session: String) in
      CrosslyConnectSessions.end(session)
    }.runOnQueue(.main)

    View(CrosslyConnectWebView.self) {
      Events("onNavigation", "onUserAgent", "onRefused")

      Prop("session") { (view: CrosslyConnectWebView, session: String) in
        view.session = session
      }

      Prop("url") { (view: CrosslyConnectWebView, url: String) in
        view.url = url
      }

      Prop("userAgent") { (view: CrosslyConnectWebView, userAgent: String?) in
        view.userAgent = userAgent
      }

      OnViewDidUpdateProps { (view: CrosslyConnectWebView) in
        view.buildIfReady()
      }
    }
  }
}

/// RFC 6265 domain-match: what the store would send to `host`.
func crosslyCookieMatches(_ cookie: HTTPCookie, host: String) -> Bool {
  let domain = cookie.domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
  return !host.isEmpty && (host == domain || host.hasSuffix("." + domain))
}

/// The shape @preeternal/react-native-cookie-manager returns (src/cookies.ts JarCookie), so both map the same way.
func crosslyCookieRecord(_ cookie: HTTPCookie) -> [String: Any] {
  var out: [String: Any] = [
    "name": cookie.name,
    "value": cookie.value,
    "domain": cookie.domain,
    "path": cookie.path,
    "secure": cookie.isSecure,
    "httpOnly": cookie.isHTTPOnly,
  ]
  if let expires = cookie.expiresDate {
    out["expires"] = ISO8601DateFormatter().string(from: expires)
  }
  if let policy = cookie.sameSitePolicy {
    out["sameSite"] = policy == .sameSiteStrict ? "strict" : "lax"
  }
  return out
}
