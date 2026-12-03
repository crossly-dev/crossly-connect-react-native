//
// One marketplace login = one CrosslyConnectSession = one brand-new WKWebsiteDataStore + one loopback forwarder
// (ConnectLoopbackForwarder.swift). CrosslyConnectModule.swift says why for both: WebKit bug 316948 (a used store
// ignores a proxy change for hosts it already connected to) and WebKit's unreliable proxy auth.
//
// The invariant: the forwarder is listening (.ready) and the store's proxyConfigurations point at it BEFORE any
// WKWebView exists; at most ONE WKWebView is ever built on the store (claim()); the store's proxy never changes after
// that (a renewal only swaps the token inside the forwarder, and only for the same relay); and the store and the
// forwarder are dropped when the login ends. No API takes a store from outside, so the default store (or any store
// with connection history) can never reach a login.
//
// Main thread only (every caller runs on .main).
//
import Network
import WebKit

final class CrosslyConnectSession {
  let store: WKWebsiteDataStore
  let forwarder: ConnectLoopbackForwarder
  let host: String
  let port: Int
  let domains: Set<String>
  /// A WKWebView was built on the store: it has (or may have) connection history from then on.
  private(set) var used = false

  init(store: WKWebsiteDataStore, forwarder: ConnectLoopbackForwarder, host: String, port: Int, domains: Set<String>) {
    self.store = store
    self.forwarder = forwarder
    self.host = host
    self.port = port
    self.domains = domains
  }

  /// The one WebView this store will ever have; false = refuse to build (it already had one).
  func claim() -> Bool {
    if used { return false }
    used = true
    return true
  }

  /// Same relay (host, port) and same proxied domains: only the token may change, inside the forwarder. A domain
  /// added later could already hold a DIRECT connection in this store's pool, so a different set is a different route.
  func sameRelay(_ route: CrosslyConnectRoute) -> Bool {
    route.host.lowercased() == host && route.port == port
      && Set(ConnectForwarderRules.normalize(hosts: route.domains)) == domains
  }
}

enum CrosslyConnectSessions {
  private static var sessions: [String: CrosslyConnectSession] = [:]

  /// Starts the session's forwarder and, once it listens, creates the store pointed at it; `done` gets the session
  /// id (main queue). Throws for a route that is not usable.
  @available(iOS 17.0, *)
  static func begin(_ route: CrosslyConnectRoute, _ done: @escaping (Result<String, Error>) -> Void) throws {
    guard let forwarder = ConnectLoopbackForwarder(
      relayHost: route.host, relayPort: route.port, username: route.username, token: route.password,
      hosts: route.domains
    ) else {
      throw CrosslyConnectBadRouteException()
    }
    forwarder.start { port in
      guard let port, let proxy = ConnectLoopbackForwarder.proxyConfiguration(port: port, domains: forwarder.hosts)
      else {
        forwarder.stop()
        done(.failure(CrosslyConnectForwarderException()))
        return
      }
      // A NEW non-persistent store per login: nothing has ever connected through it. Its proxy is the forwarder,
      // set before the view exists.
      let store = WKWebsiteDataStore.nonPersistent()
      store.proxyConfigurations = [proxy]
      let id = UUID().uuidString
      sessions[id] = CrosslyConnectSession(
        store: store,
        forwarder: forwarder,
        host: forwarder.relayHost,
        port: forwarder.relayPort,
        domains: Set(forwarder.hosts)
      )
      done(.success(id))
    }
  }

  /// true = the new token is in the forwarder (new tunnels use it, open ones continue); false = a different relay or
  /// domain set (end and begin anew).
  static func renew(_ id: String, _ route: CrosslyConnectRoute) throws -> Bool {
    guard let session = sessions[id] else { throw CrosslyConnectNoSessionException() }
    guard session.sameRelay(route), !route.password.isEmpty else { return false }
    session.forwarder.setToken(route.password)
    return true
  }

  static func session(_ id: String) -> CrosslyConnectSession? {
    sessions[id]
  }

  static func store(_ id: String) -> WKWebsiteDataStore? {
    sessions[id]?.store
  }

  /// The login is over: the forwarder stops now (every tunnel closes); the store (and its cookies, already uploaded)
  /// goes when the last WebView holding it does.
  static func end(_ id: String) {
    sessions.removeValue(forKey: id)?.forwarder.stop()
  }
}
