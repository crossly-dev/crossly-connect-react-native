//
// ConnectLoopbackForwarder.swift: ONE SHARED FILE, kept byte-identical across the Crossly Connect SDKs
// (its tests, ConnectForwarderRulesTests.swift, likewise).
//
// WHY: the login WebView never talks to the relay itself. WKWebView proxy authentication is unreliable: WebKit bug
// 264309 (Proxy-Authorization not sent, even after a 407, with proxyConfigurations; moved to Apple, unfixed), Apple
// DTS on developer forum 759417 ("proxy authentication is an ongoing source of grief"), and HTTPS-proxy bugs fixed
// only in iOS 18. So the login's WKWebsiteDataStore gets a PLAIN HTTP CONNECT proxy on 127.0.0.1 with no TLS and no
// credential: this forwarder. It opens TLS to the relay itself and sends the token PREEMPTIVELY
// (`Proxy-Authorization: Basic base64(crossly:<token>)` on the CONNECT; the relay reads it from the first request
// head and never needs a 407 first).
//
// For each request from the WebView:
//   CONNECT host:443, host in the session's relay hosts (exact or a subdomain: the relay's host_allowed)
//       -> TLS to the relay (ALPN http/1.1, system proxies ignored), `CONNECT host:443` + Proxy-Authorization, wait
//          for the relay's 200, answer 200, then pipe bytes both ways. A relay non-200 (407 token, 403, 429 cap, 502
//          upstream) or a TLS / network failure -> 502 to the WebView, then close.
//   CONNECT to any other host, or any port but 443           -> 403
//   anything else (plain http:// in absolute form, GET /...) -> 405: never forwarded (no login needs it)
//   a malformed or oversized head, or no complete head within 5 s -> 400 / closed
//   more than maxTunnels (32) open                                -> 429
// It NEVER connects anywhere but the relay: there is no direct path in this file.
//
// Relay TLS is PINNED (relayTrusted): the system's own trust evaluation with an SSL policy for the relay's hostname,
// THEN at least one certificate of the evaluated chain must carry one of relayCAPins (SHA-256 of the
// SubjectPublicKeyInfo, base64). A TLS-intercepting proxy or a mis-issued certificate from any other CA fails the
// handshake, and the WebView gets 502.
//
// Abuse: any app on the phone could reach a loopback port (iOS sandboxing makes that unlikely in practice; this does
// not rely on it). Bounds: the listener binds 127.0.0.1 only (loopback interface, local-only) on a kernel-assigned
// ephemeral port (randomized on Darwin) per login, and drops any peer that is not a loopback address; each
// connection must send its CONNECT within 5 s; it opens only the session's marketplace hosts on 443 (what the token
// itself allows); it lives exactly as long as the login (stop() the moment it ends); at most 32 tunnels at once; and
// the relay's own caps (bytes per seller and per day, open tunnels per seller) still apply behind it.
// NO per-login loopback credential: it would need WebKit to send Proxy-Authorization to the loopback proxy
// (applyCredential on this plain-HTTP ProxyConfiguration), which is exactly what WebKit bug 264309 says is not sent
// reliably; an unreliable credential would only make logins fail, so the bounds above stand alone.
//
// Secrets: the relay token lives only in this object's memory (never UserDefaults, Keychain, disk); nothing here logs.
//
// Token renewal: setToken() swaps the token; NEW tunnels use it, open tunnels continue.
// Lifecycle: start() -> ready(port) -> the store gets proxyConfiguration(port:domains:) -> only then the WebView.
// stop() the moment the login ends: the listener, the token and every tunnel go; the store is non-persistent and
// dropped with it.
//
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Network)
import Network
import Security
#endif

/// The forwarder's pure rules (no I/O): request parsing, the host allowlist, the relay CONNECT. Unit-tested.
enum ConnectForwarderRules {
  static let maxHead = 16 * 1024
  static let tunnelPort = 443

  enum Request: Equatable {
    case connect(host: String, port: Int)
    /// Not a CONNECT (plain http:// in absolute form, or anything else): refused.
    case other(method: String)
    case malformed
  }

  enum Verdict: Equatable {
    case tunnel(host: String)
    case refuse(status: Int)
  }

  /// Parses a request head (everything before the blank line).
  static func parse(head: String) -> Request {
    let line = head.range(of: "\r\n").map { String(head[..<$0.lowerBound]) } ?? head
    let parts = line.split(separator: " ", omittingEmptySubsequences: false)
    guard parts.count == 3, parts[2].hasPrefix("HTTP/1."), !parts[0].isEmpty else { return .malformed }
    let method = String(parts[0])
    guard method == "CONNECT" else { return .other(method: method) }
    guard let (host, port) = authority(String(parts[1])) else { return .malformed }
    return .connect(host: host, port: port)
  }

  /// `host:port` of a CONNECT target, host lower-cased. Only DNS names (letters, digits, `-`, `.`): an IP literal is
  /// never a marketplace host, and nothing else may reach the CONNECT line sent to the relay.
  static func authority(_ target: String) -> (String, Int)? {
    guard let colon = target.lastIndex(of: ":") else { return nil }
    var host = target[..<colon].lowercased()
    let portText = target[target.index(after: colon)...]
    guard (1...5).contains(portText.count), portText.allSatisfy({ ("0"..."9").contains($0) }),
          let port = Int(portText), (1...65535).contains(port) else { return nil }
    if host.hasSuffix(".") { host.removeLast() }
    guard isHostName(host) else { return nil }
    return (host, port)
  }

  static func isHostName(_ host: String) -> Bool {
    guard !host.isEmpty, host.count <= 253, !host.hasPrefix("."), !host.hasPrefix("-"), !host.contains("..") else {
      return false
    }
    return host.unicodeScalars.allSatisfy { c in
      ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "-" || c == "."
    }
  }

  /// The relay's `hosts`, as the allowlist and matchDomains take them: lower-cased, no `*.` / `.` prefix, deduped.
  static func normalize(hosts: [String]) -> [String] {
    var out: [String] = []
    for raw in hosts {
      var h = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      if h.hasPrefix("*.") { h.removeFirst(2) } else if h.hasPrefix(".") { h.removeFirst() }
      if h.hasSuffix(".") { h.removeLast() }
      if !h.isEmpty && !out.contains(h) { out.append(h) }
    }
    return out
  }

  /// The relay's rule (the extension PAC's): the host itself or a subdomain.
  static func hostAllowed(_ host: String, _ hosts: [String]) -> Bool {
    let h = host.lowercased()
    return hosts.contains { p in !p.isEmpty && (h == p || h.hasSuffix("." + p)) }
  }

  static func verdict(_ request: Request, hosts: [String]) -> Verdict {
    switch request {
    case .malformed:
      return .refuse(status: 400)
    case .other:
      return .refuse(status: 405)
    case .connect(let host, let port):
      guard port == tunnelPort, hostAllowed(host, hosts) else { return .refuse(status: 403) }
      return .tunnel(host: host)
    }
  }

  /// The CONNECT the forwarder sends the relay, credential preemptive.
  static func relayConnect(host: String, username: String, token: String) -> String {
    let user = username.isEmpty ? "crossly" : username
    let basic = Data("\(user):\(token)".utf8).base64EncodedString()
    return "CONNECT \(host):\(tunnelPort) HTTP/1.1\r\nHost: \(host):\(tunnelPort)\r\n"
      + "Proxy-Authorization: Basic \(basic)\r\n\r\n"
  }

  /// The status code of a response head (`HTTP/1.1 200 Connection Established`), nil if it is not one.
  static func status(ofResponse head: String) -> Int? {
    let line = head.range(of: "\r\n").map { String(head[..<$0.lowerBound]) } ?? head
    let parts = line.split(separator: " ", maxSplits: 2)
    guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), parts[1].count == 3 else { return nil }
    return Int(parts[1])
  }

  /// Where the head ends: (end of the head, start of the bytes after the blank line); nil = not complete yet.
  static func headEnd(_ data: Data) -> (head: Int, rest: Int)? {
    guard let r = data.range(of: Data([13, 10, 13, 10])) else { return nil }
    return (r.lowerBound - data.startIndex, r.upperBound - data.startIndex)
  }

  // MARK: relay TLS pins

  /// SHA-256 (base64) of the SubjectPublicKeyInfo of the CAs the relay's certificate may chain to. The relay is
  /// crossly-connect.fly.dev: Fly's `*.fly.dev` certificate from Let's Encrypt. Chain served 2026-12-02:
  /// `*.fly.dev` <- YE1 <- ISRG Root YE <- ISRG Root X2 (cross-sign) <- ISRG Root X1 (cross-sign); a device's trust
  /// store anchors it at whichever of these roots it has, so all three are pinned.
  ///
  /// ROTATION: before Fly (or the relay's own custom domain, if it ever gets one) moves to another CA or another ISRG
  /// root (e.g. ISRG Root YR for an RSA chain), add the new root's pin here and SHIP THAT APP/SDK RELEASE FIRST;
  /// remove a pin only once no supported build relies on it. A chain that matches no pin fails closed (the login
  /// cannot load), never falls back to direct. Pin = `openssl x509 -in root.pem -noout -pubkey | openssl pkey -pubin
  /// -outform der | openssl dgst -sha256 -binary | base64`.
  static let relayCAPins: Set<String> = [
    "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=", // ISRG Root X1 (RSA 4096)
    "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=", // ISRG Root X2 (EC P-384)
    "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=", // ISRG Root YE (EC P-384)
  ]

  /// The DER SubjectPublicKeyInfo for a key in the shape SecKeyCopyExternalRepresentation returns it (RSA: PKCS#1
  /// RSAPublicKey; EC: 04 || X || Y). nil = a key type / size no pinned root uses.
  static func spkiDER(rawKey: Data, rsa: Bool, bits: Int) -> Data? {
    let header: [UInt8]
    switch (rsa, bits) {
    case (true, 2048):
      header = [0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00]
    case (true, 4096):
      header = [0x30, 0x82, 0x02, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00, 0x03, 0x82, 0x02, 0x0f, 0x00]
    case (false, 256):
      header = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
                0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
    case (false, 384):
      header = [0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81,
                0x04, 0x00, 0x22, 0x03, 0x62, 0x00]
    default:
      return nil
    }
    return Data(header) + rawKey
  }

  #if canImport(CryptoKit)
  /// The pin of a SubjectPublicKeyInfo: SHA-256, base64.
  static func pin(spki: Data) -> String { Data(SHA256.hash(data: spki)).base64EncodedString() }
  #endif

  static func reply(_ status: Int) -> Data {
    let reason: String
    switch status {
    case 200: reason = "Connection Established"
    case 400: reason = "Bad Request"
    case 403: reason = "Forbidden"
    case 405: reason = "Method Not Allowed"
    case 429: reason = "Too Many Requests"
    default: reason = "Bad Gateway"
    }
    if status == 200 { return Data("HTTP/1.1 200 \(reason)\r\n\r\n".utf8) }
    return Data("HTTP/1.1 \(status) \(reason)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
  }
}

#if canImport(Network)
/// The per-login loopback forwarder (see the top of this file). Thread-safe: all state lives on its own queue.
final class ConnectLoopbackForwarder: @unchecked Sendable {
  static let maxTunnels = 32
  /// A connection that has not sent its whole CONNECT head by then is dropped.
  static let headTimeout: TimeInterval = 5
  static let relayTimeout: TimeInterval = 15

  let relayHost: String
  let relayPort: Int
  let hosts: [String]

  fileprivate let queue = DispatchQueue(label: "net.crossly.connect.forwarder")
  private var listener: NWListener?
  private var username: String
  private var token: String?
  private var tunnels: [ObjectIdentifier: ForwarderTunnel] = [:]
  private var stopped = false
  private var refused: ((Int) -> Void)?

  /// nil = not a usable relay (empty host or token, no hosts, a bad port).
  init?(relayHost: String, relayPort: Int, username: String, token: String, hosts: [String]) {
    let host = relayHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let allow = ConnectForwarderRules.normalize(hosts: hosts)
    guard !host.isEmpty, !token.isEmpty, !allow.isEmpty, (1...65535).contains(relayPort) else { return nil }
    self.relayHost = host
    self.relayPort = relayPort
    self.username = username.isEmpty ? "crossly" : username
    self.token = token
    self.hosts = allow
  }

  /// Binds 127.0.0.1 on an ephemeral port; `ready` runs ONCE on the main queue with the port, or nil on failure
  /// (then the login must not start: no WebView without its proxy).
  func start(_ ready: @escaping (Int?) -> Void) {
    let params = NWParameters.tcp
    params.requiredInterfaceType = .loopback
    params.acceptLocalOnly = true
    params.allowLocalEndpointReuse = false
    params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
    let listener: NWListener
    do {
      listener = try NWListener(using: params)
    } catch {
      DispatchQueue.main.async { ready(nil) }
      return
    }
    var answered = false
    let answer: (Int?) -> Void = { port in
      guard !answered else { return }
      answered = true
      DispatchQueue.main.async { ready(port) }
    }
    listener.stateUpdateHandler = { [weak self, weak listener] state in
      switch state {
      case .ready:
        let port = listener?.port.map { Int($0.rawValue) }
        answer(port.flatMap { $0 > 0 ? $0 : nil })
      case .failed:
        answer(nil)
        self?.stop()
      case .cancelled:
        answer(nil)
      default:
        break
      }
    }
    listener.newConnectionHandler = { [weak self] conn in
      guard let self else {
        conn.cancel()
        return
      }
      self.accept(conn)
    }
    queue.async {
      guard !self.stopped else {
        answer(nil)
        return
      }
      self.listener = listener
      listener.start(queue: self.queue)
    }
  }

  /// A renewed token: new tunnels send it, open ones continue.
  func setToken(_ token: String) {
    guard !token.isEmpty else { return }
    queue.async { self.token = token }
  }

  /// Called on the main queue with the relay's status whenever it refuses a tunnel (407 = the token: renew).
  func onRelayRefused(_ handler: @escaping (Int) -> Void) {
    queue.async { self.refused = handler }
  }

>>>

  /// Teardown: the listener and every tunnel go.
  func stop() {
    queue.async {
      guard !self.stopped else { return }
      self.stopped = true
      self.token = nil
      self.refused = nil
      self.listener?.cancel()
      self.listener = nil
      self.tunnels.values.forEach { $0.close() }
      self.tunnels = [:]
    }
  }

  /// The proxy the login's store gets: a plain HTTP CONNECT proxy on loopback, no TLS, no credential.
  @available(iOS 17.0, macOS 14.0, *)
  static func proxyConfiguration(port: Int, domains: [String]) -> ProxyConfiguration? {
    guard (1...65535).contains(port), let p = NWEndpoint.Port(rawValue: UInt16(port)), !domains.isEmpty else {
      return nil
    }
    var proxy = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: .ipv4(.loopback), port: p))
    proxy.matchDomains = domains
    // The forwarder unreachable = the login FAILS; it never falls back to a direct connection.
    proxy.allowFailover = false
    return proxy
  }

  // MARK: queue-confined

  private func accept(_ conn: NWConnection) {
    guard !stopped, Self.isLoopback(conn.endpoint) else {
      conn.cancel()
      return
    }
    let tunnel = ForwarderTunnel(client: conn, owner: self)
    let full = tunnels.count >= Self.maxTunnels
    tunnels[ObjectIdentifier(tunnel)] = tunnel
    tunnel.begin(refuseWith: full ? 429 : nil)
  }

  fileprivate func remove(_ tunnel: ForwarderTunnel) {
    tunnels.removeValue(forKey: ObjectIdentifier(tunnel))
  }

  fileprivate var currentToken: String? { token }
  fileprivate var currentUsername: String { username }

  fileprivate func relayRefused(_ status: Int) {
    guard let refused else { return }
    DispatchQueue.main.async { refused(status) }
  }

  /// The relay's certificate: the system's trust evaluation for `host` (chain to a trusted root, validity, the
  /// hostname), THEN at least one certificate of the evaluated chain with a pinned key (relayCAPins).
  static func relayTrusted(_ trust: SecTrust, host: String) -> Bool {
    // A verify block replaces the system's own check: set the SSL policy with the hostname explicitly.
    guard SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString)) == errSecSuccess else { return false }
    var error: CFError?
    guard SecTrustEvaluateWithError(trust, &error) else { return false }
    #if canImport(CryptoKit)
    return chain(of: trust).contains { cert in
      spkiPin(of: cert).map { ConnectForwarderRules.relayCAPins.contains($0) } ?? false
    }
    #else
    return false
    #endif
  }

  private static func chain(of trust: SecTrust) -> [SecCertificate] {
    if #available(iOS 15.0, macOS 12.0, *) {
      return (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
    }
    return (0..<SecTrustGetCertificateCount(trust)).compactMap { SecTrustGetCertificateAtIndex(trust, $0) }
  }

  #if canImport(CryptoKit)
  private static func spkiPin(of cert: SecCertificate) -> String? {
    guard let key = SecCertificateCopyKey(cert),
          let attrs = SecKeyCopyAttributes(key) as? [CFString: Any],
          let type = attrs[kSecAttrKeyType] as? String,
          let bits = (attrs[kSecAttrKeySizeInBits] as? NSNumber)?.intValue,
          let raw = SecKeyCopyExternalRepresentation(key, nil) as Data?,
          let spki = ConnectForwarderRules.spkiDER(rawKey: raw, rsa: type == (kSecAttrKeyTypeRSA as String), bits: bits)
    else { return nil }
    return ConnectForwarderRules.pin(spki: spki)
  }
  #endif

  static func isLoopback(_ endpoint: NWEndpoint) -> Bool {
    guard case .hostPort(let host, _) = endpoint else { return false }
    switch host {
    case .ipv4(let a):
      return a.isLoopback
    case .ipv6(let a):
      return a.isLoopback || (a.asIPv4?.isLoopback ?? false)
    default:
      return false
    }
  }
}

/// One WebView connection: read its CONNECT, open the relay tunnel, pipe. Lives on the forwarder's queue.
private final class ForwarderTunnel {
  private enum Phase { case head, dialing, piping, closing, closed }

  private let client: NWConnection
  private var relay: NWConnection?
  private weak var owner: ConnectLoopbackForwarder?
  private let queue: DispatchQueue
  private var phase = Phase.head
  private var deadline: DispatchWorkItem?
  private var clientRest = Data() // sent by the WebView after its CONNECT head (normally none: it waits for the 200)
  private var ended = [false, false] // client->relay, relay->client

  init(client: NWConnection, owner: ConnectLoopbackForwarder) {
    self.client = client
    self.owner = owner
    self.queue = owner.queue
  }

  func begin(refuseWith status: Int?) {
    client.stateUpdateHandler = { [weak self] state in
      switch state {
      case .failed, .cancelled: self?.close()
      default: break
      }
    }
    client.start(queue: queue)
    if let status {
      respond(status)
      return
    }
    arm(ConnectLoopbackForwarder.headTimeout)
    readHead(Data())
  }

  private func arm(_ seconds: TimeInterval) {
    deadline?.cancel()
    let item = DispatchWorkItem { [weak self] in
      guard let self, self.phase == .head || self.phase == .dialing else { return }
      if self.phase == .dialing { self.respond(502) } else { self.close() }
    }
    deadline = item
    queue.asyncAfter(deadline: .now() + seconds, execute: item)
  }

  private func readHead(_ buffer: Data) {
    client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
      guard let self, self.phase == .head else { return }
      var buf = buffer
      if let data { buf.append(data) }
      if let end = ConnectForwarderRules.headEnd(buf) {
        let head = String(decoding: buf.prefix(end.head), as: UTF8.self)
        self.clientRest = Data(buf.dropFirst(end.rest))
        self.route(head)
      } else if error != nil || isComplete {
        self.close()
      } else if buf.count > ConnectForwarderRules.maxHead {
        self.respond(400)
      } else {
        self.readHead(buf)
      }
    }
  }

  private func route(_ head: String) {
    guard let owner else {
      close()
      return
    }
    let request = ConnectForwarderRules.parse(head: head)
    switch ConnectForwarderRules.verdict(request, hosts: owner.hosts) {
    case .refuse(let status):
      respond(status)
    case .tunnel(let host):
      guard let token = owner.currentToken else {
        respond(502) // stopped: no relay credential, so no tunnel
        return
      }
      dial(host: host, username: owner.currentUsername, token: token, owner: owner)
    }
  }

  private func dial(host: String, username: String, token: String, owner: ConnectLoopbackForwarder) {
    guard let port = NWEndpoint.Port(rawValue: UInt16(owner.relayPort)) else {
      respond(502)
      return
    }
    phase = .dialing
    arm(ConnectLoopbackForwarder.relayTimeout)
    let tls = NWProtocolTLS.Options()
    // CONNECT over HTTP/2 is a different protocol; the relay speaks 1.1.
    sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
    // Pinned: system trust + hostname, then a pinned CA key in the chain (relayTrusted). Evaluated off the
    // forwarder's queue: trust evaluation may block on revocation / intermediate fetches.
    let relayHost = owner.relayHost
    sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, secTrust, complete in
      complete(ConnectLoopbackForwarder.relayTrusted(sec_trust_copy_ref(secTrust).takeRetainedValue(), host: relayHost))
    }, DispatchQueue.global(qos: .userInitiated))
    let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
    // Straight to the relay: never through a system or PAC proxy.
    params.preferNoProxies = true
    let relay = NWConnection(host: NWEndpoint.Host(owner.relayHost), port: port, using: params)
    self.relay = relay
    let connect = Data(ConnectForwarderRules.relayConnect(host: host, username: username, token: token).utf8)
    relay.stateUpdateHandler = { [weak self] state in
      guard let self else { return }
      switch state {
      case .ready:
        guard self.phase == .dialing else { return }
        relay.send(content: connect, completion: .contentProcessed { [weak self] error in
          if error != nil { self?.respond(502) }
        })
        self.readRelayHead(Data())
      case .waiting, .failed:
        // No route to the relay / TLS refused: fail now, never wait for a network change mid-login.
        if self.phase == .dialing { self.respond(502) } else { self.close() }
      case .cancelled:
        self.close()
      default:
        break
      }
    }
    relay.start(queue: queue)
  }

  private func readRelayHead(_ buffer: Data) {
    relay?.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
      guard let self, self.phase == .dialing else { return }
      var buf = buffer
      if let data { buf.append(data) }
      if let end = ConnectForwarderRules.headEnd(buf) {
        let status = ConnectForwarderRules.status(ofResponse: String(decoding: buf.prefix(end.head), as: UTF8.self))
        guard status == 200 else {
          self.owner?.relayRefused(status ?? 502)
          self.respond(502)
          return
        }
        self.open(relayRest: Data(buf.dropFirst(end.rest)))
      } else if error != nil || isComplete || buf.count > ConnectForwarderRules.maxHead {
        self.respond(502)
      } else {
        self.readRelayHead(buf)
      }
    }
  }

  private func open(relayRest: Data) {
    guard let relay else { return }
    phase = .piping
    deadline?.cancel()
    deadline = nil
    let fail: NWConnection.SendCompletion = .contentProcessed { [weak self] error in
      if error != nil { self?.close() }
    }
    client.send(content: ConnectForwarderRules.reply(200), completion: fail)
    if !relayRest.isEmpty { client.send(content: relayRest, completion: fail) }
    if !clientRest.isEmpty { relay.send(content: clientRest, completion: fail) }
    clientRest = Data()
    pump(from: client, to: relay, direction: 0)
    pump(from: relay, to: client, direction: 1)
  }

  private func pump(from: NWConnection, to: NWConnection, direction: Int) {
    from.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
      guard let self, self.phase == .piping else { return }
      guard let data, !data.isEmpty else {
        if isComplete { self.end(direction, to) } else if error != nil { self.close() } else {
          self.pump(from: from, to: to, direction: direction)
        }
        return
      }
      // The next read waits for this write: the slow side throttles the fast one.
      to.send(content: data, completion: .contentProcessed { [weak self] sendError in
        guard let self, self.phase == .piping else { return }
        if sendError != nil {
          self.close()
        } else if isComplete {
          self.end(direction, to)
        } else if error != nil {
          self.close()
        } else {
          self.pump(from: from, to: to, direction: direction)
        }
      })
    }
  }

  /// One side finished sending: pass the half-close on; both done = close.
  private func end(_ direction: Int, _ to: NWConnection) {
    let done: NWConnection.SendCompletion = .contentProcessed { [weak self] _ in
      guard let self else { return }
      self.ended[direction] = true
      if self.ended[0] && self.ended[1] { self.close() }
    }
    to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: done)
  }

  /// Answer the WebView and close (a refusal or a relay failure).
  private func respond(_ status: Int) {
    guard phase != .closing && phase != .closed else { return }
    phase = .closing
    deadline?.cancel()
    relay?.stateUpdateHandler = nil
    relay?.cancel()
    client.send(content: ConnectForwarderRules.reply(status), completion: .contentProcessed { [weak self] _ in
      self?.close()
    })
  }

  func close() {
    guard phase != .closed else { return }
    phase = .closed
    deadline?.cancel()
    deadline = nil
    client.stateUpdateHandler = nil
    relay?.stateUpdateHandler = nil
    client.cancel()
    relay?.cancel()
    owner?.remove(self)
  }
}
#endif
