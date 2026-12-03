//
// Tests for ConnectLoopbackForwarder.swift's pure rules: the CONNECT parser, the host allowlist (the relay's
// host_allowed), the preemptive relay CONNECT and the response parsing. ONE SHARED FILE, byte-identical in every
// package that carries the forwarder (the import picks whichever module this copy is built against).
//
import XCTest
#if canImport(CrosslyConnect)
@testable import CrosslyConnect
#elseif canImport(CrosslyConnectProxy)
@testable import CrosslyConnectProxy
#elseif canImport(CrosslyConnectReactNative)
@testable import CrosslyConnectReactNative
#elseif canImport(crossly_connect)
@testable import crossly_connect
#endif

final class ConnectForwarderRulesTests: XCTestCase {
  private typealias R = ConnectForwarderRules
  private let hosts = ["depop.com", "poshmark.com"]

  // MARK: parse

  func testParsesConnect() {
    XCTAssertEqual(
      R.parse(head: "CONNECT www.Depop.com:443 HTTP/1.1\r\nHost: www.depop.com:443\r\nUser-Agent: x"),
      .connect(host: "www.depop.com", port: 443)
    )
    XCTAssertEqual(R.parse(head: "CONNECT depop.com:443 HTTP/1.0"), .connect(host: "depop.com", port: 443))
    XCTAssertEqual(R.parse(head: "CONNECT depop.com.:443 HTTP/1.1"), .connect(host: "depop.com", port: 443))
    XCTAssertEqual(R.parse(head: "CONNECT depop.com:8443 HTTP/1.1"), .connect(host: "depop.com", port: 8443))
  }

  func testNonConnectIsOther() {
    XCTAssertEqual(R.parse(head: "GET http://depop.com/ HTTP/1.1\r\nHost: depop.com"), .other(method: "GET"))
    XCTAssertEqual(R.parse(head: "POST / HTTP/1.1"), .other(method: "POST"))
    XCTAssertEqual(R.parse(head: "connect depop.com:443 HTTP/1.1"), .other(method: "connect"))
  }

  func testMalformedHeads() {
    for head in [
      "",
      "CONNECT",
      "CONNECT depop.com:443",
      "CONNECT depop.com:443 HTTP/2",
      "CONNECT depop.com HTTP/1.1",
      "CONNECT depop.com: HTTP/1.1",
      "CONNECT :443 HTTP/1.1",
      "CONNECT depop.com:0 HTTP/1.1",
      "CONNECT depop.com:65536 HTTP/1.1",
      "CONNECT depop.com:+443 HTTP/1.1",
      "CONNECT depop.com:443x HTTP/1.1",
      "CONNECT [::1]:443 HTTP/1.1",
      "CONNECT user@depop.com:443 HTTP/1.1",
      "CONNECT .depop.com:443 HTTP/1.1",
      "CONNECT depop..com:443 HTTP/1.1",
      "CONNECT dep_op.com:443 HTTP/1.1",
      "CONNECT  depop.com:443 HTTP/1.1",
      "CONNECT depop.com:443 HTTP/1.1 extra",
    ] {
      XCTAssertEqual(R.parse(head: head), .malformed, head)
    }
  }

  // MARK: allowlist

  func testHostAllowedIsExactOrSubdomain() {
    XCTAssertTrue(R.hostAllowed("depop.com", hosts))
    XCTAssertTrue(R.hostAllowed("www.depop.com", hosts))
    XCTAssertTrue(R.hostAllowed("a.b.poshmark.com", hosts))
    XCTAssertTrue(R.hostAllowed("WWW.DEPOP.COM", hosts))
    XCTAssertFalse(R.hostAllowed("evildepop.com", hosts))
    XCTAssertFalse(R.hostAllowed("depop.com.evil.net", hosts))
    XCTAssertFalse(R.hostAllowed("com", hosts))
    XCTAssertFalse(R.hostAllowed("cdn.example.net", hosts))
    XCTAssertFalse(R.hostAllowed("depop.com", []))
    XCTAssertFalse(R.hostAllowed("depop.com", [""]))
  }

  func testNormalizeHosts() {
    XCTAssertEqual(
      R.normalize(hosts: [" Depop.com ", "*.depop.com", ".poshmark.com", "poshmark.com.", "", "  "]),
      ["depop.com", "poshmark.com"]
    )
  }

  // MARK: verdict

  func testVerdicts() {
    XCTAssertEqual(R.verdict(.connect(host: "www.depop.com", port: 443), hosts: hosts), .tunnel(host: "www.depop.com"))
    XCTAssertEqual(R.verdict(.connect(host: "www.depop.com", port: 80), hosts: hosts), .refuse(status: 403))
    XCTAssertEqual(R.verdict(.connect(host: "www.depop.com", port: 8443), hosts: hosts), .refuse(status: 403))
    XCTAssertEqual(R.verdict(.connect(host: "google.com", port: 443), hosts: hosts), .refuse(status: 403))
    XCTAssertEqual(R.verdict(.other(method: "GET"), hosts: hosts), .refuse(status: 405))
    XCTAssertEqual(R.verdict(.malformed, hosts: hosts), .refuse(status: 400))
  }

  func testEndToEndHeadToVerdict() {
    let head = "CONNECT api.poshmark.com:443 HTTP/1.1\r\nHost: api.poshmark.com:443"
    XCTAssertEqual(R.verdict(R.parse(head: head), hosts: hosts), .tunnel(host: "api.poshmark.com"))
    let plain = "GET http://www.depop.com/login HTTP/1.1\r\nHost: www.depop.com"
    XCTAssertEqual(R.verdict(R.parse(head: plain), hosts: hosts), .refuse(status: 405))
  }

  // MARK: relay CONNECT

  func testRelayConnectIsPreemptiveBasic() {
    let req = R.relayConnect(host: "www.depop.com", username: "crossly", token: "tok:en")
    XCTAssertTrue(req.hasPrefix("CONNECT www.depop.com:443 HTTP/1.1\r\n"))
    XCTAssertTrue(req.contains("\r\nHost: www.depop.com:443\r\n"))
    let basic = Data("crossly:tok:en".utf8).base64EncodedString()
    XCTAssertTrue(req.contains("\r\nProxy-Authorization: Basic \(basic)\r\n"))
    XCTAssertTrue(req.hasSuffix("\r\n\r\n"))
  }

  func testRelayConnectDefaultsUsername() {
    let req = R.relayConnect(host: "depop.com", username: "", token: "t")
    XCTAssertTrue(req.contains("Basic \(Data("crossly:t".utf8).base64EncodedString())"))
  }

  // MARK: responses

  func testResponseStatus() {
    XCTAssertEqual(R.status(ofResponse: "HTTP/1.1 200 Connection Established"), 200)
    XCTAssertEqual(R.status(ofResponse: "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic"), 407)
    XCTAssertEqual(R.status(ofResponse: "HTTP/1.0 502"), 502)
    XCTAssertNil(R.status(ofResponse: "garbage"))
    XCTAssertNil(R.status(ofResponse: "HTTP/1.1 20 OK"))
    XCTAssertNil(R.status(ofResponse: ""))
  }

  func testHeadEnd() {
    let data = Data("HTTP/1.1 200 OK\r\n\r\nabc".utf8)
    let end = R.headEnd(data)
    XCTAssertEqual(end?.head, 15)
    XCTAssertEqual(end?.rest, 19)
    XCTAssertNil(R.headEnd(Data("HTTP/1.1 200 OK\r\n".utf8)))
    // A slice whose startIndex is not 0 still yields offsets.
    let slice = Data("xxCONNECT a:443 HTTP/1.1\r\n\r\n".utf8).dropFirst(2)
    XCTAssertEqual(R.headEnd(slice)?.head, 22)
  }

  // MARK: relay TLS pins

  func testPinsAreTheThreeISRGRoots() {
    XCTAssertEqual(R.relayCAPins, [
      "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=",
      "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",
      "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=",
    ])
  }

  #if canImport(CryptoKit)
  /// ISRG Root X2's key as SecKeyCopyExternalRepresentation returns it (04 || X || Y) rebuilds the pinned SPKI hash.
  func testSpkiOfISRGRootX2MatchesItsPin() throws {
    let hex = "04cd9bd59f80830aec094af3164a3e5ccf77acde67050d1d07b6dc16fb5a8b14dbe27160c4ba459511898eea06dff72a161ca4b9"
      + "c5c532e003e01e8218388bd745d80a6a6ee60077fb02517d22d80a6e9a5b77dff0fa41ec39dc75ca68070c1fea"
    var raw = Data()
    var i = hex.startIndex
    while i < hex.endIndex {
      let j = hex.index(i, offsetBy: 2)
      raw.append(UInt8(hex[i..<j], radix: 16)!)
      i = j
    }
    XCTAssertEqual(raw.count, 97)
    let spki = try XCTUnwrap(R.spkiDER(rawKey: raw, rsa: false, bits: 384))
    XCTAssertEqual(spki.count, 120)
    XCTAssertEqual(R.pin(spki: spki), "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=")
    XCTAssertTrue(R.relayCAPins.contains(R.pin(spki: spki)))
  }
  #endif

  func testSpkiHeadersBySize() {
    XCTAssertEqual(R.spkiDER(rawKey: Data(count: 270), rsa: true, bits: 2048)?.count, 294)
    XCTAssertEqual(R.spkiDER(rawKey: Data(count: 526), rsa: true, bits: 4096)?.count, 550)
    XCTAssertEqual(R.spkiDER(rawKey: Data(count: 65), rsa: false, bits: 256)?.count, 91)
    XCTAssertNil(R.spkiDER(rawKey: Data(count: 133), rsa: false, bits: 521))
    XCTAssertNil(R.spkiDER(rawKey: Data(count: 398), rsa: true, bits: 3072))
  }

  func testReplies() {
    XCTAssertEqual(String(decoding: R.reply(200), as: UTF8.self), "HTTP/1.1 200 Connection Established\r\n\r\n")
    let refused = String(decoding: R.reply(403), as: UTF8.self)
    XCTAssertTrue(refused.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
    XCTAssertTrue(refused.contains("Connection: close"))
    XCTAssertTrue(String(decoding: R.reply(502), as: UTF8.self).hasPrefix("HTTP/1.1 502 Bad Gateway"))
  }
}
