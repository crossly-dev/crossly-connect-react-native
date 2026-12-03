package net.crossly.connect.reactnative

import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** LoopbackRelayForwarder: the CONNECT parser, the host allowlist, and forwarding against a fake (plain-TCP) relay. */
class LoopbackRelayForwarderTest {
  private val closeables = mutableListOf<Closeable>()

  @After
  fun tearDown() {
    for (c in closeables.reversed()) {
      try {
        c.close()
      } catch (_: IOException) {
      }
    }
  }

  // ---- parser + allowlist --------------------------------------------------------------------------------------

  @Test
  fun parsesConnectTargets() {
    assertEquals(ConnectTarget("www.depop.com", 443), LoopbackRelayForwarder.parseConnectTarget("www.depop.com:443"))
    assertEquals(ConnectTarget("depop.com", 443), LoopbackRelayForwarder.parseConnectTarget("DEPOP.com:443"))
    assertEquals(ConnectTarget("depop.com", 8443), LoopbackRelayForwarder.parseConnectTarget("depop.com.:8443"))
  }

  @Test
  fun refusesMalformedOrUnsafeTargets() {
    val bad = listOf(
      "depop.com",
      ":443",
      "depop.com:",
      "depop.com:0",
      "depop.com:65536",
      "depop.com:+443",
      "depop.com:44a",
      "[::1]:443",
      "127.0.0.1:443",
      "localhost:443",
      "user@depop.com:443",
      "dep op.com:443",
      "-depop.com:443",
      "depop..com:443",
      "depop.com\r\nX-Evil: 1:443",
      "${"a".repeat(64)}.com:443",
    )
    for (t in bad) assertNull(t, LoopbackRelayForwarder.parseConnectTarget(t))
  }

  @Test
  fun parsesTheRequestLine() {
    assertEquals(
      ProxyRequest("CONNECT", "www.depop.com:443"),
      LoopbackRelayForwarder.parseRequest("CONNECT www.depop.com:443 HTTP/1.1\r\nHost: www.depop.com:443"),
    )
    assertEquals(ProxyRequest("GET", "http://depop.com/"), LoopbackRelayForwarder.parseRequest("GET http://depop.com/ HTTP/1.1"))
    assertNull(LoopbackRelayForwarder.parseRequest("garbage"))
    assertNull(LoopbackRelayForwarder.parseRequest("CONNECT depop.com:443 SPDY/3"))
    assertNull(LoopbackRelayForwarder.parseRequest("CONNECT  depop.com:443 HTTP/1.1"))
  }

  @Test
  fun normalizesHostsLikeTheRelay() {
    assertEquals(
      listOf("depop.com", "vinted.fr", "poshmark.com"),
      LoopbackRelayForwarder.normalizeHosts(listOf("depop.com", "*.vinted.fr", " .Poshmark.com ", "", "DEPOP.com")),
    )
  }

  @Test
  fun allowsExactHostsAndSubdomainsOnly() {
    val hosts = listOf("depop.com")
    assertTrue(LoopbackRelayForwarder.hostAllowed("depop.com", hosts))
    assertTrue(LoopbackRelayForwarder.hostAllowed("www.depop.com", hosts))
    assertTrue(LoopbackRelayForwarder.hostAllowed("a.b.depop.com", hosts))
    assertTrue(LoopbackRelayForwarder.hostAllowed("WWW.Depop.com", hosts))
    assertFalse(LoopbackRelayForwarder.hostAllowed("evildepop.com", hosts))
    assertFalse(LoopbackRelayForwarder.hostAllowed("depop.com.evil.io", hosts))
    assertFalse(LoopbackRelayForwarder.hostAllowed("com", hosts))
    assertFalse(LoopbackRelayForwarder.hostAllowed(".depop.com", hosts))
  }

  @Test
  fun readsResponseStatus() {
    assertEquals(200, LoopbackRelayForwarder.statusOf("HTTP/1.1 200 Connection Established"))
    assertEquals(407, LoopbackRelayForwarder.statusOf("HTTP/1.1 407 Proxy Authentication Required\r\nX: y"))
    assertNull(LoopbackRelayForwarder.statusOf("junk"))
    assertNull(LoopbackRelayForwarder.statusOf("HTTP/1.1 abc"))
  }

  @Test
  fun encodesBase64LikeTheRelayDecodes() {
    assertEquals("Y3Jvc3NseTp0b2stMQ==", LoopbackRelayForwarder.base64("crossly:tok-1".toByteArray()))
    assertEquals("", LoopbackRelayForwarder.base64(ByteArray(0)))
    assertEquals("Zg==", LoopbackRelayForwarder.base64("f".toByteArray()))
    assertEquals("Zm8=", LoopbackRelayForwarder.base64("fo".toByteArray()))
    assertEquals("Zm9v", LoopbackRelayForwarder.base64("foo".toByteArray()))
    assertEquals("//7/", LoopbackRelayForwarder.base64(byteArrayOf(-1, -2, -1)))
  }

  @Test
  fun buildsThePreemptiveConnect() {
    assertEquals(
      "CONNECT www.depop.com:443 HTTP/1.1\r\nHost: www.depop.com:443\r\n" +
        "Proxy-Authorization: Basic Y3Jvc3NseTp0b2stMQ==\r\n\r\n",
      LoopbackRelayForwarder.connectRequest(ConnectTarget("www.depop.com", 443), "crossly", "tok-1"),
    )
  }

  @Test
  fun readsAHeadWithoutConsumingWhatFollows() {
    val input = "HTTP/1.1 200 OK\r\nA: b\r\n\r\nREST".byteInputStream()
    assertEquals("HTTP/1.1 200 OK\r\nA: b", LoopbackRelayForwarder.readHead(input))
    assertEquals("REST", input.readBytes().toString(Charsets.ISO_8859_1))
    assertNull(LoopbackRelayForwarder.readHead("HTTP/1.1 200 OK\r\n".byteInputStream()))
    assertNull(LoopbackRelayForwarder.readHead("x".repeat(LoopbackRelayForwarder.MAX_HEAD + 10).byteInputStream()))
  }

  // ---- forwarding ------------------------------------------------------------------------------------------------

  @Test
  fun listensOnLoopbackWithAPlainHttpRule() {
    val fwd = forwarder(track(FakeRelay()))
    assertEquals("http://127.0.0.1:${fwd.port}", fwd.proxyRule)
    assertTrue(fwd.port > 0)
  }

  @Test
  fun tunnelsAnAllowedHostThroughTheRelayWithPreemptiveAuth() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    val (client, head) = connect(fwd, "www.depop.com:443")
    assertEquals(200, LoopbackRelayForwarder.statusOf(head!!))
    assertEquals(
      "CONNECT www.depop.com:443 HTTP/1.1\r\nHost: www.depop.com:443\r\nProxy-Authorization: Basic Y3Jvc3NseTp0b2stMQ==",
      relay.heads.poll(5, TimeUnit.SECONDS),
    )
    client.getOutputStream().apply {
      write("ping".toByteArray())
      flush()
    }
    val back = ByteArray(4)
    var read = 0
    while (read < 4) {
      val n = client.getInputStream().read(back, read, 4 - read)
      if (n < 0) break
      read += n
    }
    assertEquals("ping", String(back, 0, read))
  }

  @Test
  fun refusesHostsOutsideTheAllowlistWithoutTouchingTheRelay() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    assertEquals(403, status(connect(fwd, "evil.example:443").second))
    assertEquals(403, status(connect(fwd, "depop.com.evil.io:443").second))
    assertEquals(403, status(connect(fwd, "depop.com:80").second))
    assertEquals(400, status(connect(fwd, "127.0.0.1:443").second))
    assertEquals(0, relay.accepted.get())
  }

  @Test
  fun refusesPlainHttpRequests() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    val s = track(Socket("127.0.0.1", fwd.port)).apply { soTimeout = 5_000 }
    s.getOutputStream().apply {
      write("GET http://depop.com/ HTTP/1.1\r\nHost: depop.com\r\n${auth(fwd)}\r\n".toByteArray())
      flush()
    }
    assertEquals(405, status(LoopbackRelayForwarder.readHead(s.getInputStream())))
    assertEquals(0, relay.accepted.get())
  }

  @Test
  fun answers502AndReportsARefusedToken() {
    val relay = track(FakeRelay(status = 407))
    val rejected = CountDownLatch(1)
    val reports = AtomicInteger(0)
    val fwd = forwarder(relay) {
      reports.incrementAndGet()
      rejected.countDown()
    }
    repeat(LoopbackRelayForwarder.REJECTIONS_BEFORE_REPORT + 1) {
      assertEquals(502, status(connect(fwd, "depop.com:443").second))
    }
    assertTrue(rejected.await(5, TimeUnit.SECONDS))
    assertEquals(1, reports.get())
  }

  @Test
  fun answers502OnOtherRelayErrors() {
    val fwd = forwarder(track(FakeRelay(status = 429)))
    assertEquals(502, status(connect(fwd, "depop.com:443").second))
  }

  @Test
  fun answers502WhenTheRelayIsUnreachable() {
    val fwd = track(
      LoopbackRelayForwarder(
        relayHost = "relay.example.net",
        relayPort = 443,
        hosts = listOf("depop.com"),
        token = "tok-1",
        dialer = RelayDialer { _, _, _ -> throw IOException("unreachable") },
      ),
    )
    assertEquals(502, status(connect(fwd, "depop.com:443").second))
  }

  @Test
  fun newTunnelsUseTheRenewedToken() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    connect(fwd, "depop.com:443")
    assertTrue(relay.heads.poll(5, TimeUnit.SECONDS)!!.endsWith("Basic Y3Jvc3NseTp0b2stMQ=="))
    fwd.updateToken("tok-2")
    connect(fwd, "depop.com:443")
    assertTrue(relay.heads.poll(5, TimeUnit.SECONDS)!!.endsWith("Basic Y3Jvc3NseTp0b2stMg=="))
  }

  @Test
  fun matchesOnlyTheSameRelayAndHosts() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    assertTrue(fwd.matches("127.0.0.1", relay.port, listOf("*.depop.com")))
    assertFalse(fwd.matches("127.0.0.1", relay.port, listOf("depop.com", "vinted.fr")))
    assertFalse(fwd.matches("other.example", relay.port, listOf("depop.com")))
    fwd.close()
    assertFalse(fwd.matches("127.0.0.1", relay.port, listOf("depop.com")))
  }

  @Test
  fun capsConcurrentTunnels() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay, maxTunnels = 2)
    assertEquals(200, status(connect(fwd, "depop.com:443").second))
    assertEquals(200, status(connect(fwd, "www.depop.com:443").second))
    assertEquals(503, status(connect(fwd, "depop.com:443").second))
  }

  @Test
  fun closeEndsTheListenerAndOpenTunnels() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    val (client, head) = connect(fwd, "depop.com:443")
    assertEquals(200, status(head))
    fwd.close()
    assertTrue(fwd.isClosed)
    val ended = try {
      client.getInputStream().read() < 0
    } catch (_: IOException) {
      true
    }
    assertTrue(ended)
    try {
      Socket().use { it.connect(InetSocketAddress("127.0.0.1", fwd.port), 1_000) }
      fail("the listener is still open")
    } catch (_: IOException) {
      // closed
    }
  }

  @Test
  fun requiresTheLoopbackCredentialOnEveryConnect() {
    val relay = track(FakeRelay())
    val fwd = forwarder(relay)
    val (_, none) = connect(fwd, "depop.com:443", authHeader = "")
    assertEquals(407, status(none))
    assertTrue(none!!.contains("Proxy-Authenticate: Basic realm=\"${fwd.realm}\""))
    assertEquals(407, status(connect(fwd, "depop.com:443", authHeader = auth(fwd, pass = "wrong")).second))
    assertEquals(407, status(connect(fwd, "depop.com:443", authHeader = auth(fwd, user = "crossly")).second))
    assertEquals(407, status(connect(fwd, "evil.example:443", authHeader = "").second)) // 407 before anything else
    assertEquals(0, relay.accepted.get())
    assertEquals(200, status(connect(fwd, "depop.com:443").second))
  }

  @Test
  fun generatesAFreshRandomLoopbackCredentialPerForwarder() {
    val relay = track(FakeRelay())
    val a = forwarder(relay)
    val b = forwarder(relay)
    assertEquals(64, a.loopbackPassword.length) // 32 random bytes, hex
    assertTrue(a.loopbackPassword != b.loopbackPassword)
    assertTrue(a.loopbackUsername != b.loopbackUsername)
    assertFalse(a.loopbackPassword.contains(':'))
  }

  @Test
  fun answersOnlyItsOwnChallenge() {
    val fwd = forwarder(track(FakeRelay()))
    assertEquals("crossly-loopback-${fwd.port}", fwd.realm)
    assertTrue(fwd.answersChallenge("127.0.0.1", fwd.realm))
    assertTrue(fwd.answersChallenge("127.0.0.1:${fwd.port}", fwd.realm))
    assertFalse(fwd.answersChallenge("127.0.0.1", "crossly-loopback-1"))
    assertFalse(fwd.answersChallenge("127.0.0.1:1", fwd.realm))
    assertFalse(fwd.answersChallenge("depop.com", fwd.realm))
    assertFalse(fwd.answersChallenge("localhost", fwd.realm))
    assertFalse(fwd.answersChallenge(null, fwd.realm))
    fwd.close()
    assertFalse(fwd.answersChallenge("127.0.0.1", fwd.realm))
  }

  @Test
  fun readsTheProxyAuthorizationHeader() {
    assertEquals("abc=", LoopbackRelayForwarder.proxyAuthorization("CONNECT a.com:443 HTTP/1.1\r\nproxy-authorization:  basic abc= "))
    assertNull(LoopbackRelayForwarder.proxyAuthorization("CONNECT a.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer x"))
    assertNull(LoopbackRelayForwarder.proxyAuthorization("CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443"))
  }

  // ---- relay pinning (the relay's real, public chain as served on 2026-12-02) ----------------------------------

  @Test
  fun pinsTheRelayChainThroughItsSignaturePath() {
    val chain = listOf(cert(LEAF), cert(YE1), cert(ROOT_YE), cert(X2_CROSS))
    assertTrue(RelayPins.pathIsPinned(chain, { emptyList() }))
    // Through the trust anchors when the server sends only the leaf and its intermediate.
    assertTrue(RelayPins.pathIsPinned(chain.take(2), { listOf(cert(ROOT_YE)) }))
    assertFalse(RelayPins.pathIsPinned(chain.take(2), { emptyList() }))
    assertFalse(RelayPins.pathIsPinned(chain, { emptyList() }, pins = setOf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")))
  }

  @Test
  fun aPinnedCertificateOffThePathDoesNotCount() {
    // A pinned root appended to a chain it did not sign: the path from the leaf never reaches it.
    assertFalse(RelayPins.pathIsPinned(listOf(cert(LEAF), cert(X2_CROSS)), { emptyList() }))
    assertFalse(RelayPins.pathIsPinned(emptyList(), { emptyList() }))
  }

  @Test
  fun pinSetHoldsSeveralWellFormedHashes() {
    assertTrue(RelayPins.SPKI_SHA256.size >= 2)
    for (pin in RelayPins.SPKI_SHA256) assertEquals(44, pin.length)
    assertTrue(RelayPins.spki(cert(X2_CROSS)) in RelayPins.SPKI_SHA256)
    assertTrue(RelayPins.spki(cert(ROOT_YE)) in RelayPins.SPKI_SHA256)
  }

  // ---- helpers ---------------------------------------------------------------------------------------------------

  private fun <T : Closeable> track(c: T): T = c.also { closeables.add(it) }

  private fun forwarder(relay: FakeRelay, maxTunnels: Int = 32, onRejected: (() -> Unit)? = null) = track(
    LoopbackRelayForwarder(
      relayHost = "127.0.0.1",
      relayPort = relay.port,
      hosts = listOf("depop.com"),
      token = "tok-1",
      dialer = PLAIN,
      onRelayRejected = onRejected,
      maxTunnels = maxTunnels,
    ),
  )

  private fun auth(fwd: LoopbackRelayForwarder, user: String = fwd.loopbackUsername, pass: String = fwd.loopbackPassword) =
    "Proxy-Authorization: Basic ${LoopbackRelayForwarder.base64("$user:$pass".toByteArray())}\r\n"

  /** Send a CONNECT to the forwarder (with its loopback credential unless [authHeader] says otherwise). */
  private fun connect(
    fwd: LoopbackRelayForwarder,
    target: String,
    authHeader: String = auth(fwd),
  ): Pair<Socket, String?> {
    val s = track(Socket("127.0.0.1", fwd.port)).apply { soTimeout = 5_000 }
    s.getOutputStream().apply {
      write("CONNECT $target HTTP/1.1\r\nHost: $target\r\nUser-Agent: test\r\n$authHeader\r\n".toByteArray())
      flush()
    }
    return s to LoopbackRelayForwarder.readHead(s.getInputStream())
  }

  private fun status(head: String?): Int? = head?.let { LoopbackRelayForwarder.statusOf(it) }

  /** A relay without TLS: records each CONNECT head, answers [status], and echoes bytes on a 200. */
  private class FakeRelay(private val status: Int = 200) : Closeable {
    private val server = ServerSocket(0, 50, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    val port: Int = server.localPort
    val heads = LinkedBlockingQueue<String>()
    val accepted = AtomicInteger(0)

    init {
      Thread {
        while (true) {
          val s = try {
            server.accept()
          } catch (_: IOException) {
            return@Thread
          }
          accepted.incrementAndGet()
          Thread { handle(s) }.apply { isDaemon = true }.start()
        }
      }.apply { isDaemon = true }.start()
    }

    private fun handle(s: Socket) {
      s.use { handleOpen(it) }
    }

    private fun handleOpen(s: Socket) {
      val input = s.getInputStream()
      val out = s.getOutputStream()
      val head = LoopbackRelayForwarder.readHead(input) ?: return
      heads.add(head)
      if (status != 200) {
        out.write("HTTP/1.1 $status Refused\r\nContent-Length: 0\r\n\r\n".toByteArray())
        out.flush()
        return
      }
      out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
      out.flush()
      val buf = ByteArray(1024)
      while (true) {
        val n = try {
          input.read(buf)
        } catch (_: IOException) {
          -1
        }
        if (n < 0) return
        out.write(buf, 0, n)
        out.flush()
      }
    }

    override fun close() = server.close()
  }

  private companion object {
    fun cert(pem: String): X509Certificate =
      CertificateFactory.getInstance("X.509").generateCertificate(pem.byteInputStream()) as X509Certificate

    val LEAF = """
-----BEGIN CERTIFICATE-----
MIIDgDCCAwagAwIBAgISBebiXm33eOgc0HuF/J8S1N99MAoGCCqGSM49BAMDMDMx
CzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZ
RTEwHhcNMjYxMDIwMTE0ODIxWhcNMjcwMTE4MTE0ODIwWjAUMRIwEAYDVQQDDAkq
LmZseS5kZXYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5pltwVdP5p9kSTsBO
2qLNgkpSo8LHnSUeM7v66jBX+0by4dBj9jBRcxMvbniLaCndnwrvnXFf7GlfhSlM
CZy9o4ICFzCCAhMwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMB
MAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFG/PwKQD8KXls8Nc4RLaoj/4/O3tMB8G
A1UdIwQYMBaAFLsgykcL/tflnPmPCSqjjDdFsbzYMDMGCCsGAQUFBwEBBCcwJTAj
BggrBgEFBQcwAoYXaHR0cDovL3llMS5pLmxlbmNyLm9yZy8wFAYDVR0RBA0wC4IJ
Ki5mbHkuZGV2MBMGA1UdIAQMMAowCAYGZ4EMAQIBMC8GA1UdHwQoMCYwJKAioCCG
Hmh0dHA6Ly95ZTEuYy5sZW5jci5vcmcvMTI2LmNybDCCAQsGCisGAQQB1nkCBAIE
gfwEgfkA9wB1AETCvQzpFA5kpclKAZMKWqG7NZcOAO4RFoloKhxE17VmAAABoVlZ
rJQAAAQDAEYwRAIgCW7xtFjinsYzdWgMzR2PAn5/O7PM8KkutwlI/ld/Pc0CIFKA
iKBoH8EXmSX2h/7i9avYMXek2IMnS6FyxNPr06lkAH4AooEAGHNOF24dR+CVQPOB
ulRml81jqENQcW64CU7a8Q0AAAGhWVmuqQAIAAAFACkkE5oEAwBHMEUCIQCWf9nG
I89d30B8BFkjOgiSQwb2UO6qm66pEDFpxZi88QIgeXa1XlA0QhS7jNwtHVdcb6S8
V2v6o/3NSRar75Gu9JkwCgYIKoZIzj0EAwMDaAAwZQIwGR/WXJvP1+BsoJyplCWG
5a/lpk8IcM+ZfH8FEmqlSBKbJuPc37+/nTmCH85ZzvTNAjEA+y1hN5uwiVE7z6H4
W1XQNkj+T5PACsrOE1EJwfKCtk6cv3m7anqJ92szZYqI/PAJ
-----END CERTIFICATE-----
 1 s:C=US, O=Let's Encrypt, CN=YE1
   i:C=US, O=ISRG, CN=Root YE
   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA384
   v:NotBefore: Sep  3 00:00:00 2025 GMT; NotAfter: Sep  2 23:59:59 2028 GMT
"""

    val YE1 = """
-----BEGIN CERTIFICATE-----
MIICizCCAhGgAwIBAgIQXd1w3TH4AchcGGp6BLgK/jAKBggqhkjOPQQDAzAuMQsw
CQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZRTAeFw0y
NTA5MDMwMDAwMDBaFw0yODA5MDIyMzU5NTlaMDMxCzAJBgNVBAYTAlVTMRYwFAYD
VQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTEwdjAQBgcqhkjOPQIBBgUr
gQQAIgNiAAQHZVB1/mimla2hfSurylScjPMZaOJXLz/NnAc2sylm8WDyhU9Ccp+z
ASQi5vSwGGJjSGklkD9fdPR8GpyDIOIjCEfrnbt/v+ZSEPLLEGbaM6EccDbN7p9x
teIm2Avf+ryjge4wgeswDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFLsgykcL/tflnPmPCSqj
jDdFsbzYMB8GA1UdIwQYMBaAFKPIJlqOoUzQNWP8myPIOq5W809WMDIGCCsGAQUF
BwEBBCYwJDAiBggrBgEFBQcwAoYWaHR0cDovL3llLmkubGVuY3Iub3JnLzATBgNV
HSAEDDAKMAgGBmeBDAECATAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8veWUuYy5s
ZW5jci5vcmcvMAoGCCqGSM49BAMDA2gAMGUCMQDgjUEahFT/h3DRakqiPZpLvPgf
Zwkt6K2EOMmh1nvEzl83eMLYcod4GCl3b0J1Nn0CMBNYmEQJb4CEG5WoOe7aRn/L
VKu6saHmHEynI7ysIPd8zQsK1HdmhlHKlw9Z5GpGvA==
-----END CERTIFICATE-----
 2 s:C=US, O=ISRG, CN=Root YE
   i:C=US, O=Internet Security Research Group, CN=ISRG Root X2
   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA384
   v:NotBefore: May 13 00:00:00 2026 GMT; NotAfter: Sep  2 23:59:59 2032 GMT
"""

    val ROOT_YE = """
-----BEGIN CERTIFICATE-----
MIICpjCCAiugAwIBAgIRAIchZfw0tuX7qK3Vs3BftTowCgYIKoZIzj0EAwMwTzEL
MAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2VhcmNo
IEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDIwHhcNMjYwNTEzMDAwMDAwWhcN
MzIwOTAyMjM1OTU5WjAuMQswCQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4G
A1UEAxMHUm9vdCBZRTB2MBAGByqGSM49AgEGBSuBBAAiA2IABDwS/6vhrcVqcbBo
+wgdI3fwn9x7DNJJOY/lTOti0vkwuRN87RhEhTH17E7XyFjWsPYhIPt/wzOqxTd2
b+4ZJNy9ID04YywF9U5zasDVyGSNErVNtz8uSGh5izW87j77GaOB6zCB6DAOBgNV
HQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0TAQH/BAUwAwEB
/zAdBgNVHQ4EFgQUo8gmWo6hTNA1Y/ybI8g6rlbzT1YwHwYDVR0jBBgwFoAUfEKW
rt5LSDv6kviejM9ti6lyN5UwMgYIKwYBBQUHAQEEJjAkMCIGCCsGAQUFBzAChhZo
dHRwOi8veDIuaS5sZW5jci5vcmcvMBMGA1UdIAQMMAowCAYGZ4EMAQIBMCcGA1Ud
HwQgMB4wHKAaoBiGFmh0dHA6Ly94Mi5jLmxlbmNyLm9yZy8wCgYIKoZIzj0EAwMD
aQAwZgIxAMU19WCtmxVND8UHBZRoma49Z7jPs64Dma0eTu1OChVbB/2J7GV3nvYK
Ax54uk1G9QIxAO0miLVJu8PLNiXXXkiE/gsK3CTRTF/aeo4bMX42Zw40csRU6AC2
6hSW1/IWaas6dg==
-----END CERTIFICATE-----
 3 s:C=US, O=Internet Security Research Group, CN=ISRG Root X2
   i:C=US, O=Internet Security Research Group, CN=ISRG Root X1
   a:PKEY: EC, (secp384r1); sigalg: sha256WithRSAEncryption
   v:NotBefore: May 13 00:00:00 2026 GMT; NotAfter: Sep  2 23:59:59 2032 GMT
"""

    val X2_CROSS = """
-----BEGIN CERTIFICATE-----
MIIEcDCCAligAwIBAgIQbI8dxyfHEX97r4U6yYD5zTANBgkqhkiG9w0BAQsFADBP
MQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFy
Y2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMTAeFw0yNjA1MTMwMDAwMDBa
Fw0zMjA5MDIyMzU5NTlaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5l
dCBTZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgy
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0H
ttwW+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7
AlF9ItgKbppbd9/w+kHsOdx1ymgHDB/qo4H1MIHyMA4GA1UdDwEB/wQEAwIBBjAd
BgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDwYDVR0TAQH/BAUwAwEB/zAd
BgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwHwYDVR0jBBgwFoAUebRZ5nu2
5eQBc4AIiMgaWPbpm24wMgYIKwYBBQUHAQEEJjAkMCIGCCsGAQUFBzAChhZodHRw
Oi8veDEuaS5sZW5jci5vcmcvMBMGA1UdIAQMMAowCAYGZ4EMAQIBMCcGA1UdHwQg
MB4wHKAaoBiGFmh0dHA6Ly94MS5jLmxlbmNyLm9yZy8wDQYJKoZIhvcNAQELBQAD
ggIBAD2/e9frmMxNpCV03qUHegg+MV2wz9644YoXdqtH8RyWYcBO7xfjjGEXdU1e
/o0OkEFiynUCOSIk/vLLo7ttz6CPAeNlWfC0XNkoGeWgK6jjXvozBaGuGH5n0Ufo
shMeWTuURqNN5G00sSXDTBrpp2+mgvdZQjb8K11TYMA25QA+YHNfbIEL0BniAhKS
2gsnJjSzrdZLI+EZ7SEyqdR2rkjd1KutLDU+n3TFyxjniZVGur4YlhMP3mY/dV95
IruAkkjOZier6hGBdEgZXXvaCz9u9iVEadsIE75pAGL8oHV5vxdARDiotRpul1IN
/UZwzAbrfUFcw1HkAcYD/mlZfnQ2ieCF2MS7j3Vhv7JPDKp45fmykmzYNSrumRW0
upFFKDBOoF7hsOb7oLyHS+Uft6jOUfOrogj8YUx38hKb2K20r42OgsSdDdxdeYWc
MS3Sb6mwJeSZEYxJ2gaXnDSPaKhhrNkYwljyVQyr4Nq+MEJytXNTnHqaAcrNwZlV
pcJL1KBnMrMjP7eanvUwL3FYj3cF17jtboLt7gLoi4+2rWZFvn+w54jmd/FIuhhZ
cEaU/wvU6BUNMtcVquVGHp7itQeDth5j+XL3j4WJ2SABwzUl6OeYdgpIt/ITZa+p
TT0mQ/r5XyA4MEAiabn7XJjvCERlF2dcn2wqJw+CreTkkQ2R
-----END CERTIFICATE-----
---
Server certificate
subject=CN=*.fly.dev
issuer=C=US, O=Let's Encrypt, CN=YE1
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 3701 bytes and written 1643 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 0 (ok)
---
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Session-ID: DF81BE4ECEC7B9536A99E56B4E75D6A2728E9703C2042FEA91BFFA5EF101CCC7
    Session-ID-ctx: 
    Resumption PSK: D91B633C06013CF1C796F5FF80F83ADF35AAA93A9A70B254DF142DF8A6E247342FB5D5B0948C0A9039782EB792C27A02
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 86400 (seconds)
    TLS session ticket:
    0000 - 98 9b 70 18 62 97 3a f1-67 7e 28 4c 38 1e 42 5a   ..p.b.:.g~(L8.BZ
    0010 - 4f 7f 92 44 ab 2a c2 ad-58 64 ed 80 f2 7a ae 31   O..D.*..Xd...z.1

    Start Time: 1796255783
    Timeout   : 7200 (sec)
    Verify return code: 0 (ok)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Session-ID: 53F9392AE2831EA2DC5ED67433E64683DB5E6A000E074C7D1E6C519D467C4F7D
    Session-ID-ctx: 
    Resumption PSK: AF0D1DDCD1B4C113D103510EC2E81ECEA60EFADA47A18B74152B4CC5E2B2B993DC6114D549B29DBC7B44980D418AA5EA
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 86400 (seconds)
    TLS session ticket:
    0000 - 16 b3 8d 06 9b e1 ef 40-13 0b 88 69 30 de a6 52   .......@...i0..R
    0010 - 87 20 c8 ae e3 f3 b5 b9-c2 0a 28 a6 77 1b a5 d9   . ........(.w...

    Start Time: 1796255783
    Timeout   : 7200 (sec)
    Verify return code: 0 (ok)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
"""

    val PLAIN = RelayDialer { host, port, timeoutMs ->
      Socket().apply {
        connect(InetSocketAddress(host, port), timeoutMs)
        soTimeout = timeoutMs
      }
    }
  }
}
