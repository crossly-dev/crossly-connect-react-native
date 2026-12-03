/*
 * An in-app loopback forwarder between the login WebView and the Crossly connect relay. Identical copies live in
 * the seller app's connect-proxy module and in each Crossly Connect SDK (Android, React Native, Flutter); only the
 * package line differs.
 *
 * Why: the relay is an HTTPS proxy (TLS to it, then CONNECT) with Basic auth, and Android WebView cannot
 * authenticate to an HTTPS proxy: it never calls onReceivedHttpAuthRequest for one and fails the load with
 * net::ERR_PROXY_AUTH_UNSUPPORTED (chromium-dev, "HTTPS proxy auth in Android WebView"). Proxy auth works only for
 * plain-HTTP proxies. So the WebView's proxy override points at this forwarder (`http://127.0.0.1:<port>`), and
 * the forwarder does what the WebView cannot:
 *
 *   WebView --CONNECT host:443--> 127.0.0.1:<random port> --TLS (system trust, hostname verified, pinned)--> relay
 *                                  sends CONNECT host:443 + Proxy-Authorization: Basic base64(crossly:<token>)
 *                                  preemptively, waits for 200, answers the WebView 200, pipes both ways.
 *
 * Loopback auth: every CONNECT must carry `Proxy-Authorization: Basic` with this forwarder's own random per-login
 * credential (SecureRandom; [loopbackUsername] / [loopbackPassword]), else 407 with realm [realm]. The login
 * WebView answers that challenge (onReceivedHttpAuthRequest, host 127.0.0.1 and this realm only: see
 * [answersChallenge]); another app on the phone that finds the port cannot use it. The relay token itself never
 * reaches the WebView.
 *
 * Relay TLS is pinned ([RelayPins]) on top of the system trust store and hostname verification: the verified path
 * from the relay's certificate must pass through one of the pinned CA keys.
 *
 * It never connects anywhere but the relay. Before dialing it refuses (403) any CONNECT whose host is not in the
 * route's `hosts` (exact or a subdomain: the relay's own rule) or whose port is
 * not 443; a plain-HTTP (non-CONNECT) request gets 405. A relay answer other than 200, a TLS failure or an
 * unreachable relay is a 502 and the connection closes. Three 407s in a row (the relay refusing the token) are
 * reported once through `onRelayRejected`.
 *
 * Abuse: any app on the phone can reach loopback, so the port is random, the loopback credential is required, only
 * the route's marketplace hosts are
 * forwarded (and the relay re-checks them, with its own byte and tunnel caps per seller), at most 32 tunnels are
 * open at once (more get 503), and the forwarder lives only as long as the login: close() shuts the listener and
 * every tunnel. A token renewal (updateToken) applies to tunnels opened after it.
 *
 * Pure JVM (java.net + javax.net.ssl) so it unit-tests without Android.
 */
package net.crossly.connect.reactnative

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** How the forwarder reaches the relay: a connected socket, already through TLS for the real relay. */
internal fun interface RelayDialer {
  @Throws(IOException::class)
  fun dial(host: String, port: Int, timeoutMs: Int): Socket
}

/**
 * TLS to the relay with the system trust store, SNI, hostname verification and CA pinning ([RelayPins]). The platform
 * HostnameVerifier is checked explicitly after the handshake as well (endpoint identification is not honored on every
 * Android level).
 */
internal object TlsRelayDialer : RelayDialer {
  override fun dial(host: String, port: Int, timeoutMs: Int): Socket {
    val raw = Socket()
    try {
      raw.connect(InetSocketAddress(host, port), timeoutMs)
      raw.soTimeout = timeoutMs
      raw.tcpNoDelay = true
      val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
      val tls = factory.createSocket(raw, host, port, true) as SSLSocket
      try {
        val params = tls.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        tls.sslParameters = params
      } catch (_: Exception) {
        // Older Android: the explicit verification below still runs.
      }
      tls.startHandshake()
      if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session)) {
        tls.close()
        throw SSLPeerUnverifiedException("The relay's certificate does not match its host.")
      }
      val chain = tls.session.peerCertificates.filterIsInstance<X509Certificate>()
      if (!RelayPins.pathIsPinned(chain, RelayPins::systemAnchors)) {
        tls.close()
        throw SSLPeerUnverifiedException("The relay's certificate does not chain to a pinned CA.")
      }
      return tls
    } catch (e: IOException) {
      closeQuietly(raw)
      throw e
    }
  }
}

/**
 * The CA keys the relay's certificate must chain to: SHA-256 of the SubjectPublicKeyInfo, base64 (the HPKP / OkHttp
 * `sha256/` form). The relay (crossly-connect.fly.dev, Fly-managed certificate) is issued by Let's Encrypt; on
 * 2026-12-02 its chain was *.fly.dev <- YE1 <- ISRG Root YE <- ISRG Root X2 (cross-signed by ISRG Root X1).
 *
 * Rotating: keep at least two independent roots in the set at all times. Before Fly/Let's Encrypt (or a move to
 * another CA or a custom domain) changes the chain, ADD the new root's pin and ship that first; remove an old pin only
 * once no shipped build depends on it alone. Get a pin with:
 *   openssl x509 -in root.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
 * and check the live chain with `openssl s_client -connect <relay>:443 -showcerts`.
 */
internal object RelayPins {
  val SPKI_SHA256: Set<String> = setOf(
    "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=", // ISRG Root X1 (RSA 4096)
    "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=", // ISRG Root X2 (ECDSA P-384)
    "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=", // ISRG Root YE (ECDSA, Let's Encrypt's 2025 hierarchy)
  )

  fun spki(cert: X509Certificate): String =
    LoopbackRelayForwarder.base64(MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded))

  /** The platform's trust anchors (only consulted when the presented chain stops before a pinned key). */
  fun systemAnchors(): List<X509Certificate> = try {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    tmf.trustManagers.filterIsInstance<X509TrustManager>().flatMap { it.acceptedIssuers.asList() }
  } catch (_: Exception) {
    emptyList()
  }

  /**
   * Whether the signature path from the leaf (`chain[0]`) passes through a pinned key. The path is followed by
   * subject/issuer AND signature, using the presented certificates and then [anchors], so a pinned certificate merely
   * appended to the chain (not an issuer on the path) does not count. The platform has already validated the chain.
   */
  fun pathIsPinned(
    chain: List<X509Certificate>,
    anchors: () -> List<X509Certificate>,
    pins: Set<String> = SPKI_SHA256,
  ): Boolean {
    var current = chain.firstOrNull() ?: return false
    if (spki(current) in pins) return true
    val rest = chain.drop(1).toMutableList()
    var trusted: List<X509Certificate>? = null
    repeat(MAX_PATH) {
      val issuer = rest.firstOrNull { issued(current, it) }
        ?: (trusted ?: anchors().also { trusted = it }).firstOrNull { issued(current, it) }
        ?: return false
      if (spki(issuer) in pins) return true
      if (issued(issuer, issuer)) return false // a root that is not pinned
      rest.remove(issuer)
      current = issuer
    }
    return false
  }

  private const val MAX_PATH = 8

  private fun issued(cert: X509Certificate, by: X509Certificate): Boolean =
    cert.issuerX500Principal == by.subjectX500Principal && try {
      cert.verify(by.publicKey)
      true
    } catch (_: Exception) {
      false
    }
}

/** A parsed CONNECT target. */
internal data class ConnectTarget(val host: String, val port: Int)

/** The request line of what the WebView sent. */
internal data class ProxyRequest(val method: String, val target: String)

internal class LoopbackRelayForwarder(
  relayHost: String,
  /** The relay's TLS port. */
  val relayPort: Int,
  hosts: List<String>,
  token: String,
  private val username: String = "crossly",
  private val dialer: RelayDialer = TlsRelayDialer,
  /** Called once (on a forwarder thread) after [REJECTIONS_BEFORE_REPORT] relay 407s in a row. */
  private val onRelayRejected: (() -> Unit)? = null,
  private val maxTunnels: Int = MAX_TUNNELS,
) : Closeable {
  val relayHost: String = relayHost.trim().lowercase(Locale.ROOT)

  /** The marketplace hosts this forwarder tunnels to (each also covers its subdomains). */
  val hosts: List<String> = normalizeHosts(hosts)

  init {
    require(this.relayHost.isNotEmpty() && relayPort in 1..65535) { "The relay address is not usable." }
    require(this.hosts.isNotEmpty()) { "The route has no hosts." }
    require(token.isNotEmpty()) { "The route has no token." }
    require(maxTunnels > 0) { "maxTunnels must be positive." }
  }

  @Volatile private var token: String = token

  @Volatile private var closed = false
  private val server = ServerSocket(0, BACKLOG, LOOPBACK_V4)

  /** The random loopback port the WebView's proxy override points at. */
  val port: Int = server.localPort

  /** The ProxyConfig rule: plain HTTP to the loopback forwarder (the WebView answers its 407, see [answersChallenge]). */
  val proxyRule: String get() = "http://127.0.0.1:$port"

  /** This login's loopback credential: what the WebView answers the forwarder's 407 with. Never logged. */
  val loopbackUsername: String = randomHex(16)
  val loopbackPassword: String = randomHex(32)

  /** The realm of the forwarder's 407: names the port, so a challenge from anything else is never answered. */
  val realm: String get() = "crossly-loopback-$port"

  private val expectedAuthorization: ByteArray =
    base64("$loopbackUsername:$loopbackPassword".toByteArray(Charsets.UTF_8)).toByteArray(Charsets.ISO_8859_1)

  /**
   * Whether an HTTP auth challenge the WebView received (onReceivedHttpAuthRequest's host and realm) is this
   * forwarder's: host 127.0.0.1 (with or without this port) and exactly this realm. Only then may the WebView answer
   * with [loopbackUsername] / [loopbackPassword]; every other challenge is cancelled.
   */
  fun answersChallenge(host: String?, realm: String?): Boolean =
    !closed && realm == this.realm && (host == "127.0.0.1" || host == "127.0.0.1:$port")

  private val pool: ExecutorService = Executors.newCachedThreadPool(threads())
  private val slots = Semaphore(maxTunnels)
  private val live: MutableSet<Socket> = Collections.newSetFromMap(ConcurrentHashMap())
  private val refusals = AtomicInteger(0)

  init {
    try {
      pool.execute { acceptLoop() }
    } catch (e: RejectedExecutionException) {
      closeQuietly(server)
      throw e
    }
  }

  val isClosed: Boolean get() = closed

  /** New tunnels use [next]; open ones keep theirs (the relay checked the token when they opened). */
  fun updateToken(next: String) {
    require(next.isNotEmpty()) { "The route has no token." }
    token = next
    refusals.set(0)
  }

  /** Whether a route goes to the same relay for the same hosts, so a renewal can just swap the token. */
  fun matches(relayHost: String, relayPort: Int, hosts: List<String>): Boolean =
    !closed && this.relayHost == relayHost.trim().lowercase(Locale.ROOT) && this.relayPort == relayPort &&
      this.hosts.toSet() == normalizeHosts(hosts).toSet()

  /** Stop listening and close every tunnel. Idempotent. */
  override fun close() {
    if (closed) return
    closed = true
    closeQuietly(server)
    for (s in live.toList()) closeQuietly(s)
    pool.shutdownNow()
  }

  private fun acceptLoop() {
    while (!closed) {
      val client = try {
        server.accept()
      } catch (_: IOException) {
        break // closed
      }
      if (closed || !client.inetAddress.isLoopbackAddress) {
        closeQuietly(client)
        continue
      }
      if (!slots.tryAcquire()) {
        refuse(client, "503 Service Unavailable")
        continue
      }
      live.add(client)
      try {
        pool.execute {
          try {
            serve(client)
          } catch (_: Exception) {
            // A broken tunnel only closes; nothing to report.
          } finally {
            live.remove(client)
            closeQuietly(client)
            slots.release()
          }
        }
      } catch (_: RejectedExecutionException) {
        live.remove(client)
        closeQuietly(client)
        slots.release()
      }
    }
  }

  private fun serve(client: Socket) {
    client.soTimeout = HEAD_TIMEOUT_MS
    client.tcpNoDelay = true
    val input = client.getInputStream()
    val output = client.getOutputStream()
    val head = readHead(input) ?: return
    val request = parseRequest(head) ?: return reply(output, "400 Bad Request")
    if (!authorized(head, expectedAuthorization)) {
      return reply(output, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"$realm\"\r\n")
    }
    if (request.method != "CONNECT") return reply(output, "405 Method Not Allowed")
    val target = parseConnectTarget(request.target) ?: return reply(output, "400 Bad Request")
    if (target.port != 443 || !hostAllowed(target.host, hosts)) return reply(output, "403 Forbidden")

    val relay = try {
      dialer.dial(relayHost, relayPort, RELAY_TIMEOUT_MS)
    } catch (_: IOException) {
      return reply(output, "502 Bad Gateway")
    }
    live.add(relay)
    try {
      if (closed) return
      relay.soTimeout = RELAY_TIMEOUT_MS
      val relayIn = relay.getInputStream()
      val relayOut = relay.getOutputStream()
      relayOut.write(connectRequest(target, username, token).toByteArray(Charsets.ISO_8859_1))
      relayOut.flush()
      val status = readHead(relayIn)?.let { statusOf(it) }
      if (status != 200) {
        if (status == 407 && refusals.incrementAndGet() == REJECTIONS_BEFORE_REPORT) {
          try {
            onRelayRejected?.invoke()
          } catch (_: Exception) {
            // The listener's problem, never the tunnel's.
          }
        }
        return reply(output, "502 Bad Gateway")
      }
      refusals.set(0)
      output.write(ESTABLISHED)
      output.flush()
      client.soTimeout = 0
      relay.soTimeout = 0
      try {
        pool.execute {
          try {
            pump(input, relayOut)
          } finally {
            closeQuietly(relay)
            closeQuietly(client)
          }
        }
      } catch (_: RejectedExecutionException) {
        return
      }
      pump(relayIn, output)
    } finally {
      live.remove(relay)
      closeQuietly(relay)
    }
  }

  private fun refuse(client: Socket, status: String) {
    try {
      client.soTimeout = HEAD_TIMEOUT_MS
      reply(client.getOutputStream(), status)
    } catch (_: IOException) {
      // Already gone.
    } finally {
      closeQuietly(client)
    }
  }

  companion object {
    const val MAX_TUNNELS = 32
    const val REJECTIONS_BEFORE_REPORT = 3
    internal const val HEAD_TIMEOUT_MS = 10_000
    internal const val RELAY_TIMEOUT_MS = 15_000
    internal const val MAX_HEAD = 16 * 1024
    private const val BACKLOG = 50
    private const val BUFFER = 16 * 1024

    /** 127.0.0.1 exactly (the proxy rule names it), never a resolved name and never ::1. */
    private val LOOPBACK_V4: InetAddress = InetAddress.getByAddress("localhost", byteArrayOf(127, 0, 0, 1))
    private val ESTABLISHED = "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
    private val WILDCARD_PREFIX = Regex("^\\*?\\.")
    private val LABEL = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val PORT = Regex("^[0-9]{1,5}$")
    private val threadIds = AtomicInteger(0)
    private val random = SecureRandom()

    private fun randomHex(bytes: Int): String {
      val b = ByteArray(bytes)
      random.nextBytes(b)
      return b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** The Basic credential of a request head's `Proxy-Authorization`, or null. */
    fun proxyAuthorization(head: String): String? {
      for (line in head.split("\r\n").drop(1)) {
        val colon = line.indexOf(':')
        if (colon <= 0 || !line.substring(0, colon).trim().equals("proxy-authorization", ignoreCase = true)) continue
        val value = line.substring(colon + 1).trim()
        val space = value.indexOf(' ')
        if (space <= 0 || !value.substring(0, space).equals("basic", ignoreCase = true)) return null
        return value.substring(space + 1).trim()
      }
      return null
    }

    /** Constant-time check of the head's Basic credential against the expected base64. */
    fun authorized(head: String, expected: ByteArray): Boolean {
      val given = proxyAuthorization(head) ?: return false
      return MessageDigest.isEqual(given.toByteArray(Charsets.ISO_8859_1), expected)
    }

    private fun threads() = ThreadFactory { r ->
      Thread(r, "crossly-connect-forwarder-${threadIds.incrementAndGet()}").apply { isDaemon = true }
    }

    /** The route's hosts as the relay matches them: lower case, no `*.` / `.` prefix, no blanks or repeats. */
    fun normalizeHosts(hosts: List<String>): List<String> = hosts
      .map { it.trim().lowercase(Locale.ROOT).replace(WILDCARD_PREFIX, "") }
      .filter { it.isNotEmpty() }
      .distinct()

    /** The relay's rule (host_allowed): the host is an allowed host or a subdomain of one. */
    fun hostAllowed(host: String, hosts: List<String>): Boolean {
      val h = host.lowercase(Locale.ROOT)
      return hosts.any { p -> h == p || (h.length > p.length + 1 && h.endsWith(".$p")) }
    }

    /**
     * Read an HTTP head up to (not including) the blank line, one byte at a time so nothing past it is consumed.
     * Null on end of stream, timeout, or a head over [MAX_HEAD].
     */
    fun readHead(input: InputStream): String? {
      val buf = java.io.ByteArrayOutputStream(512)
      var matched = 0 // how much of "\r\n\r\n" the tail matches
      try {
        while (true) {
          val b = input.read()
          if (b < 0) return null
          buf.write(b)
          matched = when {
            b == '\r'.code && (matched == 0 || matched == 2) -> matched + 1
            b == '\n'.code && (matched == 1 || matched == 3) -> matched + 1
            b == '\r'.code -> 1
            else -> 0
          }
          if (matched == 4) {
            val bytes = buf.toByteArray()
            return String(bytes, 0, bytes.size - 4, Charsets.ISO_8859_1)
          }
          if (buf.size() > MAX_HEAD) return null
        }
      } catch (_: IOException) {
        return null
      }
    }

    /** The request line: `METHOD target HTTP/x.y`; null when it is not one. */
    fun parseRequest(head: String): ProxyRequest? {
      val parts = head.substringBefore("\r\n").split(' ')
      if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty() || !parts[2].startsWith("HTTP/")) return null
      return ProxyRequest(parts[0], parts[1])
    }

    /**
     * `host:port` of a CONNECT. Only a DNS name (letters, digits, hyphens, dots; lower-cased) and a decimal port in
     * 1..65535: IP literals, userinfo and anything that could break the line sent to the relay are refused.
     */
    fun parseConnectTarget(target: String): ConnectTarget? {
      val colon = target.lastIndexOf(':')
      if (colon <= 0) return null
      val host = target.substring(0, colon).lowercase(Locale.ROOT).removeSuffix(".")
      val portText = target.substring(colon + 1)
      if (!PORT.matches(portText)) return null
      val port = portText.toInt()
      if (port !in 1..65535 || host.length > 253) return null
      val labels = host.split('.')
      if (labels.size < 2 || labels.any { !LABEL.matches(it) }) return null
      if (labels.last().all { it.isDigit() }) return null // an IPv4 literal: never a marketplace host
      return ConnectTarget(host, port)
    }

    /** The status code of an HTTP response head; null when it is not one. */
    fun statusOf(head: String): Int? {
      val parts = head.substringBefore("\r\n").split(' ')
      if (parts.size < 2 || !parts[0].startsWith("HTTP/")) return null
      return parts[1].toIntOrNull()
    }

    /** What the forwarder sends the relay: the CONNECT with the token as a preemptive Basic proxy credential. */
    fun connectRequest(target: ConnectTarget, username: String, token: String): String {
      val authority = "${target.host}:${target.port}"
      val credential = base64("$username:$token".toByteArray(Charsets.UTF_8))
      return "CONNECT $authority HTTP/1.1\r\nHost: $authority\r\nProxy-Authorization: Basic $credential\r\n\r\n"
    }

    /** Standard base64 with padding (java.util.Base64 needs Android 8; minSdk is lower). */
    fun base64(data: ByteArray): String {
      val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
      val out = StringBuilder((data.size + 2) / 3 * 4)
      var i = 0
      while (i < data.size) {
        val b0 = data[i].toInt() and 0xff
        val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 0xff else 0
        val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 0xff else 0
        out.append(alphabet[b0 shr 2])
        out.append(alphabet[((b0 and 0x03) shl 4) or (b1 shr 4)])
        out.append(if (i + 1 < data.size) alphabet[((b1 and 0x0f) shl 2) or (b2 shr 6)] else '=')
        out.append(if (i + 2 < data.size) alphabet[b2 and 0x3f] else '=')
        i += 3
      }
      return out.toString()
    }

    private fun reply(output: OutputStream, status: String, extra: String = "") {
      output.write(
        "HTTP/1.1 $status\r\n${extra}Content-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1),
      )
      output.flush()
    }

    private fun pump(from: InputStream, to: OutputStream) {
      val buf = ByteArray(BUFFER)
      try {
        while (true) {
          val n = from.read(buf)
          if (n < 0) return
          to.write(buf, 0, n)
          to.flush()
        }
      } catch (_: IOException) {
        // Either side closed: the tunnel is over.
      }
    }
  }
}

private fun closeQuietly(c: Closeable) {
  try {
    c.close()
  } catch (_: IOException) {
    // Already closed.
  }
}
