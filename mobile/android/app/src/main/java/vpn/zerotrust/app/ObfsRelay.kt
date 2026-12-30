package vpn.zerotrust.app

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.FutureTask
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** One node's relay, as the control plane publishes it. */
data class RelayEndpoint(
    val host: String,       // a literal address
    val port: Int,          // the same number for UDP and TCP
    val key: String,
    val pin: String = "",   // empty: this node has no HTTPS path
    val name: String = "",  // the name to ask for; may be empty
)

/**
 * The client half of the transport, in this process: a UDP socket on loopback
 * that WireGuard uses as its Endpoint, and behind it the fastest path to the
 * node that works. Sealed UDP first; HTTPS on TCP where UDP does not get
 * through. The desktop side is client/internal/obfs/link.go and the timings
 * are the same.
 *
 * What the caller must do: keep the node's address out of the tunnel's
 * routes, or the relay's own packets are captured by the VPN and sent back to
 * it. See [AllowedIps].
 */
class ObfsRelay(private val ep: RelayEndpoint, private val wgPort: Int) {
    enum class Path { NONE, UDP, HTTPS }

    private val key = ObfsCrypto.parseKey(ep.key)
    private val node = InetSocketAddress(ep.host, ep.port)
    private val sid = ObfsCrypto.rng.nextLong()
    private val sealer = ObfsCrypto.Session(
        key, sid, ObfsCrypto.TO_NODE, javax.crypto.Cipher.ENCRYPT_MODE)

    private val running = AtomicBoolean(false)
    private val ack = Semaphore(0)
    private var down: DatagramSocket? = null
    @Volatile private var up: DatagramSocket? = null
    @Volatile private var stream: Stream? = null
    @Volatile private var peer: SocketAddress? = null
    @Volatile private var hello: Pair<ByteArray, Long>? = null
    @Volatile private var lastIn = System.nanoTime()
    @Volatile private var lastOut = lastIn
    private var manager: Thread? = null

    /** The path in use now. */
    @Volatile var path = Path.NONE
        private set

    /** The loopback port WireGuard must use as its Endpoint. */
    @Volatile var localPort = 0
        private set

    val isRunning: Boolean get() = running.get()

    /** Bind, start carrying traffic, and return the loopback port. */
    @Synchronized
    fun start(): Int {
        check(!running.get()) { "relay already started" }
        val d = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        down = d
        localPort = d.localPort
        running.set(true)
        openUdp()
        daemon("relay-out") { pumpOut(d) }
        manager = daemon("relay-path") { manage() }
        return localPort
    }

    /** Stop. Safe to call more than once, and from any thread. */
    @Synchronized
    fun stop() {
        if (!running.getAndSet(false)) return
        manager?.interrupt()
        down?.close()
        up?.close()
        stream?.close()
        manager?.join(1_000)
        path = Path.NONE
        localPort = 0
    }

    private fun openUdp() {
        up?.close()
        val u = DatagramSocket()
        try { u.receiveBufferSize = 1 shl 21; u.sendBufferSize = 1 shl 21 } catch (_: IOException) {}
        up = u
        if (!running.get()) u.close()
        daemon("relay-in") { pumpIn(u) }
    }

    /** WireGuard's datagrams, out. */
    private fun pumpOut(d: DatagramSocket) {
        val buf = ByteArray(BUF)
        val p = DatagramPacket(buf, ObfsCrypto.HEADROOM, MAX)
        while (running.get()) {
            try {
                p.setData(buf, ObfsCrypto.HEADROOM, MAX)
                d.receive(p)
                peer = p.socketAddress
                send(buf, p.length)
            } catch (e: IOException) {
                // One datagram the network refuses must not end the transport
                // under a live tunnel.
                if (!running.get()) return
            }
        }
    }

    private fun send(buf: ByteArray, n: Int) {
        lastOut = System.nanoTime()
        val s = stream
        if (s != null && path == Path.HTTPS) {
            s.send(ObfsCrypto.DATA, wgPort, buf, ObfsCrypto.HEADROOM, n)
            return
        }
        if (n == 148 && buf[ObfsCrypto.HEADROOM].toInt() == 1) {
            hello = buf.copyOfRange(ObfsCrypto.HEADROOM, ObfsCrypto.HEADROOM + n) to lastOut
        }
        writeUdp(buf, n, ObfsCrypto.DATA, ObfsCrypto.padFor(buf, ObfsCrypto.HEADROOM, n))
    }

    private fun writeUdp(buf: ByteArray, n: Int, type: Int, pad: Int) {
        val len = synchronized(sealer) { sealer.seal(buf, n, type, wgPort, pad) }
        up?.send(DatagramPacket(buf, len, node))
    }

    /** To WireGuard. The payload is at [off] in [buf]. */
    private fun deliver(buf: ByteArray, off: Int, n: Int) {
        lastIn = System.nanoTime()
        val to = peer ?: return
        try { down?.send(DatagramPacket(buf, off, n, to)) } catch (_: IOException) {}
    }

    private fun pumpIn(u: DatagramSocket) {
        val opener = ObfsCrypto.Session(
            key, sid, ObfsCrypto.TO_CLIENT, javax.crypto.Cipher.DECRYPT_MODE)
        val buf = ByteArray(BUF)
        val p = DatagramPacket(buf, buf.size)
        while (!u.isClosed) {
            try {
                p.length = buf.size
                u.receive(p)
            } catch (e: IOException) {
                if (!u.isClosed) Thread.sleep(5)
                continue
            }
            val r = opener.open(buf, p.length)
            if (r < 0) continue         // noise; anyone can send it
            when (r and 0xff) {
                ObfsCrypto.ACK -> { lastIn = System.nanoTime(); ack.release() }
                ObfsCrypto.DATA -> deliver(buf, ObfsCrypto.HEADROOM, r ushr 8)
            }
        }
    }

    /** Ask the node over UDP, with full-size packets, whether it hears us. */
    private fun probe(): Boolean {
        ack.drainPermits()
        val end = System.nanoTime() + PROBE_WAIT * MS
        for (gap in longArrayOf(250, 400, PROBE_WAIT)) {
            val buf = ByteArray(ObfsCrypto.HEADROOM + FULL + ObfsCrypto.TAG + 16)
            ByteBuffer.wrap(buf).putLong(ObfsCrypto.HEADROOM, System.currentTimeMillis() / 1000)
            try {
                writeUdp(buf, 8, ObfsCrypto.PROBE,
                         FULL - 8 + ThreadLocalRandom.current().nextInt(12))
            } catch (_: IOException) {}
            val left = minOf(gap, (end - System.nanoTime()) / MS)
            if (left <= 0) return false
            if (ack.tryAcquire(left, TimeUnit.MILLISECONDS)) return true
        }
        return false
    }

    /** Find a path that works. Both are tried, UDP with a head start. */
    private fun connect(): Boolean {
        val cancelled = AtomicBoolean(false)
        val https = FutureTask<Stream?> {
            if (ep.pin.isEmpty()) return@FutureTask null
            Thread.sleep(HEAD_START)
            if (cancelled.get()) return@FutureTask null
            val c = try { RelayHttps.dial(ep, "d") } catch (e: Exception) { null }
            if (c == null || cancelled.get() || !running.get()) {
                c?.close()
                null
            } else Stream(c)
        }
        daemon("relay-dial") { https.run() }
        try {
            if (probe()) {
                path = Path.UDP
                return true
            }
            val s = https.get() ?: return false
            stream = s
            path = Path.HTTPS
            // WireGuard waits five seconds before it repeats a handshake that
            // was lost while the path was being chosen.
            hello?.let { (msg, at) ->
                if (System.nanoTime() - at < 5_000 * MS)
                    s.send(ObfsCrypto.DATA, wgPort, msg, 0, msg.size)
            }
            hello = null
            return true
        } finally {
            if (path != Path.HTTPS) {
                cancelled.set(true)
                daemon("relay-undial") { https.get()?.close() }
            }
        }
    }

    private fun manage() {
        var retry = 1_000L
        var upgrade = UPGRADE_MIN
        var tryUdp = 0L
        var first = true
        try {
            while (running.get()) when (path) {
                Path.NONE -> {
                    // A phone changes networks, and a socket can stay tied to
                    // the one it was opened on.
                    if (!first) openUdp()
                    first = false
                    if (connect()) {
                        retry = 1_000
                        lastIn = System.nanoTime()
                        tryUdp = lastIn + upgrade * MS
                    } else {
                        Thread.sleep(retry)
                        retry = minOf(retry * 2, 15_000)
                    }
                }
                Path.UDP -> {
                    Thread.sleep(1_000)
                    if (lastOut - lastIn > 0 && System.nanoTime() - lastIn > QUIET * MS && !probe()) {
                        path = Path.NONE
                        upgrade = minOf(upgrade * 2, UPGRADE_MAX)
                    }
                }
                Path.HTTPS -> {
                    val s = stream!!
                    if (s.awaitClosed(maxOf(1, (tryUdp - System.nanoTime()) / MS))) {
                        path = Path.NONE
                    } else if (probe()) {
                        path = Path.UDP
                        // What is still on its way over the old path arrives first.
                        daemon("relay-drain") { Thread.sleep(2_000); s.close() }
                    } else {
                        upgrade = minOf(upgrade * 2, UPGRADE_MAX)
                        tryUdp = System.nanoTime() + upgrade * MS
                    }
                }
            }
        } catch (e: InterruptedException) {
            // stop()
        }
    }

    /**
     * Datagrams over one HTTPS connection. The queue is short and a full one
     * drops, because TCP inside TCP goes wrong when the outer one queues
     * without limit.
     */
    private inner class Stream(private val c: RelayHttps.Upgraded) : Closeable {
        private val out = ArrayBlockingQueue<ByteArray>(512)
        private val closed = java.util.concurrent.CountDownLatch(1)

        init {
            c.socket.soTimeout = 40_000         // the node answers pings
            daemon("relay-https-out") { writeLoop() }
            daemon("relay-https-in") { readLoop() }
        }

        fun send(type: Int, port: Int, buf: ByteArray, off: Int, n: Int) {
            val pad = ObfsCrypto.padFor(buf, off, n)
            val f = ByteArray(FRAME + n + pad)
            f[0] = type.toByte()
            ObfsCrypto.putU16(f, 1, port)
            ObfsCrypto.putU16(f, 3, n)
            ObfsCrypto.putU16(f, 5, pad)
            System.arraycopy(buf, off, f, FRAME, n)
            out.offer(f)
        }

        private fun writeLoop() {
            val buf = ByteArray(16 * 1024 + 2048)
            var pingAt = System.nanoTime() + PING * MS
            try {
                while (closed.count > 0) {
                    var f = out.poll(maxOf(1, (pingAt - System.nanoTime()) / MS),
                                     TimeUnit.MILLISECONDS)
                    if (System.nanoTime() >= pingAt) {
                        send(ObfsCrypto.PROBE, 0, buf, 0, 0)
                        pingAt = System.nanoTime() + PING * MS
                    }
                    var n = 0
                    while (f != null) {
                        if (f.size > buf.size - n) {
                            c.output.write(buf, 0, n); n = 0
                            if (f.size > buf.size) { c.output.write(f); f = out.poll(); continue }
                        }
                        System.arraycopy(f, 0, buf, n, f.size)
                        n += f.size
                        f = if (n + 2048 <= buf.size) out.poll() else null
                    }
                    if (n > 0) { c.output.write(buf, 0, n); c.output.flush() }
                }
            } catch (_: IOException) {
            } finally { close() }
        }

        private fun readLoop() {
            val buf = ByteArray(65535 + 1)
            val h = ByteArray(FRAME)
            try {
                val input = DataInputStream(c.input)
                while (true) {
                    input.readFully(h)
                    val n = ObfsCrypto.u16(h, 3)
                    input.readFully(buf, 0, n)
                    when (h[0].toInt()) {
                        ObfsCrypto.DATA -> deliver(buf, 0, n)
                        ObfsCrypto.PROBE -> send(ObfsCrypto.ACK, 0, buf, 0, 0)
                    }
                    input.readFully(buf, 0, ObfsCrypto.u16(h, 5))
                }
            } catch (_: IOException) {
            } finally { close() }
        }

        /** True if the connection ended within [ms]. */
        fun awaitClosed(ms: Long) = closed.await(ms, TimeUnit.MILLISECONDS)

        override fun close() {
            closed.countDown()
            c.close()
        }
    }

    private companion object {
        const val MS = 1_000_000L
        const val MAX = 65535
        const val BUF = ObfsCrypto.HEADROOM + MAX + 512
        const val FRAME = 7
        const val FULL = 1360 + 32          // the largest datagram either end sends
        const val HEAD_START = 400L
        const val PROBE_WAIT = 1_500L
        const val QUIET = 5_000L
        const val UPGRADE_MIN = 60_000L
        const val UPGRADE_MAX = 30 * 60_000L
        const val PING = 15_000L
    }
}

private fun daemon(name: String, body: () -> Unit): Thread =
    Thread({ try { body() } catch (_: InterruptedException) {} }, name)
        .apply { isDaemon = true; start() }

/**
 * The HTTPS path: a TLS 1.3 connection to a node that answers strangers like
 * any small web server. client/internal/obfs/https.go is the other end.
 *
 * The handshake is this phone's own, the one its other apps make. TLS 1.3
 * needs Android 10; before that the node refuses and only UDP is left.
 */
object RelayHttps {
    class Upgraded(val raw: Socket, val socket: SSLSocket, val input: InputStream) : Closeable {
        val output: OutputStream = socket.outputStream
        override fun close() {
            // The plain socket first: a TLS goodbye blocks on a dead connection.
            try { raw.close() } catch (_: IOException) {}
            try { socket.close() } catch (_: IOException) {}
        }
    }

    /** The certificate is self-signed. Exactly one key is accepted. */
    private class Pinned(private val pin: String) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
            val spki = chain?.firstOrNull()?.publicKey?.encoded
                ?: throw CertificateException("no certificate")
            val got = MessageDigest.getInstance("SHA-256").digest(spki)
            if (!MessageDigest.isEqual(got, Base64.getDecoder().decode(pin)))
                throw CertificateException("this is not the node's certificate")
        }
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) =
            throw CertificateException("not a server")
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    fun token(key: ByteArray, mode: String): String {
        val n = ByteArray(16).also { ObfsCrypto.rng.nextBytes(it) }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            n + ObfsCrypto.hmac(key, "0trust relay v2 https $mode".toByteArray(), n))
    }

    /** Open the path. [mode] is "d" for datagrams, "c" for the control plane. */
    fun dial(ep: RelayEndpoint, mode: String): Upgraded {
        if (ep.pin.isEmpty()) throw IOException("this node has no HTTPS path")
        val raw = Socket()
        try {
            raw.connect(InetSocketAddress(ep.host, ep.port), 8_000)
            raw.tcpNoDelay = true
            raw.soTimeout = 8_000
            val tls = SSLContext.getInstance("TLS")
            tls.init(null, arrayOf(Pinned(ep.pin)), null)
            val name = ep.name.ifEmpty { ep.host }
            val s = tls.socketFactory.createSocket(raw, name, ep.port, true) as SSLSocket
            try {
                s.sslParameters = s.sslParameters.apply {
                    applicationProtocols = arrayOf("h2", "http/1.1")
                }
            } catch (_: Throwable) {
                // Not on this Android version.
            }
            s.startHandshake()
            s.outputStream.write((
                "GET / HTTP/1.1\r\nHost: $name\r\nConnection: Upgrade\r\n" +
                "Upgrade: websocket\r\nCookie: sid=${token(ObfsCrypto.parseKey(ep.key), mode)}\r\n" +
                "X-Mode: $mode\r\n\r\n").toByteArray())
            s.outputStream.flush()
            val input = BufferedInputStream(s.inputStream, 64 * 1024)
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) {
                val b = input.read()
                if (b < 0 || head.length > 8192) throw IOException("no answer to the upgrade")
                head.append(b.toChar())
            }
            if (!head.startsWith("HTTP/1.1 101 ")) throw IOException("the node refused the HTTPS path")
            return Upgraded(raw, s, input)
        } catch (t: Throwable) {
            raw.close()
            throw if (t is IOException) t else IOException(t)
        }
    }
}

/**
 * A way to the control plane through a node, for a network that blocks the
 * control plane itself: a proxy on loopback for one HTTP client. The node
 * connects it to the control plane and nowhere else, and the TLS to the
 * control plane runs inside, so the node cannot read it.
 */
class ControlProxy(private val ep: RelayEndpoint) : Closeable {
    private val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
    val address: InetSocketAddress = InetSocketAddress("127.0.0.1", server.localPort)

    init {
        daemon("control-proxy") {
            while (!server.isClosed) {
                val c = try { server.accept() } catch (e: IOException) { break }
                daemon("control-proxy-conn") { serve(c) }
            }
        }
    }

    private fun serve(c: Socket) {
        try {
            c.soTimeout = 60_000
            val input = c.getInputStream()
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) {
                val b = input.read()
                if (b < 0 || head.length > 8192) return
                head.append(b.toChar())
            }
            if (!head.startsWith("CONNECT ")) return
            RelayHttps.dial(ep, "c").use { up ->
                up.socket.soTimeout = 60_000
                c.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
                daemon("control-proxy-up") {
                    try { copy(input, up.output) } catch (_: IOException) {}
                    up.close()
                }
                copy(up.input, c.getOutputStream())
            }
        } catch (_: IOException) {
        } finally {
            try { c.close() } catch (_: IOException) {}
        }
    }

    private fun copy(from: InputStream, to: OutputStream) {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = from.read(buf)
            if (n < 0) return
            to.write(buf, 0, n)
            to.flush()
        }
    }

    override fun close() = server.close()
}

/**
 * The one relay this process may have running. The config is built where
 * Connect is pressed and torn down in the service, which share no object, so
 * the relay lives here.
 */
object ObfsRelayHolder {
    @Volatile private var relay: ObfsRelay? = null

    val isRunning: Boolean get() = relay?.isRunning == true
    val path: ObfsRelay.Path get() = relay?.path ?: ObfsRelay.Path.NONE

    /** Replace whatever was running, which points at an earlier node. */
    @Synchronized
    fun restart(ep: RelayEndpoint, wgPort: Int): Int {
        stop()
        val r = ObfsRelay(ep, wgPort)
        val p = r.start()
        relay = r
        return p
    }

    @Synchronized
    fun stop() {
        relay?.stop()
        relay = null
    }
}
