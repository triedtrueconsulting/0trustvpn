package vpn.zerotrust.app

import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ThreadLocalRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The sealed UDP packet, as client/internal/obfs/packet.go defines it.
 *
 * This is a second implementation of that format, because the app cannot run
 * the Go program: wireguard-android brings the tunnel up in this process, so
 * the relay has to live here too. Two implementations can disagree, and a
 * disagreement is a tunnel that will not come up, so
 * tests/emulation/test_obfs.py compiles this file and pushes packets through
 * the real `0trust-obfs`. That only works while there is no android.* import
 * here, in [ObfsRelay], [AllowedIps] or [PskOffer].
 */
object ObfsCrypto {
    const val KEY_LEN = 32
    const val HDR = 16
    const val INNER = 5
    const val TAG = 16

    /** Room to leave in front of a payload, so it is sealed where it lies. */
    const val HEADROOM = HDR + INNER

    /** What sealing adds to a full-size packet. */
    const val OVERHEAD = HEADROOM + TAG

    const val DATA = 0
    const val PROBE = 1
    const val ACK = 2

    const val TO_NODE = "0trust relay v2 to node"
    const val TO_CLIENT = "0trust relay v2 to client"

    val rng = SecureRandom()

    fun parseKey(b64: String): ByteArray {
        val raw = Base64.getDecoder().decode(b64.trim())
        require(raw.size == KEY_LEN) { "relay key is ${raw.size} bytes, want $KEY_LEN" }
        return raw
    }

    fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            parts.forEach { update(it) }
            doFinal()
        }

    /** HKDF-SHA256 for one 32-byte key. */
    fun hkdf(secret: ByteArray, salt: ByteArray?, info: String): ByteArray =
        hmac(hmac(salt ?: ByteArray(32), secret), info.toByteArray(), byteArrayOf(1))

    /** One direction of one session. Not for use by two threads at once. */
    class Session(key: ByteArray, val sid: Long, direction: String, private val mode: Int) {
        private val hdr = Cipher.getInstance("AES/ECB/NoPadding").apply {
            init(mode, SecretKeySpec(hkdf(key, null, "$direction header"), "AES"))
        }
        private val bodyKey = SecretKeySpec(
            hkdf(key, ByteBuffer.allocate(8).putLong(sid).array(), "$direction body"), "AES")
        private val body = Cipher.getInstance("AES/GCM/NoPadding")
        private val nonce = ByteArray(12)
        private val head = ByteArray(HDR)

        // The counter is the nonce and must never repeat for a session id. It
        // follows the clock, so the node can refuse a recorded packet.
        private var ctr = System.currentTimeMillis() * 1_000_000L

        /** Move the counter up to the clock. */
        fun touch() { ctr = maxOf(ctr, System.currentTimeMillis() * 1_000_000L) }

        // What was opened: the highest counter, and how many packets. The
        // other end counts up by one each time, so the difference is loss.
        @Volatile var top = 0L
            private set
        @Volatile var opened = 0L
            private set

        private fun bodyFor(ctr: Long): Cipher {
            ByteBuffer.wrap(nonce).putLong(4, ctr)
            body.init(mode, bodyKey, GCMParameterSpec(TAG * 8, nonce))
            return body
        }

        /**
         * Seal the [n] bytes at [HEADROOM] in place and return the packet's
         * length. [buf] needs [pad] + [TAG] spare bytes after them.
         */
        fun seal(buf: ByteArray, n: Int, type: Int, port: Int, pad: Int): Int {
            ctr++
            buf[HDR] = type.toByte()
            putU16(buf, HDR + 1, port)
            putU16(buf, HDR + 3, n)
            buf.fill(0, HEADROOM + n, HEADROOM + n + pad)
            val len = bodyFor(ctr).doFinal(buf, HDR, INNER + n + pad, buf, HDR)
            ByteBuffer.wrap(head).putLong(sid).putLong(ctr)
            hdr.doFinal(head, 0, HDR, buf, 0)
            return HDR + len
        }

        /**
         * Open a packet in place. The payload is at [HEADROOM]. Returns its
         * length shifted left by 8, with the type in the low byte, or -1 for
         * anything that is not ours.
         */
        fun open(buf: ByteArray, len: Int): Int {
            if (len < OVERHEAD) return -1
            hdr.doFinal(buf, 0, HDR, head, 0)
            val h = ByteBuffer.wrap(head)
            if (h.getLong() != sid) return -1
            val c = h.getLong()
            val inner = try {
                bodyFor(c).doFinal(buf, HDR, len - HDR, buf, HDR)
            } catch (e: GeneralSecurityException) {
                return -1
            }
            opened += 1
            top = maxOf(top, c)
            val n = u16(buf, HDR + 3)
            return if (INNER + n > inner) -1 else (n shl 8) or buf[HDR].toInt()
        }
    }

    /**
     * Random padding for a payload. WireGuard's handshake messages and its
     * keepalive always have the same length, and a fixed length is a
     * signature. The customer's own traffic is left alone.
     */
    fun padFor(buf: ByteArray, off: Int, n: Int): Int =
        if (n in 1..255 && (n == 32 || buf[off].toInt() != 4))
            24 + ThreadLocalRandom.current().nextInt(400) else 0

    fun u16(b: ByteArray, at: Int): Int =
        ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)

    fun putU16(b: ByteArray, at: Int, v: Int) {
        b[at] = (v ushr 8).toByte()
        b[at + 1] = v.toByte()
    }
}
