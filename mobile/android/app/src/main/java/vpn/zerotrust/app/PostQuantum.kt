package vpn.zerotrust.app

import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * One ML-KEM-768 exchange with the control plane, for WireGuard's pre-shared
 * key. The desktop side is client/internal/pq, where the reasoning is; the
 * strings here, there and in api/pq.py have to be the same.
 *
 * No android.* here, so tests/emulation/test_obfs.py can run it.
 */
class PskOffer {
    private val secret: MLKEMPrivateKeyParameters

    /** What to send, base64. */
    val publicKey: String

    init {
        val g = MLKEMKeyPairGenerator()
        g.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val pair = g.generateKeyPair()
        secret = pair.private as MLKEMPrivateKeyParameters
        publicKey = Base64.getEncoder()
            .encodeToString((pair.public as MLKEMPublicKeyParameters).encoded)
    }

    /** The pre-shared key for the device with this WireGuard public key. */
    fun psk(answer: String, devicePubkey: String): String {
        val x = MLKEMExtractor(secret)
        val ct = Base64.getDecoder().decode(answer)
        require(ct.size == x.encapsulationLength) { "ML-KEM answer is ${ct.size} bytes" }
        return Base64.getEncoder().encodeToString(
            ObfsCrypto.hkdf(x.extractSecret(ct), null, "0trust device psk v1 $devicePubkey"))
    }

    companion object {
        /** Names a key without revealing it. */
        fun id(psk: String): String = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256")
                .digest("0trust psk id v1 $psk".toByteArray()).copyOf(16))
    }
}
