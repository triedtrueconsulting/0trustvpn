package vpn.zerotrust.app

import android.content.SharedPreferences
import android.os.Build

/**
 * Everything needed to turn stored credentials into a tunnel config.
 *
 * This exists as one class, used by both the UI and the service, because the
 * two paths that need it — the user pressing Connect, and the boot receiver
 * reconnecting with no UI — must agree on the device's identity. When the
 * registration logic lived only in the ViewModel, the service had no way to
 * reach it; and when the keypair was generated inline at each call site, every
 * connect registered a brand new device and burned an account slot until the
 * cap locked the customer out.
 */
class TunnelBootstrap(private val prefs: SharedPreferences) {

    /**
     * This device's WireGuard keypair, generated once and kept.
     *
     * Registration is idempotent on the public key: re-presenting the same key
     * returns the same device and the same mesh IP. The private key never
     * leaves EncryptedSharedPreferences and is never sent to the control plane.
     */
    fun keypair(): Keypair {
        val priv = prefs.getString(KEY_WG_PRIV, null)
        val pub  = prefs.getString(KEY_WG_PUB, null)
        if (!priv.isNullOrEmpty() && !pub.isNullOrEmpty()) return Keypair(priv, pub)

        val fresh = WgConfig.generateKeypair()
        prefs.edit()
            .putString(KEY_WG_PRIV, fresh.privateKey)
            .putString(KEY_WG_PUB, fresh.publicKey)
            .apply()
        return fresh
    }

    fun publicKey(): String = prefs.getString(KEY_WG_PUB, "") ?: ""

    fun token(): String = prefs.getString(KEY_TOKEN, "") ?: ""

    fun apiBase(): String =
        prefs.getString(KEY_API_BASE, null) ?: BuildConfig.DEFAULT_API_BASE

    fun entryRegion(): String = prefs.getString(KEY_ENTRY, null) ?: "zur"

    /** null means single-hop. Never equal to the entry region. */
    fun exitRegion(): String? =
        prefs.getString(KEY_EXIT, null)?.takeIf { it != entryRegion() }

    /**
     * Whether stealth is wanted. On unless the customer turned it off, and
     * sticky.
     *
     * This is the WISH. Whether it is granted depends on the node the
     * control plane routes to — see [register].
     */
    fun obfuscate(): Boolean = prefs.getBoolean(KEY_OBFUSCATE, true)

    fun setObfuscate(on: Boolean) {
        prefs.edit().putBoolean(KEY_OBFUSCATE, on).apply()
    }

    /** HTTPS only and every packet one size. Slower, so off unless asked for. */
    fun maxStealth(): Boolean = obfuscate() && prefs.getBoolean(KEY_MAX_STEALTH, false)

    fun setMaxStealth(on: Boolean) {
        prefs.edit().putBoolean(KEY_MAX_STEALTH, on).apply()
    }

    fun api(token: String = token()): ApiClient = ApiClient(apiBase(), token, relays(), when {
        // With a relay running the tunnel is up, and directly means inside it.
        !obfuscate() || ObfsRelayHolder.isRunning -> ApiClient.Route.DIRECT_FIRST
        maxStealth() -> ApiClient.Route.NODE_ONLY
        else -> ApiClient.Route.NODE_FIRST
    })

    fun deviceName(): String = "android-${Build.MODEL}".take(64)

    /** Register (idempotently) and return the tunnel config, or throw. */
    fun register(): WgConfig {
        val tok = token()
        if (tok.isEmpty()) throw IllegalStateException("no account token stored")
        val keys = keypair()
        val (resp, psk) = api(tok).wgRegister(
            WgRegisterRequest(
                pubkey     = keys.publicKey,
                deviceName = deviceName(),
                region     = entryRegion(),
                exitRegion = exitRegion(),
            ),
            heldPsk(),
        ).getOrThrow()
        keepPsk(psk)
        // The API raises 503 rather than handing back an empty peer list, but a
        // client that indexes [0] on trust panics the one time that changes.
        if (resp.peers.isEmpty()) {
            throw IllegalStateException("No exit node available right now")
        }
        val obfs = startRelayIfWanted(resp)
        if (obfs == null && maxStealth()) {
            throw IllegalStateException("This server cannot do maximum stealth. Try " +
                "another region, or turn maximum stealth off.")
        }
        return WgConfig(
            privateKey   = keys.privateKey,
            interfaceIP  = resp.interfaceIp,
            interfaceIP6 = resp.interfaceIp6,
            dns          = resp.dns,
            peers        = resp.peers,
            multihop     = resp.multihop,
            sameHost     = resp.sameHost,
            obfs         = obfs,
        )
    }

    /**
     * Bring up the local relay when the customer wants stealth and the
     * node they landed on can provide it, and return what the tunnel config
     * needs to know about it. Null means a direct tunnel.
     *
     * Every "no" here is a normal outcome, not an error, and each one leaves
     * the customer with a working direct tunnel — but the UI must then say
     * the traffic is NOT obfuscated, which is why this returns the fact
     * rather than setting a flag from the preference.
     */
    private fun startRelayIfWanted(resp: WgRegisterResponse): WgConfig.ObfsRoute? {
        ObfsRelayHolder.stop()          // never leave a previous one running
        if (!obfuscate()) return null

        val ob = resp.obfuscation ?: return null
        val all = ob.relays()
        val relay = all.firstOrNull() ?: return null
        // The node's address has to stay out of the tunnel's routes, and only
        // v4 is implemented. Refusing gives a direct tunnel; going ahead would
        // give one whose packets loop.
        if (!all.all { AllowedIps.supportsExclusion(it.host) }) return null
        if (maxStealth() && relay.pin.isEmpty()) return null
        val wgPort = ob.target.substringAfterLast(':').toIntOrNull() ?: return null
        val mtu = if (ob.mtu > 0) ob.mtu else resp.mtu
        if (mtu <= 0) return null

        return try {
            val local = ObfsRelayHolder.restart(all, wgPort, maxStealth())
            if (relay.pin.isNotEmpty()) keepRelay(relay)
            WgConfig.ObfsRoute(loopbackPort = local, nodeIps = all.map { it.host }, mtu = mtu)
        } catch (t: Throwable) {
            ObfsRelayHolder.stop()
            null
        }
    }

    /**
     * Relays of the nodes used lately, newest first. If a network blocks the
     * control plane, it can be reached through one of them.
     */
    fun relays(): List<RelayEndpoint> =
        (prefs.getString(KEY_RELAYS, "") ?: "").lines().mapNotNull { line ->
            val f = line.split(' ')
            val port = f.getOrNull(1)?.toIntOrNull()
            if (f.size != 5 || port == null) null
            else RelayEndpoint(f[0], port, f[2], f[3], f[4])
        }

    private fun keepRelay(r: RelayEndpoint) {
        val all = (listOf(r) + relays().filter { it.host != r.host }).take(4)
        prefs.edit().putString(KEY_RELAYS, all.joinToString("\n") {
            "${it.host} ${it.port} ${it.key} ${it.pin} ${it.name}"
        }).apply()
    }

    /**
     * The pre-shared key from an earlier exchange, if recent. A new one
     * costs a wait at the next connect, until the node has heard of it.
     */
    private fun heldPsk(): String {
        val age = System.currentTimeMillis() - prefs.getLong(KEY_PSK_AT, 0)
        return if (age in 0..PSK_MAX_AGE_MS) prefs.getString(KEY_PSK, "") ?: "" else ""
    }

    private fun keepPsk(psk: String) {
        if (psk == prefs.getString(KEY_PSK, "")) return
        prefs.edit().putString(KEY_PSK, psk)
            .putLong(KEY_PSK_AT, System.currentTimeMillis()).apply()
    }

    /** Register and render straight to a wg-quick config string. */
    fun buildConfig(): String = register().toLibraryConfig().toWgQuickString()

    companion object {
        const val KEY_TOKEN        = "account_token"
        const val KEY_AUTO_CONNECT = "auto_connect"
        const val KEY_ENTRY        = "entry_region"
        const val KEY_EXIT         = "exit_region"
        const val KEY_API_BASE     = "api_base"
        const val KEY_WG_PRIV      = "wg_private_key"
        const val KEY_WG_PUB       = "wg_public_key"
        const val KEY_OBFUSCATE    = "obfuscate"
        const val KEY_MAX_STEALTH  = "max_stealth"
        const val KEY_RELAYS       = "relays"
        const val KEY_PSK          = "psk"
        const val KEY_PSK_AT       = "psk_at"
        const val PSK_MAX_AGE_MS   = 7L * 24 * 3600 * 1000
    }
}
