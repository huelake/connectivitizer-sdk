package com.huelake.connectivitizer

import com.huelake.connectivitizer.internal.Backoff
import com.huelake.connectivitizer.internal.GrantValidation
import com.huelake.connectivitizer.internal.Grants
import com.huelake.connectivitizer.internal.Json
import com.huelake.connectivitizer.internal.asList
import com.huelake.connectivitizer.internal.asMap
import com.huelake.connectivitizer.internal.long
import com.huelake.connectivitizer.internal.string
import com.huelake.connectivitizer.internal.strings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.security.PublicKey

/** An access token of the control plane, and what it says about the endpoint. */
class TokenResponse(
    val accessToken: String,
    val endpointId: String,
    val workspaceId: String,
    /** The control plane's clock, Unix seconds. */
    val serverTime: Long?,
    /** Device logins: the name the device is addressed by. */
    val slug: String?,
) {
    override fun toString(): String = "TokenResponse(endpointId=$endpointId)" // never the token itself

    internal companion object {
        /** A login's answer. One without a token is a passing failure like any other unusable answer. */
        fun from(data: Map<String, Any?>): TokenResponse {
            val token = data.string("accessToken")?.takeIf { it.isNotEmpty() }
                ?: throw ConnectivitizerException(ErrorCodes.SIGNALING_UNAVAILABLE, "The API answered the login without an access token.")
            return TokenResponse(token, data.string("endpointId") ?: "", data.string("workspaceId") ?: "", data.long("serverTime"), data.string("slug"))
        }
    }
}

/** A device an application may open sessions to. */
data class ReachableDevice(
    val id: String,
    /** What the device calls itself. */
    val name: String,
    /** The name sessions are opened to. */
    val slug: String,
    val alias: String?,
    val online: Boolean,
    /** What the device's software announced; `path.udp-kcp` means it offers peer to peer. */
    val capabilities: List<String>,
    /** The services of the device this application may use. */
    val services: List<String>,
)

/** What the library uses where nothing else is given. */
object ConnectivitizerDefaults {
    /** Base URL of the Connectivitizer API. */
    const val API_URL = "https://api.connectivitizer.com/api/connectivitizer"
}

/** The machine-facing REST calls of the control plane (protocol section 11). */
internal class PlatformApi(apiUrl: String, private val platform: Platform, private val scope: CoroutineScope) {
    val baseUrl: String = apiUrl.trimEnd('/') + "/"

    /** The signaling endpoint that belongs to this API. */
    val signalUrl: String get() = baseUrl.replaceFirst(Regex("^http"), "ws") + "v1/signal"

    suspend fun credentialToken(apiKey: String) = TokenResponse.from(post("v1/auth/credential/token", mapOf("apiKey" to apiKey)))

    suspend fun deviceKeyToken(key: String, name: String, platformName: String?, agentVersion: String?) =
        TokenResponse.from(post("v1/auth/device-key/token", mapOf("key" to key, "name" to name, "platform" to platformName, "agentVersion" to agentVersion)))

    suspend fun startLink(client: String, platformName: String?) = post("v1/auth/link", mapOf("client" to client, "platform" to platformName))

    suspend fun pollLink(deviceCode: String) = post("v1/auth/link/token", mapOf("deviceCode" to deviceCode))

    suspend fun reachableDevices(accessToken: String): List<ReachableDevice> =
        (request("GET", "v1/devices", null, accessToken).asList() ?: emptyList()).mapNotNull { it.asMap() }.map {
            ReachableDevice(it.string("id") ?: "", it.string("name") ?: "", it.string("slug") ?: "", it.string("alias"), it["online"] == true, it.strings("capabilities") ?: emptyList(), it.strings("services") ?: emptyList())
        }

    suspend fun grantKeys(): Map<String, PublicKey> = Grants.parseJwks(request("GET", ".well-known/jwks.json", null, null))

    private suspend fun post(path: String, body: Map<String, Any?>): Map<String, Any?> = request("POST", path, body, null).asMap() ?: emptyMap()

    private suspend fun request(method: String, path: String, body: Map<String, Any?>?, bearer: String?): Any? {
        val headers = LinkedHashMap<String, String>()
        headers["Accept"] = "application/json"
        if (body != null) headers["Content-Type"] = "application/json"
        if (bearer != null) headers["Authorization"] = "Bearer $bearer"
        val answer = try {
            platform.fetch(baseUrl + path, method, headers, body?.let { Json.write(it) }, scope)
        } catch (e: kotlin.coroutines.cancellation.CancellationException) {
            throw e
        } catch (e: Exception) {
            throw ConnectivitizerException(ErrorCodes.SIGNALING_UNAVAILABLE, "The Connectivitizer API at $baseUrl could not be reached.", e)
        }
        val status = answer.status
        val text = answer.text
        val parsed = runCatching { if (text.isEmpty()) null else Json.parse(text) }.getOrNull()
        // Only the API names its refusals. An answer without a code comes from something in between (a proxy while
        // the API restarts, a captive portal) and is a passing failure: devices keep retrying instead of giving up.
        if (status in 200..299) return parsed ?: throw ConnectivitizerException(ErrorCodes.SIGNALING_UNAVAILABLE, "The API returned an empty response.")
        val failure = parsed.asMap() ?: emptyMap()
        val code = failure.string("error") ?: when (status) {
            401 -> ErrorCodes.UNAUTHENTICATED
            429 -> ErrorCodes.RATE_LIMITED
            else -> ErrorCodes.SIGNALING_UNAVAILABLE
        }
        throw ConnectivitizerException(code, failure.string("message") ?: "The API refused the request ($status $code).")
            .withRetryAfter(if (status == 503 || status == 429) Backoff.parseRetryAfter(answer.headers["retry-after"]) else null)
    }
}

/**
 * Verifies grants offline with the control plane's published keys (protocol section 11.6). It fetches them when a key id
 * it does not know appears, at most once in 30 s, and forgets the keys grants are no longer signed with: those the latest
 * document does not list, and those the latest `welcome` does not name. Used on the SDK's thread only.
 */
internal class GrantVerifier(
    private val api: PlatformApi,
    private val scope: CoroutineScope,
    /** Milliseconds, for the 30 s between two fetches (tests replace it). */
    private val clock: () -> Long = System::currentTimeMillis,
    private val nowSeconds: () -> Long,
) {
    private var keys: Map<String, PublicKey> = emptyMap()
    /** Every key id this verifier has seen in a document. */
    private val seen = HashSet<String>()
    /**
     * Key ids a `welcome` left out of its `grantKeys`: not used again, even while a document still lists them, until a
     * later `welcome` names them. A key published only after that `welcome` is not among them.
     */
    private val withdrawn = HashSet<String>()
    /** The `grantKeys` of a `welcome` whose fetch is under way: what that document lists beyond them is withdrawn too. */
    private var welcomeListed: Set<String>? = null
    private var lastRefresh = Long.MIN_VALUE / 2
    /** A `429` on the keys document: not asked for again before then (clock milliseconds). */
    private var notBefore = Long.MIN_VALUE / 2
    private val refreshing = Mutex()

    /** The key ids grants are verified with at this moment. */
    val keyIds: List<String> get() = keys.keys.toList()

    suspend fun validate(token: String, forSessionStart: Boolean): GrantValidation {
        val keyId = Grants.readKeyId(token) ?: return GrantValidation.Invalid(ErrorCodes.GRANT_INVALID)
        if (keyId !in keys) refresh()
        return validateKnown(token, forSessionStart)
    }

    /** Validates with the keys already known, without waiting on the network. */
    fun validateKnown(token: String, forSessionStart: Boolean): GrantValidation = Grants.validate(token, keys, nowSeconds(), forSessionStart)

    /**
     * `grantKeys` of a `welcome`: the keys grants may be signed with now. Every other key known so far is forgotten, so a
     * grant or renewal signed with it is refused; a key id not known yet makes the verifier fetch the keys (in the
     * background, at most once in 30 s). A control plane that does not send the list changes nothing.
     */
    fun applyWelcome(grantKeys: Any?) {
        val listed = (grantKeys as? List<*>)?.filterIsInstance<String>()?.toSet() ?: return
        for (kid in seen + keys.keys) {
            if (kid !in listed) withdrawn.add(kid)
        }
        keys = keys.filterKeys { it in listed }
        withdrawn.removeAll(listed)
        if (listed.any { it !in keys }) {
            welcomeListed = listed
            scope.launch { refresh() }
        }
    }

    private suspend fun refresh() = refreshing.withLock {
        val now = clock()
        if (now - lastRefresh < 30_000 || now < notBefore) {
            welcomeListed = null
            return@withLock
        }
        lastRefresh = now
        try {
            adopt(api.grantKeys())
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // Without keys the grant simply does not validate; the caller reports GRANT_INVALID.
            Backoff.retryAfterOf(e)?.let { notBefore = clock() + (it * 1000).toLong() }
        } finally {
            welcomeListed = null
        }
    }

    /**
     * A fetched document is the list of keys: what it no longer lists is forgotten. A document without a single usable key
     * is a broken answer, not the end of every key, and changes nothing.
     */
    private fun adopt(document: Map<String, PublicKey>) {
        if (document.isEmpty()) return
        val listed = welcomeListed
        val adopted = LinkedHashMap<String, PublicKey>()
        for ((kid, key) in document) {
            // Fetched because of a welcome: the document of that moment, of which the welcome named only some keys.
            if (listed != null && kid !in listed) withdrawn.add(kid)
            seen.add(kid)
            if (kid !in withdrawn) adopted[kid] = key
        }
        keys = adopted
    }
}
