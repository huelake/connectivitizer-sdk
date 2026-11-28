package com.huelake.connectivitizer

import com.huelake.connectivitizer.internal.Backoff
import com.huelake.connectivitizer.internal.Bytes
import com.huelake.connectivitizer.internal.Capabilities
import com.huelake.connectivitizer.internal.ConnectionModes
import com.huelake.connectivitizer.internal.DirectAttempt
import com.huelake.connectivitizer.internal.DirectFailureReasons
import com.huelake.connectivitizer.internal.E2eMethods
import com.huelake.connectivitizer.internal.RelayPath
import com.huelake.connectivitizer.internal.ReportQueue
import com.huelake.connectivitizer.internal.Roles
import com.huelake.connectivitizer.internal.Signaling
import com.huelake.connectivitizer.internal.asList
import com.huelake.connectivitizer.internal.asMap
import com.huelake.connectivitizer.internal.completedWithin
import com.huelake.connectivitizer.internal.libraryHello
import com.huelake.connectivitizer.internal.long
import com.huelake.connectivitizer.internal.map
import com.huelake.connectivitizer.internal.peerReflexiveFor
import com.huelake.connectivitizer.internal.string
import com.huelake.connectivitizer.internal.strings
import com.huelake.connectivitizer.internal.withTimeoutOr
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.future.future
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors

/** The SDK's own thread and scope: all protocol state lives there; sockets read on the IO pool. */
internal class SdkRuntime(name: String) {
    private val executor = Executors.newSingleThreadExecutor { Thread(it, name).apply { isDaemon = true } }
    val dispatcher = executor.asCoroutineDispatcher()
    val scope = CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, _ -> })

    fun shutdown() {
        scope.cancel()
        executor.shutdown()
    }
}

/**
 * What a device hands the calling half it owns: its thread, its connection to the platform, its clock and its log.
 * The calling half then logs in nowhere and closes neither the connection nor the thread.
 */
internal class DeviceAttachment(
    val runtime: SdkRuntime,
    /** The device's signaling connection, once the device is connected. Throws when the device stops. */
    val signaling: suspend () -> Signaling,
    /** The connection the device has at this moment, if any. */
    val current: () -> Signaling?,
    val nowSeconds: () -> Long,
    /** The device's verifier of grants, which knows the keys its `welcome` named. */
    val grants: GrantVerifier,
    /** Called when the opening of a session is over, whether it succeeded or not. */
    val opened: (String) -> Unit,
    val log: (String) -> Unit,
)

/**
 * The calling side: an application that connects to services on devices.
 *
 * ```kotlin
 * val client = ConnectivitizerClient.builder(apiUrl).apiKey("czk_…").sharedKey("czs_…").build()
 * val session = client.connect("living-room-lamp", listOf("api"))
 * val response = session.fetch("api", "/state")
 * println("${response.status} ${response.text()} ${session.info.mode}")
 * client.close()
 * ```
 *
 * From Java the same with [connectBlocking] (or [connectAsync]) and [TunnelSession.fetchBlocking].
 */
class ConnectivitizerClient private constructor(private val options: Builder) : AutoCloseable {
    private val attachment = options.attachment
    internal val runtime = attachment?.runtime ?: SdkRuntime("connectivitizer-client")
    private val scope = runtime.scope
    private val platform = options.platform ?: Platform()
    private val api = PlatformApi(options.apiUrl, platform, scope)
    // A device's calling half verifies with the device's keys: those the device's welcome named.
    internal val grants = attachment?.grants ?: GrantVerifier(api, scope) { nowSeconds() }
    private val keys = options.keys.toList()
    private val answers = HashMap<String, CompletableDeferred<Pair<Boolean, String?>>>()
    private val candidates = HashMap<String, CompletableDeferred<ByteArray>>()
    private val sessions = HashMap<String, TunnelSession>()
    /** The sessions this client asked for, from the moment the platform granted them until they have ended. */
    private val own = HashSet<String>()
    /** The connect requests the platform has not answered yet. */
    private var requesting = 0
    private var signaling: Signaling? = null
    private val connecting = Mutex()
    /** Completes when the next signaling connection is welcomed: wakes renewals that wait to try again. */
    private var welcomed = CompletableDeferred<Unit>()
    /** Running while the connection is lost and sessions (or reports about them) still need it. */
    private var reconnecting: Job? = null
    /** The code of the last failed login, when it was the login itself that failed. */
    private var loginRefusal: String? = null
    /** `session.update` messages, also those waiting for a connection or for the end of a `RATE_LIMITED` wait. */
    private val reports = ReportQueue(scope) { if (attachment != null) attachment.current() else signaling }
    private val stopSignal = CompletableDeferred<Unit>()
    private var clockOffset = 0L
    private var closed = false

    init {
        if (attachment == null && (options.apiKey == null) == (options.tokenProvider == null)) throw ConnectivitizerException(ErrorCodes.INVALID_REQUEST, "An application authenticates with an API key or with a token provider.")
        if (keys.isEmpty()) throw ConnectivitizerException(ErrorCodes.INVALID_REQUEST, "An application needs a shared key: without one there is nothing to encrypt end to end with.")
    }

    /** How an application authenticates when it has no API key: a function that returns a fresh token of the control plane. */
    fun interface TokenProvider {
        suspend fun token(): TokenResponse
    }

    class Builder internal constructor(internal val apiUrl: String) {
        internal var apiKey: String? = null
        internal var tokenProvider: TokenProvider? = null
        internal val keys = ArrayList<SharedKey>()
        internal var disableDirect = false
        internal var stunServers: List<String>? = null
        internal var platform: Platform? = null
        internal var attachment: DeviceAttachment? = null
        /** For tests: the random source of the retry waits (never of keys), and how a wait is waited. */
        internal var random: () -> Double = { kotlin.random.Random.nextDouble() }
        internal var sleep: (suspend (Long) -> Unit)? = null

        /** The application's API key (`czk_…`), created in the web app or handed over by [Link.linkApp]. */
        fun apiKey(value: String) = apply { apiKey = value }

        fun tokenProvider(value: TokenProvider) = apply { tokenProvider = value }

        /** The key the devices hold too (`czs_…`). With several, the one named like the device is used, else the only one, else `default`. */
        @JvmOverloads
        fun sharedKey(text: String, name: String = "default") = apply { keys.add(SharedKey.parse(text, name)) }

        /** Never attempt a peer-to-peer connection; always use the relay. */
        @JvmOverloads
        fun disableDirect(value: Boolean = true) = apply { disableDirect = value }

        /** STUN servers (`host:port`) instead of the ones the platform announces. */
        fun stunServers(value: List<String>) = apply { stunServers = value }

        fun platform(value: Platform) = apply { platform = value }

        fun build() = ConnectivitizerClient(this)
    }

    companion object {
        private const val ANSWER_TIMEOUT = 15_000L
        /** How long a direct path is looked for before the relay is used instead. */
        private const val DIRECT_BUDGET = 3_000L
        /** Login refusals after which an application stops reconnecting (protocol section 8.1). */
        private val FINAL_LOGIN_CODES = setOf(ErrorCodes.UNAUTHENTICATED, ErrorCodes.CREDENTIAL_REVOKED, ErrorCodes.DEVICE_REVOKED)

        @JvmStatic
        fun builder() = Builder(ConnectivitizerDefaults.API_URL)

        @JvmStatic
        fun builder(apiUrl: String) = Builder(apiUrl)
    }

    private fun nowSeconds() = attachment?.nowSeconds?.invoke() ?: (System.currentTimeMillis() / 1000 + clockOffset)

    /** True for a session this client asked for, from the moment the platform granted it until it has ended. */
    internal fun owns(sessionId: String) = sessionId in own

    /** The sessions this client opened that are still running. */
    internal val openSessions: List<ConnectionInfo> get() = sessions.values.map { it.info }

    /** Ends every session this client opened. Runs on the SDK's thread. */
    internal suspend fun endAll(reason: String) {
        for (session in sessions.values.toList()) runCatching { session.end(reason) }
    }

    /** Closes every session this client opened and refuses further ones. Runs on the SDK's thread. */
    internal suspend fun closeSessions() {
        closed = true
        stopSignal.complete(Unit)
        reconnecting?.cancel()
        for (session in sessions.values.toList()) runCatching { session.close() }
        reports.stop()
    }

    /** A device's connection was welcomed: what could not be reported before goes out now. Runs on the SDK's thread. */
    internal fun connectionEstablished() = reports.flush()

    /**
     * Opens a session to [device] (its name or id) for the named services. Throws [ConnectivitizerException];
     * there is no silent fallback to a weaker mode.
     *
     * `RATE_LIMITED` is never final: the exception's `retryAfter` says in how many seconds to ask again. Until then a
     * new request is refused the same way without being sent.
     *
     * A session belongs to this client, not to its connection to the platform: when that connection is lost the
     * session keeps running, and the client reconnects and renews the session's lease over the new connection.
     */
    suspend fun connect(device: String, services: List<String>): TunnelSession = withContext(runtime.dispatcher) { connectOnSdk(device, services) }

    fun connectBlocking(device: String, services: List<String>): TunnelSession = runBlocking { connect(device, services) }

    fun connectAsync(device: String, services: List<String>): CompletableFuture<TunnelSession> = scope.future { connectOnSdk(device, services) }

    /** The devices this application may reach: names, whether they are online, and the services it may use. */
    suspend fun listDevices(): List<ReachableDevice> = withContext(runtime.dispatcher) { api.reachableDevices(token().accessToken) }

    fun listDevicesBlocking(): List<ReachableDevice> = runBlocking { listDevices() }

    /** Ends every session and the connection to the platform. */
    suspend fun shutdown() {
        withContext(runtime.dispatcher) {
            if (closed) return@withContext
            closeSessions()
            // Give the end-of-session reports a moment to leave before the channel closes.
            delay(50)
            signaling?.close()
        }
        // The thread and the connection of a device stay the device's.
        if (attachment == null) runtime.shutdown()
    }

    override fun close() = runBlocking { shutdown() }

    /** Opens a session on the SDK's thread. A device calls it on its own thread, which this client then shares. */
    internal suspend fun connectOnSdk(device: String, services: List<String>): TunnelSession {
        if (closed) throw ConnectivitizerException(ErrorCodes.SESSION_CLOSED, "The client is closed.")
        val sharedKey = selectSharedKey(device) ?: throw ConnectivitizerException(ErrorCodes.E2E_NO_COMMON_METHOD, "No shared key is configured for '$device' (name one after the device, or 'default').")
        val signaling = ensureSignaling()
        requesting++
        val (sessionId, grantToken, peer) = try {
            val reply = signaling.request("connect.request", mapOf("device" to device, "services" to services, "e2e" to listOf(E2eMethods.SHARED_KEY)), ANSWER_TIMEOUT)
            val granted = reply.map("d") ?: emptyMap()
            val sid = granted.string("sid")
            val token = granted.string("grant")
            val described = granted.map("peer")
            if (reply["t"] != "connect.grant" || sid == null || token == null || described == null) throw ConnectivitizerException(ErrorCodes.INVALID_REQUEST, "The control plane sent an unexpected answer.")
            own.add(sid)
            Triple(sid, token, described)
        } finally {
            // On a device's connection, candidates of sessions opened to it pass by as well. Those kept while the
            // session id of this request was unknown are dropped.
            if (--requesting == 0 && attachment != null) candidates.keys.filter { it !in own }.forEach { candidates.remove(it) }
        }

        var attempt: DirectAttempt? = null
        try {
            val (accept, error) = try {
                withTimeoutOr(ANSWER_TIMEOUT, { ConnectivitizerException(ErrorCodes.SIGNALING_TIMEOUT, "The device did not answer the connection request in time.") }) { waiter(answers, sessionId).await() }
            } finally {
                answers.remove(sessionId)
            }
            if (!accept) {
                val code = error ?: ErrorCodes.DEVICE_REJECTED
                throw ConnectivitizerException(code, "The device refused the connection ($code).")
            }
            val validation = grants.validate(grantToken, true)
            val grant = validation.grantOrNull
            if (grant == null || grant.jti != sessionId) throw ConnectivitizerException(validation.errorOrNull ?: ErrorCodes.GRANT_INVALID, "The session grant could not be verified.")
            if (ConnectionModes.COMPATIBILITY in grant.modes) throw ConnectivitizerException(ErrorCodes.NO_PERMITTED_MODE, "The session grant offers a mode this endpoint does not take part in.")
            // The grant names the end-to-end layer; this endpoint must be able to run exactly that one.
            if (grant.e2eMethod != E2eMethods.SHARED_KEY) throw ConnectivitizerException(ErrorCodes.E2E_NO_COMMON_METHOD, "The session was granted with the end-to-end layer '${grant.e2eMethod}', which this application is not set up for.")
            val peerLabel = peer.string("name") ?: device

            fun parameters(path: ByteStream, mode: String, transport: String, relay: RelayPath? = null, directFailure: String? = null, peerAddress: String? = null, local: String? = null, remote: String? = null) =
                SessionParameters(platform, scope, path, Roles.INITIATOR, mode, transport, grantToken, grant, peerLabel, { nowSeconds() }, listOf(sharedKey), directFailure, peerAddress, local, remote, relay)

            val relayPermitted = ConnectionModes.E2E_RELAY in grant.modes && grant.relay != null
            val canDirect = !options.disableDirect && platform.supportsUdp
            val peerSupportsDirect = Capabilities.PATH_UDP_KCP in (peer.strings("caps") ?: emptyList())
            val directPermitted = ConnectionModes.DIRECT in grant.modes && canDirect && peerSupportsDirect
            var directFailure: String? = when {
                directPermitted -> null
                !canDirect || !peerSupportsDirect -> DirectFailureReasons.PEER_NO_DIRECT_SUPPORT
                else -> DirectFailureReasons.POLICY_RELAY_ONLY
            }

            var session: TunnelSession? = null
            if (directPermitted) {
                val stun = options.stunServers ?: signaling.welcome.strings("stunServers") ?: emptyList()
                val directLog = attachment?.let { device -> { line: String -> device.log("session $sessionId: direct: $line") } }
                val current = DirectAttempt(platform, Roles.INITIATOR, sessionId, grantToken, stun, peerReflexiveFor(grant.e2eMethod), scope, directLog)
                attempt = current
                scope.launch { runCatching { current.setRemoteCandidates(waiter(candidates, sessionId).await()) } }
                val blob = current.gather()
                signaling.send("path.candidates", mapOf("sid" to sessionId, "blob" to Bytes.base64(blob)))
                val path = current.open(DIRECT_BUDGET)
                if (path == null) {
                    directFailure = current.failureReason()
                    if (relayPermitted) signaling.send("path.fallback", mapOf("sid" to sessionId, "reason" to directFailure))
                } else {
                    // A path exists. From here on a failure is a failure of the session - falling back to the relay
                    // would not make the peer more trustworthy.
                    session = TunnelSession.establish(parameters(path.stream, ConnectionModes.DIRECT, "udp-kcp", peerAddress = path.peerAddress, local = current.localCandidatesHash, remote = current.remoteCandidatesHash))
                }
            }
            if (session == null) {
                // Nothing else is allowed for this session: say so instead of using a path that was not asked for.
                if (!relayPermitted) throw ConnectivitizerException(ErrorCodes.DIRECT_UNAVAILABLE, "A direct connection could not be established ($directFailure) and relaying is not permitted for this session.")
                val relay = RelayPath.connect(platform, grant.relay!!, grantToken, Roles.INITIATOR, scope)
                session = TunnelSession.establish(parameters(relay, ConnectionModes.E2E_RELAY, "relay-ws", relay = relay, directFailure = directFailure))
            }
            attachment?.log?.invoke("session $sessionId opened to $peerLabel (${session.info.mode}, ${session.info.trust}${session.info.peerAddress?.let { ", peer at $it" } ?: ""})")
            adopt(session)
            return session
        } catch (e: Throwable) {
            own.remove(sessionId)
            report(mapOf("sid" to sessionId, "state" to "failed", "error" to codeOf(e)))
            throw e
        } finally {
            candidates.remove(sessionId)?.cancel()
            attempt?.close()
            attachment?.opened?.invoke(sessionId)
        }
    }

    /**
     * Takes an established session into this client's care: reports it, renews its lease while it runs - over whatever
     * connection to the platform the client has then - and reports its end. Runs on the SDK's thread.
     */
    internal fun adopt(session: TunnelSession) {
        val info = session.info
        sessions[info.sessionId] = session
        own.add(info.sessionId)
        report(mapOf("sid" to info.sessionId, "state" to "established", "mode" to info.mode, "trust" to info.trust, "directFailureReason" to info.directFailureReason, "transport" to info.transport))
        scope.launch { watch(session) }
        scope.launch { renewLeases(session) }
    }

    private fun selectSharedKey(device: String): SharedKey? =
        keys.firstOrNull { it.name.equals(device, ignoreCase = true) } ?: keys.singleOrNull() ?: keys.firstOrNull { it.name.equals("default", ignoreCase = true) }

    private fun <T> waiter(table: HashMap<String, CompletableDeferred<T>>, sessionId: String): CompletableDeferred<T> = table.getOrPut(sessionId) { CompletableDeferred() }

    private suspend fun token(): TokenResponse = options.apiKey?.let { api.credentialToken(it) } ?: options.tokenProvider!!.token()

    /** The connection to the platform: the open one, or a new one. Runs on the SDK's thread. */
    internal suspend fun ensureSignaling(): Signaling {
        if (attachment != null) return attachment.signaling()
        return connecting.withLock { signaling?.takeIf { it.isOpen } ?: openSignaling() }
    }

    private suspend fun openSignaling(): Signaling {
        loginRefusal = null
        val token = try {
            token()
        } catch (e: Exception) {
            if (e !is kotlinx.coroutines.CancellationException) loginRefusal = codeOf(e, "")
            throw e
        }
        token.serverTime?.let { clockOffset = it - System.currentTimeMillis() / 1000 }
        val caps = arrayListOf(Capabilities.MUX_YAMUX, Capabilities.PATH_RELAY_WS, Capabilities.E2E_SHARED_KEY)
        if (!options.disableDirect && platform.supportsUdp) caps.add(Capabilities.PATH_UDP_KCP)
        val opened = Signaling.connect(platform, api.signalUrl, token.accessToken, mapOf("caps" to caps, "platform" to platform.description) + libraryHello(), scope)
        opened.welcome.long("serverTime")?.let { clockOffset = it - System.currentTimeMillis() / 1000 }
        if (closed) {
            opened.close()
            throw ConnectivitizerException(ErrorCodes.SESSION_CLOSED, "The client is closed.")
        }
        grants.applyWelcome(opened.welcome["grantKeys"])
        opened.onMessage = ::onSignal
        signaling = opened
        scope.launch { connectionLost(opened, opened.closed.await()) }
        welcomed.complete(Unit)
        welcomed = CompletableDeferred()
        reports.flush()
        return opened
    }

    /**
     * The application's connection to the platform is over. Its sessions are not: they run on until their leases run out,
     * they are closed or revoked. While any of them (or a report about one) needs the platform, the client reconnects as
     * protocol section 8.1 says - first after a random 1 to 5 s, then with the back-off.
     */
    private fun connectionLost(lost: Signaling, reason: String) {
        if (closed || signaling !== lost) return
        if (reason == ErrorCodes.CREDENTIAL_REVOKED) {
            // Revocation ends the sessions at once; whether the application may still log in, the next login says.
            scope.launch { endAll(reason) }
        }
        if (reconnecting?.isActive == true || !needsConnection()) return
        reconnecting = scope.launch { reconnect() }
    }

    private fun needsConnection() = !closed && (sessions.isNotEmpty() || reports.pending > 0)

    private suspend fun reconnect() {
        val backoff = Backoff(options.random)
        var wait = backoff.dropped()
        while (true) {
            if (pause(stopSignal, wait, null) || !needsConnection()) return
            try {
                ensureSignaling()
                return
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val refusal = loginRefusal
                if (refusal != null && refusal in FINAL_LOGIN_CODES) {
                    // The login itself refused: retrying cannot help. Revocation ends the sessions; otherwise they run
                    // on until their leases run out.
                    if (refusal != ErrorCodes.UNAUTHENTICATED) endAll(refusal)
                    return
                }
                wait = backoff.failed(Backoff.retryAfterOf(e))
            }
        }
    }

    /** Waits [millis], or until [ended] completes first: then true. [wakeUp] ends the wait early too. */
    private suspend fun pause(ended: kotlinx.coroutines.Deferred<*>, millis: Long, wakeUp: kotlinx.coroutines.Deferred<Unit>?): Boolean {
        val sleep = options.sleep
        val sleeping = scope.async { if (sleep != null) sleep(millis) else delay(millis) }
        try {
            kotlinx.coroutines.selects.select<Unit> {
                sleeping.onAwait { }
                ended.onAwait { }
                wakeUp?.onAwait { }
            }
        } finally {
            sleeping.cancel()
        }
        return ended.isCompleted
    }

    /** Takes a message from the signaling connection. A device passes on what concerns the sessions it opened. */
    internal fun onSignal(message: Map<String, Any?>) {
        val data = message.map("d") ?: emptyMap()
        val sessionId = data.string("sid")
        when (message["t"]) {
            "connect.answer" -> if (sessionId != null) waiter(answers, sessionId).complete((data["accept"] == true) to data.string("error"))
            // On a device's connection, only the candidates of a session this client opened, or of one it is asking for, are kept.
            "path.candidates" -> if (sessionId != null && (attachment == null || sessionId in own || requesting > 0)) data.string("blob")?.let { blob -> runCatching { Bytes.base64Decode(blob) }.getOrNull()?.let { waiter(candidates, sessionId).complete(it) } }
            "revoke" -> {
                val sids = data["sids"].asList()
                val reason = data.string("reason") ?: ErrorCodes.SESSION_REVOKED
                for (session in sessions.values.toList()) if (sids == null || session.info.sessionId in sids) scope.launch { session.end(reason) }
            }
        }
    }

    /** Tells the control plane when and why the session ended, with this endpoint's own traffic count. */
    private suspend fun watch(session: TunnelSession) {
        val reason = session.completion.await()
        sessions.remove(session.info.sessionId)
        own.remove(session.info.sessionId)
        attachment?.log?.invoke("session ${session.info.sessionId} ended ($reason)")
        report(mapOf("sid" to session.info.sessionId, "state" to "ended", "error" to reason, "bytesSent" to session.bytesSent, "bytesReceived" to session.bytesReceived))
    }

    /**
     * Keeps a running session authorised by fetching a new grant well before the lease ends. While the control plane
     * cannot be reached it tries again with the back-off of protocol section 8.1 (each attempt may log in anew), not
     * every second.
     */
    private suspend fun renewLeases(session: TunnelSession) {
        val backoff = Backoff(options.random)
        var retryIn: Long? = null
        while (!session.isEnded && !closed) {
            val remaining = session.leaseExpires - nowSeconds()
            val wait = retryIn ?: (maxOf(remaining / 2, 1) * 1000)
            // A renewal that failed tries again as soon as a new connection is welcomed (an application's own
            // connection; a device's calling half waits for the device's connection anyway).
            val wakeUp = if (retryIn != null && attachment == null) welcomed else null
            if (pause(session.completion, wait, wakeUp) || closed) return
            try {
                val reply = ensureSignaling().request("lease.request", mapOf("sid" to session.info.sessionId), ANSWER_TIMEOUT)
                val token = reply.map("d")?.string("grant")
                val renewed = if (reply["t"] == "lease.grant" && token != null) grants.validateKnown(token, false).grantOrNull ?: grants.validate(token, false).grantOrNull else null
                if (renewed == null || token == null) throw ConnectivitizerException(ErrorCodes.GRANT_INVALID, "The renewed grant could not be verified.")
                session.renewLease(token, renewed)
                backoff.reset()
                retryIn = null
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val code = codeOf(e, "")
                val gone = setOf(ErrorCodes.CREDENTIAL_REVOKED, ErrorCodes.DEVICE_REVOKED, ErrorCodes.FORBIDDEN, ErrorCodes.SERVICE_DISABLED, ErrorCodes.SERVICE_NOT_EXPOSED, ErrorCodes.SESSION_CLOSED, ErrorCodes.NOT_FOUND)
                if (code in gone) {
                    // Authorisation is gone: end the session now instead of letting it run to the end of its lease.
                    session.end(if (code == ErrorCodes.NOT_FOUND || code == ErrorCodes.SESSION_CLOSED) ErrorCodes.SESSION_REVOKED else code)
                    return
                }
                // Control plane unreachable, the connection lost, or RATE_LIMITED: keep trying - never before the delay the
                // control plane named - until the lease runs out by itself.
                retryIn = backoff.failed(Backoff.retryAfterOf(e))
            }
        }
    }

    /** Reports to the control plane; what cannot be sent now waits for the next connection (see [ReportQueue]). */
    private fun report(update: Map<String, Any?>) {
        reports.add(update)
        val lost = signaling
        if (reports.pending > 0 && attachment == null && lost != null && !lost.isOpen) {
            // Lost while nothing else needed the connection: a report about a session is reason enough to come back.
            connectionLost(lost, ErrorCodes.SIGNALING_UNAVAILABLE)
        }
    }
}

/** A response read completely, as [TunnelSession.fetchBlocking] returns it. */
class BlockingResponse(val status: Int, val headers: Map<String, String>, val body: ByteArray) {
    val ok: Boolean get() = status in 200..299
    fun text(): String = String(body, Charsets.UTF_8)
}
