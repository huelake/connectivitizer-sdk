package com.huelake.connectivitizer

import com.huelake.connectivitizer.internal.ChunkQueue
import com.huelake.connectivitizer.internal.ConnectionModes
import com.huelake.connectivitizer.internal.Grants
import com.huelake.connectivitizer.internal.Json
import com.huelake.connectivitizer.internal.Roles
import com.huelake.connectivitizer.internal.StreamReader
import com.huelake.connectivitizer.internal.asMap
import com.huelake.connectivitizer.internal.map
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Key rotation (protocol section 11.6), RATE_LIMITED (sections 8 and 9) and sessions that outlive their signaling
 * connection (section 8), against a scripted control plane. Nothing here reaches a network.
 */
class ContinuityTest {
    private fun now() = System.currentTimeMillis() / 1000

    /** A signing key of the control plane, and grants signed with it. */
    private class SigningKey(val kid: String) {
        private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val jwk: Map<String, Any?> = (pair.public as ECPublicKey).w.let { point ->
            fun fixed(value: java.math.BigInteger) = value.toByteArray().let { bytes -> ByteArray(32 - minOf(bytes.size, 32)) + bytes.takeLast(32).toByteArray() }
            mapOf("kty" to "EC", "crv" to "P-256", "kid" to kid, "use" to "sig", "alg" to "ES256", "x" to url(fixed(point.affineX)), "y" to url(fixed(point.affineY)))
        }

        fun grant(sid: String): String {
            val iat = System.currentTimeMillis() / 1000
            val payload = mapOf(
                "iss" to "cz", "aud" to listOf("cz-agent", "cz-relay"), "jti" to sid, "ws" to "ws-1", "ini" to mapOf("type" to "credential", "id" to "app-1"),
                "dev" to mapOf("type" to "device", "id" to "dev-lamp"), "svc" to listOf("api"), "modes" to listOf("e2e-relay"), "e2e" to "shared-key",
                "relay" to "wss://relay.example/relay/v1/session", "iat" to iat, "exp" to iat + 60, "lease" to 120,
            )
            val input = "${url(Json.write(mapOf("alg" to "ES256", "typ" to "JWT", "kid" to kid)).toByteArray())}.${url(Json.write(payload).toByteArray())}"
            val signature = Signature.getInstance("SHA256withECDSAinP1363Format").apply {
                initSign(pair.private)
                update(input.toByteArray())
            }.sign()
            return "$input.${url(signature)}"
        }

        companion object {
            fun url(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)
        }
    }

    private class Side(private val incoming: ChunkQueue, private val outgoing: ChunkQueue) : ByteStream {
        override suspend fun read() = incoming.read()
        override suspend fun write(data: ByteArray) = outgoing.push(data.copyOf())
        override suspend fun end() = outgoing.end()
        override suspend fun close() {
            outgoing.end()
            incoming.end()
        }
    }

    private fun memoryPair(): Pair<ByteStream, ByteStream> {
        val aToB = ChunkQueue()
        val bToA = ChunkQueue()
        return Side(bToA, aToB) to Side(aToB, bToA)
    }

    /** Serves the keys document, or refuses it with 429. */
    private class KeysPlatform : Platform() {
        @Volatile var document: Any? = mapOf("keys" to emptyList<Any>())
        @Volatile var refuse: Int? = null
        val fetches = AtomicInteger()

        override suspend fun fetch(url: String, method: String, headers: Map<String, String>, body: String?, scope: CoroutineScope): ApiAnswer {
            assertTrue(url.endsWith(".well-known/jwks.json"))
            fetches.incrementAndGet()
            refuse?.let { return ApiAnswer(429, "", mapOf("retry-after" to it.toString())) }
            return ApiAnswer(200, Json.write(document))
        }
    }

    @Test
    fun aWelcomeWithdrawsKeysNamesNewOnesAndFetchedDocumentsReplaceWhatIsCached() = runBlocking {
        val k1 = SigningKey("k1")
        val k2 = SigningKey("k2")
        val k3 = SigningKey("k3")
        val k4 = SigningKey("k4")
        val platform = KeysPlatform()
        var clock = 0L
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val verifier = GrantVerifier(PlatformApi("https://api.example", platform, scope), scope, { clock }) { now() }
        suspend fun valid(token: String) = verifier.validate(token, false).grantOrNull != null
        suspend fun settle() = repeat(5) { kotlinx.coroutines.yield() }

        platform.document = mapOf("keys" to listOf(k1.jwk))
        assertTrue(valid(k1.grant("s1")))
        assertEquals(1, platform.fetches.get())

        // A welcome names a key not known yet: fetched, but not twice within 30 s.
        platform.document = mapOf("keys" to listOf(k1.jwk, k2.jwk))
        clock = 1_000
        verifier.applyWelcome(listOf("k1", "k2"))
        settle()
        assertEquals(1, platform.fetches.get())
        assertFalse(valid(k2.grant("s2")))
        assertEquals(1, platform.fetches.get())
        clock = 31_000
        verifier.applyWelcome(listOf("k1", "k2"))
        settle()
        assertEquals(2, platform.fetches.get())
        assertEquals(listOf("k1", "k2"), verifier.keyIds.sorted())

        // The next welcome no longer names k1: a renewal signed with it is refused, also after the document (which still
        // lists k1) was fetched again.
        verifier.applyWelcome(listOf("k2"))
        assertEquals(ErrorCodes.GRANT_INVALID, verifier.validateKnown(k1.grant("s1"), false).errorOrNull)
        clock = 62_000
        assertFalse(valid(k1.grant("s1")))
        assertEquals(3, platform.fetches.get())
        assertEquals(listOf("k2"), verifier.keyIds)

        // A document without a usable key changes nothing.
        platform.document = mapOf("keys" to listOf(mapOf("kty" to "EC", "crv" to "P-256", "kid" to "broken", "x" to "AAAA", "y" to "AAAA")))
        clock = 93_000
        assertFalse(valid(k3.grant("s3")))
        assertEquals(4, platform.fetches.get())
        assertTrue(valid(k2.grant("s2")))

        // A key published after the welcome is taken; the one the document no longer lists is forgotten.
        platform.document = mapOf("keys" to listOf(k3.jwk))
        clock = 124_000
        assertTrue(valid(k3.grant("s3")))
        assertEquals(5, platform.fetches.get())
        assertFalse(valid(k2.grant("s2")))
        assertEquals(listOf("k3"), verifier.keyIds)

        // 429 on the document: not asked for again before Retry-After, even when 30 s have passed.
        platform.refuse = 120
        clock = 155_000
        assertFalse(valid(k4.grant("s4")))
        assertEquals(6, platform.fetches.get())
        platform.refuse = null
        platform.document = mapOf("keys" to listOf(k3.jwk, k4.jwk))
        clock = 190_000
        assertFalse(valid(k4.grant("s4")))
        assertEquals(6, platform.fetches.get())
        clock = 276_000
        assertTrue(valid(k4.grant("s4")))
        assertEquals(7, platform.fetches.get())
        scope.cancel()
    }

    @Test
    fun aFreshEndpointTakesOnlyTheKeysItsWelcomeNamed() = runBlocking {
        val k1 = SigningKey("k1")
        val k2 = SigningKey("k2")
        val platform = KeysPlatform().apply { document = mapOf("keys" to listOf(k1.jwk, k2.jwk)) }
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val verifier = GrantVerifier(PlatformApi("https://api.example", platform, scope), scope, { 0L }) { now() }
        verifier.applyWelcome(listOf("k2"))
        repeat(5) { kotlinx.coroutines.yield() }
        assertEquals(listOf("k2"), verifier.keyIds)
        scope.cancel()
    }

    /** The control plane's end of one signaling connection: welcomes the endpoint, keeps what it sends, answers or drops it. */
    private class FakeSignal(val connection: StreamWebSocket, welcome: Map<String, Any?>, testScope: CoroutineScope) {
        val received = Channel<Map<String, Any?>>(Channel.UNLIMITED)
        val all = CopyOnWriteArrayList<Map<String, Any?>>()

        init {
            testScope.launch {
                while (true) {
                    val message = connection.receive() ?: break
                    val envelope = Json.parse((message as WebSocketMessage.Text).text).asMap() ?: continue
                    when (envelope["t"]) {
                        "hello" -> connection.send(Json.write(mapOf("t" to "welcome", "re" to envelope["id"], "d" to welcome)))
                        "ping" -> {}
                        else -> {
                            all.add(envelope)
                            received.send(envelope)
                        }
                    }
                }
            }
        }

        suspend fun push(envelope: Map<String, Any?>) = connection.send(Json.write(envelope))

        /** The connection is lost (or closed by the control plane with [reason]). */
        suspend fun drop(reason: String = "") = connection.close(if (reason.isEmpty()) 1001 else 4401, reason)

        fun sent(type: String) = all.filter { it["t"] == type }

        suspend fun next(type: String): Map<String, Any?> = withTimeout(10_000) {
            while (true) {
                val envelope = received.receive()
                if (envelope["t"] == type) return@withTimeout envelope
            }
            @Suppress("UNREACHABLE_CODE")
            error("unreachable")
        }
    }

    /** Logins, the keys document and signaling connections of an application or a device. */
    private class ControlPlane(private val keys: List<SigningKey>, private val grantKeys: List<String>, private val testScope: CoroutineScope, private val endpoint: String = "credential") : Platform() {
        override val supportsUdp = false
        val sockets = Channel<FakeSignal>(Channel.UNLIMITED)
        private val count = AtomicInteger()

        override suspend fun fetch(url: String, method: String, headers: Map<String, String>, body: String?, scope: CoroutineScope): ApiAnswer = when {
            url.endsWith("/token") -> ApiAnswer(200, Json.write(mapOf("accessToken" to "token-${count.get()}", "endpointId" to "id-1", "workspaceId" to "ws-1", "serverTime" to System.currentTimeMillis() / 1000, "slug" to "bell")))
            url.endsWith(".well-known/jwks.json") -> ApiAnswer(200, Json.write(mapOf("keys" to keys.map { it.jwk })))
            else -> ApiAnswer(404, """{"error":"NOT_FOUND"}""")
        }

        override suspend fun connectWebSocket(url: String, headers: Map<String, String>, scope: CoroutineScope): StreamWebSocket {
            count.incrementAndGet()
            val toPlatform = ChunkQueue()
            val toEndpoint = ChunkQueue()
            val endpointSide = Side(toEndpoint, toPlatform)
            val platformSide = Side(toPlatform, toEndpoint)
            val welcome = mapOf("endpointType" to endpoint, "endpointId" to "id-1", "workspaceId" to "ws-1", "serverTime" to System.currentTimeMillis() / 1000, "grantKeys" to grantKeys)
            sockets.send(FakeSignal(StreamWebSocket(platformSide, StreamReader(platformSide), ::randomBytes, 1 shl 20, testScope), welcome, testScope))
            return StreamWebSocket(endpointSide, StreamReader(endpointSide), ::randomBytes, 1 shl 20, scope)
        }

        suspend fun nextSocket(): FakeSignal = withTimeout(10_000) { sockets.receive() }
    }

    /** Waits the SDK asks for, released by the test. */
    private class Waits {
        val asked = CopyOnWriteArrayList<Long>()
        private val pending = CopyOnWriteArrayList<Pair<Long, CompletableDeferred<Unit>>>()

        suspend fun sleep(millis: Long) {
            asked.add(millis)
            val released = CompletableDeferred<Unit>()
            pending.add(millis to released)
            released.await()
        }

        /** Ends the oldest pending wait of [millis] (give or take a second), once the SDK asked for it. */
        suspend fun release(millis: Long) = withTimeout(10_000) {
            while (true) {
                val entry = pending.firstOrNull { Math.abs(it.first - millis) <= 1_000 }
                if (entry != null) {
                    pending.remove(entry)
                    entry.second.complete(Unit)
                    delay(50)
                    return@withTimeout
                }
                delay(10)
            }
        }
    }

    private val sharedKey = SharedKey.generate()

    private fun application(platform: Platform, sleep: suspend (Long) -> Unit) =
        ConnectivitizerClient.builder("https://api.example").apiKey("czk_x").sharedKey(sharedKey).platform(platform)
            .also {
                it.random = { 0.0 }
                it.sleep = sleep
            }.build()

    /** A real session between an initiator and a device over an in-memory path, under a grant signed with [key]. */
    private suspend fun sessionPair(key: SigningKey, sid: String, scope: CoroutineScope, deviceKeys: () -> Map<String, java.security.PublicKey>): Pair<TunnelSession, TunnelSession> {
        val token = key.grant(sid)
        val grant = Grants.validate(token, Grants.parseJwks(mapOf("keys" to listOf(key.jwk))), now(), true).grantOrNull!!
        val (a, b) = memoryPair()
        val keys = listOf(SharedKey.parse(sharedKey, "default"))
        val platform = Platform()
        fun parameters(path: ByteStream, role: String) = SessionParameters(
            platform, scope, path, role, ConnectionModes.E2E_RELAY, "relay-ws", token, grant, "peer", { now() }, keys,
            validateRenewedGrant = if (role == Roles.DEVICE) { renewal -> Grants.validate(renewal, deviceKeys(), now(), false) } else null,
            resolveService = if (role == Roles.DEVICE) { _, _ -> ErrorCodes.SERVICE_NOT_EXPOSED } else null,
        )
        val device = scope.async { TunnelSession.establish(parameters(b, Roles.DEVICE)) }
        val initiator = TunnelSession.establish(parameters(a, Roles.INITIATOR))
        return initiator to device.await()
    }

    @Test
    fun anApplicationKeepsItsSessionWhenTheConnectionDropsReconnectsAndRenewsOverTheNewOne() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope)
        val waits = Waits()
        val client = application(server, waits::sleep)
        val (initiator, device) = sessionPair(k1, "s-1", scope) { Grants.parseJwks(mapOf("keys" to listOf(k1.jwk))) }
        val first = async { server.nextSocket() }
        withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val firstSocket = first.await()
        withContext(client.runtime.dispatcher) { client.adopt(initiator) }
        assertEquals("established", firstSocket.next("session.update").map("d")?.get("state"))
        delay(50)
        assertEquals(1, waits.asked.size)
        assertTrue(Math.abs(waits.asked[0] - 60_000) <= 1_000) // the renewal waits for half the lease

        // The connection drops: the session stays, the client comes back after 1 to 5 s (1 s with this random source).
        firstSocket.drop()
        delay(100)
        assertFalse(initiator.isEnded)
        waits.release(1_000)
        val second = server.nextSocket()
        assertFalse(initiator.isEnded)

        // The renewal goes over the new connection, its grant is verified with the keys the welcome named, and it
        // reaches the device over the session itself.
        val before = device.leaseExpires
        delay(1_100) // so that the renewed grant is issued a second later
        waits.release(60_000)
        val request = second.next("lease.request")
        assertEquals(mapOf("sid" to "s-1"), request["d"])
        second.push(mapOf("t" to "lease.grant", "re" to request["id"], "d" to mapOf("sid" to "s-1", "grant" to k1.grant("s-1"))))
        withTimeout(5_000) { while (device.leaseExpires == before) delay(20) }
        assertTrue(initiator.leaseExpires > before)
        assertEquals(emptyList(), firstSocket.sent("lease.request"))

        // The session ends while the connection is lost: the report goes out over the next connection.
        second.drop()
        delay(100)
        initiator.close()
        delay(100)
        waits.release(1_000)
        val third = server.nextSocket()
        val report = third.next("session.update").map("d")!!
        assertEquals(listOf("s-1", "ended", ErrorCodes.SESSION_CLOSED), listOf(report["sid"], report["state"], report["error"]))
        assertEquals(emptyList(), second.sent("session.update"))
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun aRenewalSignedWithAKeyTheLatestWelcomeLeftOutIsRefused() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val k2 = SigningKey("k2")
        val server = ControlPlane(listOf(k1, k2), listOf("k2"), scope) // the document still lists k1; the welcome names only k2
        val waits = Waits()
        val client = application(server, waits::sleep)
        val (initiator, _) = sessionPair(k1, "s-1", scope) { Grants.parseJwks(mapOf("keys" to listOf(k1.jwk))) }
        withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val socket = server.nextSocket()
        withTimeout(5_000) { while (client.grants.keyIds != listOf("k2")) delay(20) }
        withContext(client.runtime.dispatcher) { client.adopt(initiator) }
        val before = initiator.leaseExpires
        waits.release(60_000)
        val request = socket.next("lease.request")
        socket.push(mapOf("t" to "lease.grant", "re" to request["id"], "d" to mapOf("sid" to "s-1", "grant" to k1.grant("s-1"))))
        delay(300)
        assertEquals(before, initiator.leaseExpires)
        assertFalse(initiator.isEnded) // refused, and tried again with the back-off until the lease runs out
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun rateLimitedOnLeaseRequestIsSentAgainAfterTheDelayNotBefore() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope)
        val asked = CopyOnWriteArrayList<Long>()
        val client = application(server) { millis ->
            asked.add(millis)
            when {
                asked.size == 2 -> delay(millis + 5) // the retry waits for real, so that the delay really passes
                asked.size > 2 -> awaitCancellation()
            }
        }
        val (initiator, _) = sessionPair(k1, "s-1", scope) { Grants.parseJwks(mapOf("keys" to listOf(k1.jwk))) }
        withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val socket = server.nextSocket()
        withContext(client.runtime.dispatcher) { client.adopt(initiator) }
        val request = socket.next("lease.request")
        val refusedAt = System.currentTimeMillis()
        socket.push(mapOf("t" to "error", "re" to request["id"], "d" to mapOf("code" to ErrorCodes.RATE_LIMITED, "message" to "slow down", "retryAfter" to 1)))
        val again = socket.next("lease.request")
        assertTrue(System.currentTimeMillis() - refusedAt >= 1_000)
        assertEquals(1_000L, asked[1]) // retryAfter in seconds; no random part with this random source
        val before = initiator.leaseExpires
        delay(1_000)
        socket.push(mapOf("t" to "lease.grant", "re" to again["id"], "d" to mapOf("sid" to "s-1", "grant" to k1.grant("s-1"))))
        withTimeout(5_000) { while (initiator.leaseExpires == before) delay(20) }
        assertFalse(initiator.isEnded)
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun rateLimitedOnConnectRequestReachesTheApplicationWithTheDelayAndIsNotSentAgainBeforeIt() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val server = ControlPlane(emptyList(), emptyList(), scope)
        val client = application(server) { }
        val connecting = async { runCatching { client.connect("lamp", listOf("api")) } }
        val socket = server.nextSocket()
        val request = socket.next("connect.request")
        socket.push(mapOf("t" to "error", "re" to request["id"], "d" to mapOf("code" to ErrorCodes.RATE_LIMITED, "message" to "slow down", "retryAfter" to 30)))
        val refused = connecting.await().exceptionOrNull() as ConnectivitizerException
        assertEquals(ErrorCodes.RATE_LIMITED to 30.0, refused.code to refused.retryAfter)
        val again = assertFailsWith<ConnectivitizerException> { client.connect("lamp", listOf("api")) }
        assertEquals(ErrorCodes.RATE_LIMITED, again.code)
        assertTrue((again.retryAfter ?: 0.0) in 1.0..30.0)
        delay(100)
        assertEquals(1, socket.sent("connect.request").size)
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun rateLimitedReportsAreHeldBackForTheDelayAndThenSentOnce() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope)
        val waits = Waits()
        val client = application(server, waits::sleep)
        val (initiator, _) = sessionPair(k1, "s-1", scope) { emptyMap() }
        withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val socket = server.nextSocket()
        socket.push(mapOf("t" to "error", "d" to mapOf("code" to ErrorCodes.RATE_LIMITED, "retryAfter" to 0.5)))
        delay(100)
        withContext(client.runtime.dispatcher) { client.adopt(initiator) }
        initiator.close()
        delay(100)
        assertEquals(emptyList(), socket.sent("session.update"))
        delay(600)
        assertEquals(listOf("established", "ended"), socket.sent("session.update").map { it.map("d")?.get("state") })
        delay(100)
        assertEquals(2, socket.sent("session.update").size)
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun rateLimitedNamesTheTypeItHoldsBackAndOtherMessagesGoOn() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope)
        val waits = Waits()
        val client = application(server, waits::sleep)
        val (initiator, _) = sessionPair(k1, "s-1", scope) { emptyMap() }
        val signaling = withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val socket = server.nextSocket()
        socket.push(mapOf("t" to "error", "d" to mapOf("code" to ErrorCodes.RATE_LIMITED, "retryAfter" to 30, "type" to "lease.request")))
        delay(200)
        assertTrue(signaling.heldBackFor("lease.request") > 29_000)
        assertEquals(0L, signaling.heldBackFor("session.update"))
        withContext(client.runtime.dispatcher) { client.adopt(initiator) }
        initiator.close()
        delay(200)
        assertEquals(listOf("established", "ended"), socket.sent("session.update").map { it.map("d")?.get("state") })
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun aRevocationStillEndsAnApplicationsSessionsAtOnce() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope)
        val waits = Waits()
        val client = application(server, waits::sleep)
        val (revoked, _) = sessionPair(k1, "s-1", scope) { emptyMap() }
        val (kept, _) = sessionPair(k1, "s-2", scope) { emptyMap() }
        withContext(client.runtime.dispatcher) { client.ensureSignaling() }
        val socket = server.nextSocket()
        withContext(client.runtime.dispatcher) {
            client.adopt(revoked)
            client.adopt(kept)
        }
        socket.push(mapOf("t" to "revoke", "d" to mapOf("reason" to ErrorCodes.SESSION_REVOKED, "sids" to listOf("s-1"))))
        assertEquals(ErrorCodes.SESSION_REVOKED, withTimeout(5_000) { revoked.completion.await() })
        assertFalse(kept.isEnded)
        // Closed because the credential was revoked: every session ends.
        socket.drop(ErrorCodes.CREDENTIAL_REVOKED)
        assertEquals(ErrorCodes.CREDENTIAL_REVOKED, withTimeout(5_000) { kept.completion.await() })
        client.shutdown()
        scope.cancel()
    }

    @Test
    fun aDeviceKeepsItsSessionsWhenTheConnectionDropsReportsOverTheNewOneAndSharesItsKeys() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val k1 = SigningKey("k1")
        val server = ControlPlane(listOf(k1), listOf("k1"), scope, "device")
        val waits = Waits()
        val agent = ConnectivitizerAgent.builder("https://api.example").deviceKey("czd_x").name("bell").sharedKey(sharedKey).service("api", "127.0.0.1:8080")
            .disableDirect().platform(server).also {
                it.random = { 0.0 }
                it.sleep = waits::sleep
            }.build()
        assertSame(agent.grants, agent.caller.grants)
        val running = scope.async { runCatching { agent.run() } }
        withTimeout(10_000) { agent.waitUntilConnected() }
        val first = server.nextSocket()
        withTimeout(5_000) { while (agent.grants.keyIds != listOf("k1")) delay(20) } // the welcome named a key it did not know: fetched

        val (initiator, device) = sessionPair(k1, "in-1", scope) { emptyMap() }
        withContext(agent.runtime.dispatcher) { agent.adopt(device) }
        assertEquals("established", first.next("session.update").map("d")?.get("state"))
        first.drop()
        delay(200)
        assertFalse(device.isEnded)
        assertEquals(1, agent.openSessions.size)
        initiator.close()
        withTimeout(5_000) { device.completion.await() }
        delay(100)
        waits.release(1_000) // after a connection that had been welcomed: 1 to 5 s
        val second = server.nextSocket()
        val report = second.next("session.update").map("d")!!
        assertEquals(listOf("in-1", "ended"), listOf(report["sid"], report["state"]))

        // A connection closed because the credential was revoked ends the sessions at once.
        val (_, other) = sessionPair(k1, "in-2", scope) { emptyMap() }
        withContext(agent.runtime.dispatcher) { agent.adopt(other) }
        second.drop(ErrorCodes.CREDENTIAL_REVOKED)
        assertEquals(ErrorCodes.CREDENTIAL_REVOKED, withTimeout(5_000) { other.completion.await() })
        agent.stop()
        running.await()
        scope.cancel()
    }

    private class LinkPlatform : Platform() {
        val polls = CopyOnWriteArrayList<Long>()

        override suspend fun fetch(url: String, method: String, headers: Map<String, String>, body: String?, scope: CoroutineScope): ApiAnswer {
            if (url.endsWith("v1/auth/link")) {
                return ApiAnswer(200, """{"userCode":"KQTR-7MPL","deviceCode":"secret","verificationUrl":"https://web/link","verificationUrlComplete":"https://web/link?code=KQTR-7MPL","expiresIn":60,"interval":1}""")
            }
            polls.add(System.currentTimeMillis())
            if (polls.size == 1) return ApiAnswer(429, "", mapOf("retry-after" to "2"))
            return ApiAnswer(200, """{"status":"approved","apiKey":"czk_linked","workspaceId":"ws-1","workspaceName":"Home","credentialId":"c-1","client":"Lamp app"}""")
        }
    }

    @Test
    fun linkingWaitsAsLongAsTheApiSaidAndGoesOn() = runBlocking {
        val platform = LinkPlatform()
        val linked = Link.linkApp("https://api.example", "Lamp app", {}, null, platform)
        assertEquals("czk_linked", linked.apiKey)
        assertEquals(2, platform.polls.size)
        assertTrue(platform.polls[1] - platform.polls[0] >= 1_990)
    }

    @Test
    fun a429WithoutACodeOfItsOwnIsRateLimitedWithTheDelay() = runBlocking {
        val refusing = object : Platform() {
            override suspend fun fetch(url: String, method: String, headers: Map<String, String>, body: String?, scope: CoroutineScope) = ApiAnswer(429, "", mapOf("retry-after" to "7"))
        }
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val refused = assertFailsWith<ConnectivitizerException> { PlatformApi("https://api.example", refusing, scope).credentialToken("czk_x") }
        assertEquals(ErrorCodes.RATE_LIMITED to 7.0, refused.code to refused.retryAfter)
        scope.cancel()
    }
}
