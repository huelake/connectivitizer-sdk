package com.huelake.connectivitizer

import com.huelake.connectivitizer.internal.Backoff
import com.huelake.connectivitizer.internal.ChunkQueue
import com.huelake.connectivitizer.internal.Json
import com.huelake.connectivitizer.internal.SdkVersion
import com.huelake.connectivitizer.internal.StreamReader
import com.huelake.connectivitizer.internal.asMap
import com.huelake.connectivitizer.internal.map
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Reconnecting (protocol section 8.1), against a scripted control plane: what a device waits after each outcome. */
class ReconnectTest {
    @Test
    fun theBackoffDoublesUpTo5MinutesWaitsHalfToWholeAndTakesALongerDelayOfTheControlPlane() {
        val low = Backoff { 0.0 }
        assertEquals(listOf(500L, 1000, 2000, 4000, 8000, 16_000, 32_000, 64_000, 128_000, 150_000, 150_000), List(11) { low.failed() })
        val high = Backoff { 0.999_999 }
        assertEquals(999L, high.failed())
        // retryAfter in seconds, plus up to 25 %; the back-off doubles as well.
        assertEquals(24_999L, high.failed(20.0))
        assertEquals(4000L, high.value)
        assertEquals(500L, Backoff { 0.0 }.failed(0.1)) // a shorter delay changes nothing
        high.reset()
        assertEquals(1000L, high.value)
        assertEquals(4999L, high.dropped())
        assertEquals(29_999L, high.conflict())
        assertEquals(15_000L, Backoff { 0.0 }.conflict())
        assertEquals(1000L, Backoff { 0.0 }.dropped())
        // A lost connection doubles the back-off too, up to 5 minutes like every other failure.
        val lost = Backoff { 0.0 }
        repeat(10) { lost.dropped() }
        assertEquals(300_000L, lost.value)
        assertEquals(42.0, Backoff.parseRetryAfter("42"))
        assertNotNull(Backoff.parseRetryAfter(ZonedDateTime.now(ZoneOffset.UTC).plusSeconds(30).format(DateTimeFormatter.RFC_1123_DATE_TIME)))
        assertNull(Backoff.parseRetryAfter("soon"))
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

    /** What the scripted control plane does with one attempt. */
    private class Step(
        val login: Pair<Int, String>? = null,
        val refused: String? = null,
        val helloError: String? = null,
        val retryAfter: Int? = null,
        val thenClose: String? = null,
        val minProtocol: Int? = null,
    )

    private class ScriptedPlatform(private val steps: List<Step>, private val testScope: CoroutineScope) : Platform() {
        var attempt = -1
        val logins = CopyOnWriteArrayList<String>()
        val bearers = CopyOnWriteArrayList<String>()
        val hellos = CopyOnWriteArrayList<Map<String, Any?>>()

        override suspend fun fetch(url: String, method: String, headers: Map<String, String>, body: String?, scope: CoroutineScope): ApiAnswer {
            assertTrue(url.endsWith("v1/auth/device-key/token"))
            attempt++
            logins.add(url)
            steps.getOrNull(attempt)?.login?.let { return ApiAnswer(it.first, it.second) }
            return ApiAnswer(200, """{"accessToken":"token-$attempt","endpointId":"dev-1","workspaceId":"ws-1","slug":"bell"}""")
        }

        override suspend fun connectWebSocket(url: String, headers: Map<String, String>, scope: CoroutineScope): StreamWebSocket {
            bearers.add(headers["Authorization"] ?: "")
            val step = steps[attempt]
            step.refused?.let { throw ConnectivitizerException(it, "refused") }
            val toPlatform = ChunkQueue()
            val toDevice = ChunkQueue()
            val device = Side(toDevice, toPlatform)
            val platformEnd = Side(toPlatform, toDevice)
            val connection = StreamWebSocket(platformEnd, StreamReader(platformEnd), ::randomBytes, 1 shl 20, testScope)
            testScope.launch {
                val hello = Json.parse((connection.receive() as WebSocketMessage.Text).text).asMap()!!
                hellos.add(hello.map("d") ?: emptyMap())
                if (step.helloError != null) {
                    val detail = mutableMapOf<String, Any?>("code" to step.helloError, "message" to "no")
                    step.retryAfter?.let { detail["retryAfter"] = it }
                    step.minProtocol?.let { detail["minProtocol"] = it }
                    connection.send(Json.write(mapOf("t" to "error", "re" to hello["id"], "d" to detail)))
                    connection.close(4401, step.helloError)
                    return@launch
                }
                connection.send(Json.write(mapOf("t" to "welcome", "re" to hello["id"], "d" to mapOf("endpointType" to "device", "endpointId" to "dev-1", "workspaceId" to "ws-1"))))
                step.thenClose?.let { connection.close(4401, it) }
            }
            return StreamWebSocket(device, StreamReader(device), ::randomBytes, 1 shl 20, scope)
        }
    }

    private fun agent(platform: Platform, waits: MutableList<Long>, random: Double = 0.0, log: (String) -> Unit = {}) =
        ConnectivitizerAgent.builder("https://api.example").deviceKey("czd_x").name("bell").sharedKey(SharedKey.generate())
            .agentVersion("7.1.0").disableDirect().platform(platform).log { log(it) }
            .also {
                it.random = { random }
                it.sleep = { millis -> waits.add(millis) }
            }.build()

    @Test
    fun aDeviceBacksOffOnEveryAttemptThatIsNotWelcomedAndGivesUpOnlyWhenTheLoginRefusesIt() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val platform = ScriptedPlatform(
            listOf(
                Step(helloError = ErrorCodes.SIGNALING_UNAVAILABLE), // back-off 1 s: waits 0.5 s
                Step(helloError = ErrorCodes.SIGNALING_UNAVAILABLE, retryAfter = 20), // back-off 2 s, but the control plane says 20 s
                Step(refused = ErrorCodes.UNAUTHENTICATED), // the token is not taken: log in again, back-off 4 s
                Step(helloError = ErrorCodes.UNAUTHENTICATED), // the same in reply to hello, back-off 8 s
                Step(thenClose = ErrorCodes.CONFLICT), // welcomed (back-off 1 s again), then taken over: 15 to 30 s
                Step(thenClose = ErrorCodes.SIGNALING_UNAVAILABLE), // dropped after welcome: 1 to 5 s
                Step(login = 401 to """{"error":"UNAUTHENTICATED"}"""), // the login itself refuses the key: over
            ),
            scope,
        )
        val waits = CopyOnWriteArrayList<Long>()
        val lines = CopyOnWriteArrayList<String>()
        val agent = agent(platform, waits) { lines.add(it) }
        val error = assertFailsWith<ConnectivitizerException> { withTimeout(20_000) { agent.run() } }
        assertEquals(ErrorCodes.UNAUTHENTICATED, error.code)
        // The start wait of a device (0 to 1 s) is 0 here, so it is not waited at all.
        assertEquals(listOf(500L, 20_000, 2000, 4000, 15_000, 1000), waits.toList())
        assertEquals(7, platform.logins.size)
        // Every attempt used the token of its own login: the refused one was not offered again.
        assertEquals((0..5).map { "Bearer token-$it" }, platform.bearers.toList())
        assertTrue(lines.any { it.contains("the platform does not accept this device (UNAUTHENTICATED)") }, lines.toString())

        val hello = platform.hellos.first()
        assertEquals("jvm", hello["sdk"])
        assertEquals(SdkVersion.VALUE, hello["sdkVersion"])
        assertEquals(1L, (hello["protocol"] as Number).toLong())
        assertEquals("7.1.0", hello["agentVersion"])
        scope.coroutineContext[Job]!!.cancel()
    }

    @Test
    fun aDeviceWhoseLibraryIsTooOldStopsForGoodAndSaysWhichRevisionIsNeeded() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val platform = ScriptedPlatform(listOf(Step(helloError = ErrorCodes.PROTOCOL_UNSUPPORTED, minProtocol = 2)), scope)
        val waits = CopyOnWriteArrayList<Long>()
        val lines = CopyOnWriteArrayList<String>()
        val error = assertFailsWith<ConnectivitizerException> { withTimeout(20_000) { agent(platform, waits, log = { lines.add(it) }).run() } }
        assertEquals(ErrorCodes.PROTOCOL_UNSUPPORTED, error.code)
        assertEquals(2, error.minProtocol)
        assertEquals(1, platform.logins.size)
        assertTrue(lines.any { it.contains("needs a newer library (protocol revision 2)") }, lines.toString())
        scope.coroutineContext[Job]!!.cancel()
    }

    @Test
    fun aDeviceClosedWithDeviceRevokedStopsReconnecting() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val platform = ScriptedPlatform(listOf(Step(thenClose = ErrorCodes.DEVICE_REVOKED)), scope)
        val waits = CopyOnWriteArrayList<Long>()
        val error = assertFailsWith<ConnectivitizerException> { withTimeout(20_000) { agent(platform, waits, random = 0.5).run() } }
        assertEquals(ErrorCodes.DEVICE_REVOKED, error.code)
        assertEquals(listOf(500L), waits.toList()) // only the start wait of a device
        assertEquals(1, platform.logins.size)
        scope.coroutineContext[Job]!!.cancel()
    }

    @Test
    fun aLoginAnswerWithoutATokenIsAPassingFailure() = runBlocking {
        val scope = CoroutineScope(coroutineContext + SupervisorJob())
        val platform = ScriptedPlatform(listOf(Step(login = 200 to """{"expiresIn":600}"""), Step(login = 401 to """{"error":"DEVICE_REVOKED"}""")), scope)
        val waits = CopyOnWriteArrayList<Long>()
        val error = assertFailsWith<ConnectivitizerException> { withTimeout(20_000) { agent(platform, waits).run() } }
        assertEquals(ErrorCodes.DEVICE_REVOKED, error.code)
        assertEquals(listOf(500L), waits.toList())
        assertEquals(2, platform.logins.size)
        scope.coroutineContext[Job]!!.cancel()
    }
}
