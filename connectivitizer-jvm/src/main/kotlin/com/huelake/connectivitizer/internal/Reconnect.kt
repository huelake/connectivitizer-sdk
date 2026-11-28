package com.huelake.connectivitizer.internal

import com.huelake.connectivitizer.ConnectivitizerException
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlin.math.max
import kotlin.math.min

// When to try again after a connection to the control plane failed or was lost (protocol section 8.1). Every wait is
// random, so that a fleet refused or dropped together does not come back together.

/**
 * The back-off of one endpoint: it starts at 1 s and doubles up to 5 minutes with every attempt that does not
 * reach `welcome` and with every loss of a connection; only `welcome` resets it. Each method returns the milliseconds to wait before the next attempt.
 * [random] gives a number in [0, 1) (timing only; never key material).
 */
internal class Backoff(private val random: () -> Double) {
    /** The back-off at this moment, in milliseconds. */
    var value = START
        private set

    /** `welcome`: back to 1 s. */
    fun reset() {
        value = START
    }

    /**
     * After an attempt that did not reach `welcome`: a random time between half and the whole back-off. When the
     * control plane named a delay (in seconds), that delay plus a random 0 to 25 % of it, if that is longer.
     */
    fun failed(retryAfterSeconds: Double? = null): Long {
        var wait = value / 2.0 + random() * value / 2.0
        if (retryAfterSeconds != null && retryAfterSeconds > 0) wait = max(wait, retryAfterSeconds * 1000 * (1 + 0.25 * random()))
        double()
        return wait.toLong()
    }

    /** After losing a connection that had reached `welcome`: a random 1 to 5 s; the back-off continues from there. */
    fun dropped(): Long {
        double()
        return (START + random() * 4_000).toLong()
    }

    /** Closed with `CONFLICT`, another connection of the same device took over: a random 15 to 30 s. */
    fun conflict(): Long {
        double()
        return (15_000 + random() * 15_000).toLong()
    }

    private fun double() {
        value = min(value * 2, MAX)
    }

    companion object {
        private const val START = 1_000L
        private const val MAX = 300_000L

        /** The wait of a device before its first login, a random 0 to 1 s, so that devices powered on together do not log in in the same instant. */
        fun deviceStartDelay(random: () -> Double): Long = (random() * START).toLong()

        /** The delay the control plane asked for with a refusal, in seconds, if it named one. */
        fun retryAfterOf(error: Throwable): Double? = (error as? ConnectivitizerException)?.retryAfter

        /** Reads a `Retry-After` header: seconds, or an HTTP date. */
        fun parseRetryAfter(value: String?, nowMillis: Long = System.currentTimeMillis()): Double? {
            val text = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            text.toLongOrNull()?.let { return if (it > 0) it.toDouble() else null }
            val at = runCatching { ZonedDateTime.parse(text, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli() }.getOrNull() ?: return null
            return if (at > nowMillis) Math.ceil((at - nowMillis) / 1000.0) else null
        }
    }
}
