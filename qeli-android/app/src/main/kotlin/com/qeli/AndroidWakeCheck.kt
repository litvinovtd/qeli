package com.qeli

internal sealed interface TunnelEchoResult {
    data class Reply(val elapsedMs: Long) : TunnelEchoResult
    data object TimedOut : TunnelEchoResult
    data object Unavailable : TunnelEchoResult
}

/** Per-generation policy; lack of ICMP support is not evidence that the tunnel died. */
internal class AndroidWakeCheck {
    enum class Decision { SKIP, ALIVE, INCONCLUSIVE, RECOVER }

    @Volatile private var gatewayConfirmed = false

    fun observe(result: TunnelEchoResult) {
        if (result is TunnelEchoResult.Reply) gatewayConfirmed = true
    }

    suspend fun afterWake(
        screenOffMs: Long,
        stillCurrent: () -> Boolean,
        probe: suspend (timeoutMs: Int) -> TunnelEchoResult,
    ): Decision {
        if (screenOffMs < MIN_SCREEN_OFF_MS || !stillCurrent()) return Decision.SKIP
        val canRecoverOnSilence = gatewayConfirmed
        repeat(2) {
            val result = probe(PROBE_TIMEOUT_MS)
            if (!stillCurrent()) return Decision.SKIP
            when (result) {
                is TunnelEchoResult.Reply -> {
                    observe(result)
                    return Decision.ALIVE
                }
                TunnelEchoResult.Unavailable -> return Decision.INCONCLUSIVE
                TunnelEchoResult.TimedOut -> if (!canRecoverOnSilence) return Decision.INCONCLUSIVE
            }
        }
        return Decision.RECOVER
    }

    companion object {
        const val MIN_SCREEN_OFF_MS = 30_000L
        const val PROBE_TIMEOUT_MS = 1_500
    }
}
