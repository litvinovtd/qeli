package com.qeli

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class AndroidWakeCheckTest {
    private val longSleep = AndroidWakeCheck.MIN_SCREEN_OFF_MS
    private val reply = TunnelEchoResult.Reply(25)

    @Test fun shortWakeAndSupersededGenerationNeverSend() = runBlocking {
        val check = AndroidWakeCheck()
        assertEquals(AndroidWakeCheck.Decision.SKIP,
            check.afterWake(longSleep - 1, { true }) { error("unexpected probe") })
        assertEquals(AndroidWakeCheck.Decision.SKIP,
            check.afterWake(longSleep, { false }) { error("unexpected probe") })
    }

    @Test fun aHealthyTunnelNeedsOneProbeAndCanCalibrateItself() = runBlocking {
        val check = AndroidWakeCheck()
        var sends = 0
        assertEquals(AndroidWakeCheck.Decision.ALIVE, check.afterWake(longSleep, { true }) {
            assertEquals(1_500, it)
            sends++
            reply
        })
        assertEquals(1, sends)
        assertEquals(AndroidWakeCheck.Decision.RECOVER, check.afterWake(longSleep, { true }) {
            sends++
            TunnelEchoResult.TimedOut
        })
        assertEquals(3, sends)
    }

    @Test fun aSingleLostResponseDoesNotReconnect() = runBlocking {
        val check = AndroidWakeCheck()
        check.observe(reply)
        var sends = 0
        assertEquals(AndroidWakeCheck.Decision.ALIVE, check.afterWake(longSleep, { true }) {
            if (sends++ == 0) TunnelEchoResult.TimedOut else reply
        })
        assertEquals(2, sends)
    }

    @Test fun unconfirmedGatewayAndUnavailableSocketAreNotTransportFailures() = runBlocking {
        val check = AndroidWakeCheck()
        var sends = 0
        check.observe(TunnelEchoResult.TimedOut)
        assertEquals(AndroidWakeCheck.Decision.INCONCLUSIVE, check.afterWake(longSleep, { true }) {
            sends++
            TunnelEchoResult.TimedOut
        })
        assertEquals(1, sends)
        check.observe(reply)
        assertEquals(AndroidWakeCheck.Decision.INCONCLUSIVE, check.afterWake(longSleep, { true }) {
            if (sends++ == 1) TunnelEchoResult.TimedOut else TunnelEchoResult.Unavailable
        })
        assertEquals(3, sends)
    }

    @Test fun changedPathDuringEitherProbeCannotRecoverAnOldGeneration() = runBlocking {
        for (supersedeAfter in 1..2) {
            val check = AndroidWakeCheck()
            check.observe(reply)
            var sends = 0
            assertEquals(AndroidWakeCheck.Decision.SKIP, check.afterWake(longSleep, { sends < supersedeAfter }) {
                sends++
                TunnelEchoResult.TimedOut
            })
            assertEquals(supersedeAfter, sends)
        }
    }
}
