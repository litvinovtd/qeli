package com.qeli

import android.content.ComponentName
import android.content.Intent
import org.junit.Assert.*
import org.junit.Test

class VpnEntryPointsTest {
    private val connect = VpnShortcutAction.CONNECT
    private val disconnect = VpnShortcutAction.DISCONNECT

    @Test fun widgetAndTileKeepTheDirectionShownAtRenderTime() {
        val staleConnect = VpnShortcutAction.forStatus(VpnServiceImpl.STATUS_DISCONNECTED)
        val staleDisconnect = VpnShortcutAction.forStatus(VpnServiceImpl.STATUS_CONNECTED)
        assertSame(connect, staleConnect)
        assertSame(disconnect, staleDisconnect)
        assertFalse(staleConnect!!.appliesTo(VpnServiceImpl.STATUS_CONNECTED))
        assertFalse(staleDisconnect!!.appliesTo(VpnServiceImpl.STATUS_DISCONNECTED))
        assertFalse(staleDisconnect.appliesTo(VpnServiceImpl.STATUS_ERROR))
    }

    @Test fun connectingAndTrustedWifiPauseCanBeCancelledButStoppingCannot() {
        for (status in listOf(VpnServiceImpl.STATUS_CONNECTING, VpnServiceImpl.STATUS_WAITING_TRUSTED)) {
            assertTrue(disconnect.appliesTo(status))
            assertFalse(connect.appliesTo(status))
        }
        assertNull(VpnShortcutAction.forStatus(VpnServiceImpl.STATUS_DISCONNECTING))
        assertTrue(connect.appliesTo(VpnServiceImpl.STATUS_ERROR))
    }

    @Test fun publicEntryQualifiesForOptInOnlyWhenItIsALauncherIntent() {
        assertTrue(isLauncherEntry(Intent.ACTION_MAIN, true, false))
        assertFalse(isLauncherEntry(Intent.ACTION_VIEW, false, true))
        assertFalse(isLauncherEntry(Intent.ACTION_MAIN, true, true))
        assertFalse(isLauncherEntry(Intent.ACTION_MAIN, false, false))
        assertFalse(isLauncherEntry(null, false, false))
    }

    @Test fun onlyAnIssuedTokenCanAuthorizeOneShortcutRequest() {
        val handoff = ShortcutConnectHandoff { 0L }
        assertFalse(handoff.consume(null))
        val token = handoff.issue()
        assertFalse(handoff.consume("unrecognized"))
        assertTrue(handoff.consume(token))
        assertFalse(handoff.consume(token))
    }

    @Test fun shortcutHandoffExpiresAndTheLatestRequestSupersedesTheOldOne() {
        var clock = 0L
        val handoff = ShortcutConnectHandoff { clock }
        val superseded = handoff.issue()
        val expired = handoff.issue()
        assertFalse(handoff.consume(superseded))
        clock = 30_000L
        assertFalse(handoff.consume(expired))
        val fresh = handoff.issue()
        clock += 29_999L
        assertTrue(handoff.consume(fresh))
    }

    @Test fun failedBootStartAndTileDisconnectAreNotTreatedAsDelivered() {
        var attempts = 0
        assertFalse(deliverVpnEntryCommand("device boot", "connect") {
            attempts++
            throw IllegalStateException()
        })
        assertEquals(1, attempts)
        assertFalse(deliverVpnEntryCommand("quick settings", "disconnect") { null })
        assertFalse(deliverVpnEntryCommand("quick settings", "disconnect") { throw SecurityException() })
        assertTrue(deliverVpnEntryCommand("quick settings", "disconnect") {
            ComponentName("com.qeli", "com.qeli.VpnServiceImpl")
        })
    }
}
