package com.qeli

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.content.ContextCompat

/** Quick Settings shortcut for the active profile. The service publishes the connection phase. */
class QeliTileService : TileService() {

    private var receiver: BroadcastReceiver? = null
    private var renderedStatus: String? = null

    override fun onStartListening() {
        super.onStartListening()
        // Stay live while the panel is open so a connect/disconnect in progress is reflected.
        if (receiver == null) {
            val r = object : BroadcastReceiver() {
                override fun onReceive(c: Context, i: Intent) = updateTile()
            }
            ContextCompat.registerReceiver(
                this, r, IntentFilter(VpnServiceImpl.BROADCAST_CONNECTION_PHASE),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            receiver = r
        }
        updateTile()
    }

    override fun onStopListening() {
        receiver?.let { runCatching { unregisterReceiver(it) } }
        receiver = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val live = VpnServiceImpl.liveStatus
        val action = VpnShortcutAction.forStatus(renderedStatus ?: live)
        if (action == null || !action.appliesTo(live)) {
            updateTile()
            return
        }
        when (action) {
            VpnShortcutAction.DISCONNECT -> {
                if (!tryDisconnectVpn(this, "quick settings")) updateTile()
            }
            VpnShortcutAction.CONNECT -> {
                if (!tryStartActiveVpn(this, "quick settings")) {
                    try {
                        launchAppToConnect()
                    } catch (error: Exception) {
                        Log.w("QeliEntry", "VPN tile could not open the app: ${error.javaClass.simpleName}")
                        updateTile()
                    }
                }
            }
        }
    }

    /** The private Activity hands the request to MainActivity for VPN consent or setup. */
    private fun launchAppToConnect() {
        val intent = VpnShortcutActivity.launchIntent(this)
        if (Build.VERSION.SDK_INT >= 34) {
            val pi = PendingIntent.getActivity(
                this, 0, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            startActivityAndCollapse(pi)
        } else {
            // Pre-34 has no PendingIntent overload, so the deprecated one is the ONLY way to
            // do this at all — the version check above is the correct handling, not an
            // oversight. Kotlin's @Suppress("DEPRECATION") does not silence the lint check
            // of the same subject, which is a separate id. (lintRelease gate)
            @Suppress("DEPRECATION")
            @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(intent)
        }
    }

    private fun updateTile() = reflect(VpnServiceImpl.liveStatus)

    private fun reflect(status: String) {
        val tile = qsTile ?: return
        val (state, sub) = when (status) {
            // Android has no dedicated "busy" tile state; connecting shows ACTIVE too.
            VpnServiceImpl.STATUS_CONNECTED -> Tile.STATE_ACTIVE to R.string.connected
            VpnServiceImpl.STATUS_CONNECTING -> Tile.STATE_ACTIVE to R.string.connecting
            VpnServiceImpl.STATUS_WAITING_TRUSTED -> Tile.STATE_ACTIVE to R.string.trusted_wifi_waiting
            VpnServiceImpl.STATUS_DISCONNECTING -> Tile.STATE_ACTIVE to R.string.disconnecting
            else -> Tile.STATE_INACTIVE to R.string.disconnected
        }
        renderedStatus = status
        tile.state = state
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = getString(sub)
        tile.updateTile()
    }
}
