package com.qeli

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.util.Log
import android.widget.RemoteViews
import androidx.core.content.ContextCompat

/** Home-screen widget for the active profile. Only connection phase changes update its rendering. */
class QeliWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, mgr: AppWidgetManager, ids: IntArray) {
        val status = VpnServiceImpl.liveStatus
        for (id in ids) render(context, mgr, id, status)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_CONNECT -> runAction(context, VpnShortcutAction.CONNECT)
            ACTION_DISCONNECT -> runAction(context, VpnShortcutAction.DISCONNECT)
            // Widget hosts can retain an old RemoteViews across an app update.
            VpnServiceImpl.BROADCAST_CONNECTION_PHASE, LEGACY_ACTION_TOGGLE -> refreshAll(context)
        }
    }

    private fun runAction(context: Context, action: VpnShortcutAction) {
        if (!action.appliesTo(VpnServiceImpl.liveStatus)) {
            refreshAll(context)
            return
        }
        when (action) {
            VpnShortcutAction.CONNECT -> {
                if (tryStartActiveVpn(context, "widget")) return
                try {
                    context.startActivity(VpnShortcutActivity.launchIntent(context))
                } catch (error: Exception) {
                    Log.w("QeliEntry", "VPN widget could not open the app: ${error.javaClass.simpleName}")
                }
            }
            VpnShortcutAction.DISCONNECT -> tryDisconnectVpn(context, "widget")
        }
    }

    private fun refreshAll(context: Context) {
        val mgr = AppWidgetManager.getInstance(context) ?: return
        val ids = mgr.getAppWidgetIds(ComponentName(context, QeliWidgetProvider::class.java))
        onUpdate(context, mgr, ids)
    }

    private fun render(context: Context, mgr: AppWidgetManager, id: Int, status: String) {
        val views = RemoteViews(context.packageName, R.layout.widget_qeli)
        val (labelRes, colorRes) = when (status) {
            VpnServiceImpl.STATUS_CONNECTED -> R.string.connected to R.color.status_connected
            VpnServiceImpl.STATUS_CONNECTING -> R.string.connecting to R.color.status_connecting
            VpnServiceImpl.STATUS_WAITING_TRUSTED ->
                R.string.trusted_wifi_waiting to R.color.status_connecting
            VpnServiceImpl.STATUS_DISCONNECTING -> R.string.disconnecting to R.color.status_connecting
            else -> R.string.widget_tap_connect to R.color.text_hint
        }
        val click = when (VpnShortcutAction.forStatus(status)) {
            VpnShortcutAction.CONNECT -> actionPendingIntent(context, ACTION_CONNECT)
            VpnShortcutAction.DISCONNECT -> actionPendingIntent(context, ACTION_DISCONNECT)
            null -> null
        }
        views.setTextViewText(R.id.widgetStatus, context.getString(labelRes))
        views.setInt(R.id.widgetIcon, "setColorFilter", ContextCompat.getColor(context, colorRes))
        views.setOnClickPendingIntent(R.id.widgetRoot, click)
        mgr.updateAppWidget(id, views)
    }

    private fun actionPendingIntent(context: Context, action: String): PendingIntent {
        val intent = Intent(context, QeliWidgetProvider::class.java).setAction(action)
        return PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    }

    companion object {
        private const val ACTION_CONNECT = "com.qeli.widget.CONNECT"
        private const val ACTION_DISCONNECT = "com.qeli.widget.DISCONNECT"
        private const val LEGACY_ACTION_TOGGLE = "com.qeli.widget.TOGGLE"
    }
}
