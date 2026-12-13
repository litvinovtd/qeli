package com.qeli

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.util.Log

/** Private entry for the widget and tile when a connect request needs the foreground UI. */
class VpnShortcutActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            if (savedInstanceState == null &&
                VpnShortcutAction.CONNECT.appliesTo(VpnServiceImpl.liveStatus)) {
                val token = handoff.issue()
                try {
                    startActivity(Intent(this, MainActivity::class.java).apply {
                        action = ACTION_CONNECT_HANDOFF
                        addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        putExtra(EXTRA_HANDOFF_TOKEN, token)
                    })
                } catch (error: Exception) {
                    handoff.consume(token)
                    Log.w("QeliEntry", "VPN shortcut UI could not open: ${error.javaClass.simpleName}")
                }
            }
        } finally {
            finish()
        }
    }

    companion object {
        private const val ACTION_CONNECT_HANDOFF = "com.qeli.action.SHORTCUT_CONNECT_HANDOFF"
        private const val EXTRA_HANDOFF_TOKEN = "com.qeli.extra.SHORTCUT_CONNECT_TOKEN"
        private val handoff = ShortcutConnectHandoff(SystemClock::elapsedRealtime)

        internal fun launchIntent(context: Context) =
            Intent(context, VpnShortcutActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        internal fun consume(intent: Intent?): Boolean {
            if (intent?.action != ACTION_CONNECT_HANDOFF) return false
            val token = runCatching { intent.getStringExtra(EXTRA_HANDOFF_TOKEN) }.getOrNull()
            if (!handoff.consume(token)) return false
            intent.removeExtra(EXTRA_HANDOFF_TOKEN)
            return true
        }
    }
}
