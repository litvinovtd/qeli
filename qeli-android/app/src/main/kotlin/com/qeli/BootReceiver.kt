package com.qeli

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Auto-connect the active profile on device boot when the user opted in
 * ([MainActivity.PREF_AUTO_CONNECT_BOOT]). Requires the OS VPN consent to have already been
 * granted. This background entry point never opens an Activity.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // BOOT_COMPLETED only — it is a protected (system-only) broadcast. QUICKBOOT_POWERON
        // is NOT protected on all OEMs, so accepting it would let any installed app trigger a
        // VPN start on this device.
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        val prefs = context.getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(MainActivity.PREF_AUTO_CONNECT_BOOT, false)) return

        if (VpnShortcutAction.CONNECT.appliesTo(VpnServiceImpl.liveStatus)) {
            tryStartActiveVpn(context, "device boot")
        }
    }
}
