package com.qeli

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.qeli.model.VpnConfig
import java.util.UUID

internal enum class VpnShortcutAction {
    CONNECT, DISCONNECT;

    fun appliesTo(status: String) = this == forStatus(status)

    companion object {
        fun forStatus(status: String): VpnShortcutAction? = when (status) {
            VpnServiceImpl.STATUS_DISCONNECTED, VpnServiceImpl.STATUS_ERROR -> CONNECT
            VpnServiceImpl.STATUS_CONNECTED, VpnServiceImpl.STATUS_CONNECTING,
            VpnServiceImpl.STATUS_WAITING_TRUSTED -> DISCONNECT
            else -> null
        }
    }
}

internal fun isLauncherEntry(action: String?, hasLauncherCategory: Boolean, hasData: Boolean): Boolean =
    action == Intent.ACTION_MAIN && hasLauncherCategory && !hasData

/** Main-thread, single-use authorization between the private shortcut Activity and the app UI. */
internal class ShortcutConnectHandoff(private val elapsedRealtime: () -> Long) {
    private var request: Pair<String, Long>? = null

    fun issue(): String = UUID.randomUUID().toString().also {
        request = it to elapsedRealtime()
    }

    fun consume(token: String?): Boolean {
        val (expected, issuedAt) = request ?: return false
        if (elapsedRealtime() - issuedAt >= 30_000L) {
            request = null
            return false
        }
        if (token != expected) return false
        request = null
        return true
    }
}

/** False means the profile, VPN consent or foreground service start needs attention. */
internal fun tryStartActiveVpn(context: Context, source: String): Boolean {
    val config = ProfileStore.activeProfileConfigText(context)
        ?.let { runCatching { VpnConfig.parse(it) }.getOrNull() } ?: return false
    if (config.serverAddress.isBlank() || config.serverAddress == "SERVER_IP_OR_HOST") return false
    if (runCatching { VpnService.prepare(context) != null }.getOrDefault(true)) return false
    return deliverVpnEntryCommand(source, "connect") {
        context.startForegroundService(Intent(context, VpnServiceImpl::class.java).apply {
            action = VpnServiceImpl.ACTION_CONNECT
            putExtra(VpnServiceImpl.EXTRA_CONFIG, config)
        })
    }
}

internal fun tryDisconnectVpn(context: Context, source: String): Boolean =
    deliverVpnEntryCommand(source, "disconnect") {
        context.startService(Intent(context, VpnServiceImpl::class.java)
            .setAction(VpnServiceImpl.ACTION_DISCONNECT))
    }

internal fun deliverVpnEntryCommand(source: String, command: String, start: () -> ComponentName?): Boolean {
    val failure = try {
        if (start() != null) return true
        "no service component"
    } catch (error: Exception) {
        error.javaClass.simpleName
    }
    Log.w("QeliEntry", "VPN $command from $source was not accepted: $failure")
    return false
}
