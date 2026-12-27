package com.qeli

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.core.content.PermissionChecker
import com.qeli.model.PushedFacts
import com.qeli.model.LiveConnectionProperties
import com.qeli.model.VpnConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.UUID

class VpnServiceImpl : VpnService() {

    // @Volatile: written by startVpn() on the main thread, but read/closed by
    // teardownAndWait()/stopVpn() invoked from background IO coroutines (reconnect loop,
    // network-change callback). Without it a background thread could see a stale
    // native generation/scope during a rapid connect↔disconnect. (audit 4.3)
    @Volatile private var supervisor: Job? = null
    @Volatile private var coroutineScope: CoroutineScope? = null
    @Volatile private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var activeTunFingerprint: AndroidTunPlanFingerprint? = null
    // Rust owns handshake and payload; this service is the platform adapter for Android APIs.
    @Volatile private var transportCore: TransportCore? = null
    // The blocking JNI runner owns Rust's duplicated TUN descriptors. Manual disconnect must
    // join this Job before Android/UI can be told that routes and DNS are restored.
    @Volatile private var transportJob: Job? = null
    @Volatile private var activeConfig: VpnConfig? = null
    @Volatile private var activePlanGeneration = 0L
    private var vpnPublicationJob: Job? = null // guarded by the service monitor
    private val pathUpdateSequence = AtomicLong(0)
    @Volatile private var nativeFatalError: Throwable? = null
    @Volatile private var attemptConnectedAt = -1L
    @Volatile private var attemptEndedAt = -1L
    private var wakeLock: PowerManager.WakeLock? = null
    // Watches the physical network (Wi-Fi <-> LTE switch). A feature TCP core receives a
    // generation-scoped candidate path; unsupported/default builds retain the immediate full
    // reconnect fallback instead of waiting for their dead-connection timeout.
    @Volatile private var netCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiver: BroadcastReceiver? = null
    @Volatile private var wakeReconnectJob: Job? = null
    @Volatile private var wakeProbeSession: WakeProbeSession? = null
    private var wakeCalibrationJob: Job? = null
    @Volatile private var roamingUpdateJob: Job? = null
    @Volatile private var carrierReplacementJob: Job? = null
    private val waitingForCarrierReplacement = AtomicBoolean(false)
    private val carrierReplacementSequence = AtomicLong(0)
    @Volatile private var screenOffAt = 0L
    @Volatile
    private var currentNetwork: Network? = null
    @Volatile private var activeCarrierAttempt: AndroidCarrierAttempt<Network>? = null
    private val networkSignatures = AndroidNetworkSignatureCache<Network>()
    // Offline time is not a failed connection attempt. Callbacks accelerate this cancellable
    // gate, which also rechecks readiness if Android omits or races a notification.
    private val carrierGate = AndroidCarrierGate()

    // Network.getAllByName is a blocking platform call and ignores thread interruption on
    // several Android resolver implementations. Keep a bounded service-owned pool: one old
    // physical network may remain stuck while the replacement network still gets a resolver
    // slot, but repeated network flaps cannot grow an unbounded worker/queue population.
    private val carrierDnsExecutor = Executors.newFixedThreadPool(MAX_CARRIER_DNS_REQUESTS) { runnable ->
        Thread(runnable, "qeli-carrier-dns").apply { isDaemon = true }
    }
    private val carrierDnsLock = Any()
    private val carrierDnsRequests = mutableMapOf<String, CarrierDnsRequest>()

    // Session cancellation cannot finalize itself: connectWithRetry may be the code requesting
    // shutdown. A service-lifetime scope joins the blocking native runner.
    private val teardownSupervisor = SupervisorJob()
    private val teardownScope = CoroutineScope(teardownSupervisor + Dispatchers.IO)
    @Volatile private var teardownJob: Job? = null
    private var pendingReconfigureConfig: VpnConfig? = null

    private data class CarrierDnsRequest(
        val key: String,
        val deadlineAt: Long,
        val future: Future<List<String>>,
    )

    private data class TunAttachment(
        val descriptor: ParcelFileDescriptor,
        val reused: Boolean,
    )

    @Volatile
    private var userRequestedDisconnect = false
    // Serialize the final clear with service log writes so a late callback or
    // onDestroy diagnostic cannot recreate the journal after shutdown.
    private val diagnosticLogLock = Any()
    private var diagnosticLogClosed = false
    private val diagnosticJournal by lazy { AndroidDiagnosticJournal.get(noBackupFilesDir) }

    @Volatile
    private var stopping = false
    @Volatile
    private var diagnosticSessionEndingLogged = false
    @Volatile
    private var diagnosticSessionIdCache = ""

    // True while forceReconnect() deliberately cancels the native generation for a network
    // change. The resulting cancellation/error is expected, so it is not surfaced as an ERR.
    @Volatile
    private var forcedReconnectInFlight = false
    @Volatile
    private var pausedByTrustedWifi = false
    @Volatile
    private var trustedPauseInFlight = false
    @Volatile
    private var trustedWaitConfig: VpnConfig? = null
    private var trustedResumeJob: Job? = null
    // Once promoted from a visible Activity, the location FGS type keeps the user-granted
    // current-SSID access alive after the task leaves Recents. Never arm it from boot,
    // always-on, a redelivered intent, the widget, or the tile: Android 14 rejects starting a
    // while-in-use location FGS from those background paths unless background location was
    // granted (which Qeli deliberately does not request).
    private var trustedWifiLocationTypeActive = false
    private var currentNotificationText: String? = null

    private val NOTIFICATION_ID = VpnForegroundNotification.ID
    private var recoveryConfigReady = false
    private var recoveryRecordArmed = false

    private class ServerKickException(message: String) : IllegalStateException(message)

    private class WakeProbeSession(
        val core: TransportCore,
        val attempt: AndroidCarrierAttempt<Network>,
        val generation: Long,
        val vpnNetworkHandle: Long,
        val localIp: String,
        val gateway: String,
        val check: AndroidWakeCheck = AndroidWakeCheck(),
    )

    companion object {
        private const val MAX_CARRIER_DNS_REQUESTS = 2
        // Safety cap for DNS, handshake and Android VPN publication during one attempt.
        private const val TRANSITION_WAKE_LOCK_TIMEOUT_MS = 60_000L
        const val ACTION_CONNECT = "com.qeli.CONNECT"
        const val ACTION_RECONFIGURE = "com.qeli.RECONFIGURE"
        const val ACTION_DISCONNECT = "com.qeli.DISCONNECT"
        internal const val ACTION_RECOVER_DESIRED = "com.qeli.RECOVER_DESIRED"
        // Non-exported and accepted only by a debuggable build. CI grants Android's
        // ACTIVATE_VPN app-op, then executes the production Builder path on a real emulator.
        internal const val ACTION_DEBUG_TUN_SELF_TEST = "com.qeli.DEBUG_TUN_SELF_TEST"
        @Volatile
        internal var debugTunSelfTestResult: String? = null
        const val ACTION_REEVALUATE_TRUSTED = "com.qeli.REEVALUATE_TRUSTED_WIFI"
        const val EXTRA_CONFIG = "config"
        const val BROADCAST_STATUS = "com.qeli.STATUS"
        const val BROADCAST_CONNECTION_PHASE = "com.qeli.CONNECTION_PHASE"
        const val EXTRA_STATUS = "status"
        const val EXTRA_ERROR = "error"
        const val EXTRA_LOG = "log"
        const val EXTRA_LOG_TIME_MS = "log_time_ms"
        const val EXTRA_LOG_SESSION_ID = "log_session_id"
        const val EXTRA_LOG_LEVEL = "log_level"
        const val EXTRA_LOG_EPOCH = "log_epoch"
        const val EXTRA_LOG_SEQUENCE = "log_sequence"
        const val EXTRA_LOG_CLEARED = "log_cleared"
        const val EXTRA_IP = "ip"
        const val EXTRA_GATEWAY = "gateway"
        const val STATUS_CONNECTING = "connecting"
        const val STATUS_CONNECTED = "connected"
        const val STATUS_DISCONNECTING = "disconnecting"
        const val STATUS_DISCONNECTED = "disconnected"
        const val STATUS_WAITING_TRUSTED = "waiting_trusted_wifi"
        const val STATUS_ERROR = "error"
        const val STATUS_STATS = "stats"
        const val EXTRA_UP = "up"     // upload rate, bytes/sec
        const val EXTRA_DOWN = "down" // download rate, bytes/sec
        const val EXTRA_UP_TOTAL = "up_total"     // cumulative bytes sent this session
        const val EXTRA_DOWN_TOTAL = "down_total" // cumulative bytes received this session

        // UDP handshake retransmit tick — see recvUdpWithRetransmit.
        private const val TRANSPORT_CORE_POLL_MIN_MS = 20L
        private const val TRANSPORT_CORE_POLL_MAX_MS = 250L
        private const val NATIVE_TEARDOWN_WARN_MS = 5_000L
        private const val CARRIER_REPLACEMENT_WAIT_MS = 5_000L

        // LAN-bypass (allow_lan): private ranges carved out of a full tunnel so local
        // devices stay reachable over Wi-Fi. RFC1918 + link-local + the local-multicast
        // /24 (mDNS/LLMNR) plus the exact IPv4 SSDP group, so local discovery works.
        // The tunnel's own /24
        // (added via addAddress) is a more-specific connected route, so excluding 10/8
        // here does NOT strand the tunnel gateway.
        private fun lanBypassPrefixes(family: Int): List<String> {
            val values = ConfigCore.policy("lan_prefixes", org.json.JSONObject().put("family", family)).getJSONArray("value")
            return (0 until values.length()).map(values::getString)
        }
        private val LAN_BYPASS_IPV4_EXCLUDES by lazy { lanBypassPrefixes(4) }
        private val LAN_BYPASS_IPV6_EXCLUDES by lazy { lanBypassPrefixes(6) }
        // Last known tunnel state, readable by a (re)created Activity so it can
        // restore its UI without a fresh broadcast. The foreground service keeps
        // running across Activity recreation (theme switch / rotation), so the
        // tunnel itself is never interrupted — only the UI needs to re-sync.
        @Volatile
        @JvmField
        var liveStatus: String = STATUS_DISCONNECTED
        @Volatile
        @JvmField
        var liveIp: String = ""
        @Volatile
        @JvmField
        var liveAddresses: String = ""
        @Volatile
        @JvmField
        var liveTrustedSsid: String = ""
        @Volatile
        @JvmField
        var liveGateway: String = ""

        // Session uptime anchor + cumulative byte counters, also readable after
        // recreation so the stats card restores its values.
        @Volatile
        @JvmField
        var liveConnectedAt: Long = 0L
        @Volatile
        @JvmField
        var liveBytesUp: Long = 0L
        @Volatile
        @JvmField
        var liveBytesDown: Long = 0L

        // ── negotiated facts the UI cannot derive from the profile ──
        // The protection card states what is actually in force, and these are only known
        // after the handshake: the server pushes DNS/MTU/routes/streams, and the system
        // owns the lockdown switch. Published as snapshot fields (same pattern as liveIp)
        // rather than parsed out of the log — log lines are the documented error-catalog
        // surface (docs/*/manuals/TROUBLESHOOTING.md), not a data channel.
        /** Resolver the server pushed, empty when it pushed none. */
        @Volatile
        @JvmField
        var liveDns: String = ""

        /** MTU actually applied to the TUN (explicit profile value or the pushed one). */
        @Volatile
        @JvmField
        var liveMtu: Int = 0

        /** Bonded streams the server allowed; 1 means single-stream. */
        @Volatile
        @JvmField
        var liveStreams: Int = 1

        /** Routes the server pushed and this client applied. */
        @Volatile
        @JvmField
        var liveRoutes: Int = 0

        /**
         * System "Always-on VPN" with "Block connections without VPN".
         *
         * The authoritative owner methods belong to a running VpnService (API 29+). The
         * Activity displays this value only after the guarded NetworkPlan has been applied.
         */
        @Volatile
        @JvmField
        var liveLockdown: Boolean = false

        /** Whether qeli's own sockets are captured privately by the config of the generation
         * that is actually running. This must not be re-derived from the editable UI profile. */
        @Volatile
        @JvmField
        var liveUpdatePrivatePath: Boolean = false

        /** Non-secret properties of the immutable config owned by the connected generation. */
        @Volatile
        @JvmField
        var liveConnectionProperties: LiveConnectionProperties? = null

        @Volatile
        internal var liveDirectPeerActivity: DirectPeerActivity? = null

        /**
         * Everything else the server pushed, as applied. Route list is capped at the source
         * (see [PushedFacts]) so neither this field nor the UI can be handed an unbounded
         * list; the session token is deliberately absent.
         */
        @Volatile
        @JvmField
        var livePushed: PushedFacts = PushedFacts()
    }

    /**
     * How many pushed routes the builder took, filled while building and published after
     * `establish()` returns. `-1` until then — see [PushedFacts.routesInstalled].
     */
    private var pushedRoutesInstalled: Int = -1

    // ── lifecycle ────────────────────────────────────────────────────────────

    override fun onCreate() {
        super.onCreate()
        try {
            createNotificationChannel()
        } catch (e: Exception) {
            Log.e("VpnSvc", "Failed to create notification channel: ${e.message}", e)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val redelivered = flags and START_FLAG_REDELIVERY != 0
        // A late redelivery must never override an explicit Disconnect/revocation. Fresh
        // always-on starts remain system-owned and may select the current saved profile.
        if (redelivered && !connectionDesired()) {
            rejectForegroundConnect("VPN redelivery ignored: connection is no longer desired")
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_RECOVER_DESIRED -> {
                if (!connectionDesired() || VpnService.prepare(this) != null) {
                    rejectForegroundConnect("VPN recovery ignored: connection stopped or consent revoked")
                    return START_NOT_STICKY
                }
                // Android may also redeliver the original action. Never reset diagnostics,
                // Trusted Wi-Fi state, or a live native generation for the second callback.
                if (!hasConnectionController() && !stopping && teardownJob?.isActive != true) {
                    val config = recoveryConfig()
                    if (config == null) {
                        rejectForegroundConnect("VPN recovery unavailable: no usable connection snapshot")
                        return START_NOT_STICKY
                    }
                    prepareDiagnosticSession("process-recovery", redelivered = true)
                    broadcastLog("Android recovery record requested the desired VPN after process death")
                    startTrustedAware(config)
                }
            }
            ACTION_DEBUG_TUN_SELF_TEST -> {
                if (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE == 0) {
                    Log.w("VpnSvc", "Ignoring TUN self-test action in a non-debuggable build")
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                debugTunSelfTestResult = null
                try {
                    runDebugTunSelfTest()
                    debugTunSelfTestResult = "ok"
                } catch (error: Throwable) {
                    debugTunSelfTestResult =
                        "${error.javaClass.simpleName}: ${error.message ?: "unknown error"}"
                    Log.e("VpnSvc", "Android TUN runtime self-test failed", error)
                } finally {
                    runCatching { setUnderlyingNetworks(emptyArray()) }
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
            ACTION_CONNECT, ACTION_RECONFIGURE -> {
                val config = if (redelivered) {
                    recoveryConfig()
                } else if (Build.VERSION.SDK_INT >= 33) {
                    intent.getSerializableExtra(EXTRA_CONFIG, VpnConfig::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getSerializableExtra(EXTRA_CONFIG) as? VpnConfig
                }
                // The LAST gate, and the only one that cannot be bypassed. Every way to connect
                // — the main screen, the widget, the Quick Settings tile, boot autostart —
                // funnels into this one action, and each of them validates on its own. That
                // left correctness resting on four separate callers remembering to; the
                // original defect was exactly that (validate() ran on IMPORT, and connect /
                // always-on / boot each skipped it). Checking here means a fifth entry point
                // added later cannot silently reintroduce it.
                //
                // Not a security boundary: the service is `exported="false"` and gated behind
                // BIND_VPN_SERVICE, so no other app can send this. This is about the next
                // caller, not an attacker. (Audit 2026-07-31.)
                val rejected = config?.let { runCatching { it.validate() }.exceptionOrNull() }
                when {
                    config == null -> rejectForegroundConnect("Invalid profile: missing configuration")
                    rejected != null -> {
                        Log.e("VpnSvc", "Refusing to connect: ${rejected.message}")
                        rejectForegroundConnect("Invalid profile: ${rejected.message}")
                    }
                    intent.action == ACTION_RECONFIGURE -> requestReconfiguration(config)
                    hasConnectionController() -> broadcastLog("Connect ignored because a VPN controller is already active")
                    else -> {
                        prepareDiagnosticSession("app", redelivered)
                        if (redelivered) {
                            broadcastLog("Android redelivered the active VPN service after process death")
                        }
                        setConnectionDesired(true)
                        startTrustedAware(config)
                    }
                }
            }
            ACTION_DISCONNECT -> {
                pendingReconfigureConfig = null
                broadcastLog("User requested VPN disconnect")
                userRequestedDisconnect = true
                setConnectionDesired(false)
                pausedByTrustedWifi = false
                trustedWaitConfig = null
                trustedResumeJob?.cancel()
                liveTrustedSsid = ""
                stopVpn()
            }
            ACTION_REEVALUATE_TRUSTED -> {
                if (redelivered && connectionDesired()) {
                    prepareDiagnosticSession("trusted-wifi", redelivered = true)
                    broadcastLog(
                        "Android redelivered the trusted-network controller after process death"
                    )
                }
                // Settings can enable Trusted Wi-Fi while an existing tunnel is already up.
                // Re-publish its current notification while the Activity is visible so the
                // service gains the location type before that Activity disappears.
                if (MainActivity.uiVisible) currentNotificationText?.let(::showNotification)
                // This action can be the one Android redelivers after killing the foreground
                // controller. In that fresh process the in-memory wait config is gone, so
                // rebuild it from the active profile before evaluating the current network.
                if (activeConfig != null || trustedWaitConfig != null) {
                    reevaluateTrustedWifi()
                } else if (connectionDesired()) {
                    val cfg = recoveryConfig()
                    if (cfg != null) startTrustedAware(cfg)
                    else stopVpn("No usable active profile")
                }
            }
            // Always-on VPN (Settings > Network > VPN > "Always-on", incl. "Block
            // connections without VPN"). The OS starts us with exactly this action and no
            // extras. There was no branch for it and no `else`, so the service started,
            // did nothing at all, and stopped — always-on never connected on ANY device,
            // and with lockdown enabled that left the phone with NO network whatsoever
            // (the kill switch blocks everything until a VPN that never comes up does).
            // BootReceiver's own KDoc even recommends always-on as the reliable
            // alternative to autostart, which made this the advertised path.
            // (Audit 2026-07-27, M1)
            VpnService.SERVICE_INTERFACE -> {
                if (hasConnectionController()) return START_REDELIVER_INTENT
                // Strict parsing rejects invalid saved profiles before always-on activation;
                // the failure is reported by the no-usable-profile branch below.
                val cfg = if (redelivered) recoveryConfig() else ProfileStore.activeProfileConfigText(this)
                    ?.let { runCatching { VpnConfig.parse(it) }.getOrNull() }
                if (cfg == null || cfg.serverAddress.isBlank() || cfg.serverAddress == "SERVER_IP_OR_HOST") {
                    // Nothing to connect. Say so loudly: with lockdown on, the user sees a
                    // dead network and no explanation anywhere.
                    rejectForegroundConnect("Always-on VPN: no usable profile — open Qeli and select one")
                    return START_NOT_STICKY
                }
                prepareDiagnosticSession("always-on", redelivered)
                broadcastLog("Always-on VPN start requested by the system")
                if (redelivered) {
                    broadcastLog("Android redelivered the always-on VPN service after process death")
                }
                setConnectionDesired(true)
                // Always-on is another connect entry point, not an exemption from the local
                // Trusted Wi-Fi policy. Lockdown/kill_switch are still authoritative inside
                // startTrustedAware() and force a real TUN; plain always-on may wait exactly
                // like the app/widget/tile paths.
                startTrustedAware(cfg)
                // REDELIVER_INTENT rather than the blanket NOT_STICKY below: an always-on
                // tunnel is supposed to come back by itself if the process is killed. STICKY
                // must NOT be used — it redelivers a NULL intent, which lands in the `null`
                // branch above (stopVpn) and produces exactly the stop-loop / zombie tunnel
                // that comment warns about. REDELIVER_INTENT hands this same
                // "android.net.VpnService" intent back instead, so the restart reconnects.
                return if (shouldRedeliverVpnService(stopping, connectionDesired())) {
                    START_REDELIVER_INTENT
                } else {
                    START_NOT_STICKY
                }
            }
            null -> stopVpn()
            // Anything else is not ours: do nothing rather than tearing a live tunnel down
            // on an unrecognised action (the missing branch above is what this costs).
            else -> Log.w("VpnSvc", "Ignoring unknown service action: ${intent?.action}")
        }
        // Every user-requested foreground VPN is a durable controller, not only trusted-Wi-Fi
        // automation. REDELIVER (never STICKY/null) restores the exact connect action after
        // low-memory process death. Manual Disconnect synchronously clears the desired bit
        // first, so it remains NOT_STICKY and cannot resurrect a user-stopped tunnel.
        return if (shouldRedeliverVpnService(stopping && pendingReconfigureConfig == null, connectionDesired())) {
            START_REDELIVER_INTENT
        } else {
            START_NOT_STICKY
        }
    }

    @Synchronized
    override fun onRevoke() {
        pendingReconfigureConfig = null
        // The user can revoke/disconnect Qeli from Android's system VPN screen instead of
        // using our UI. Treat that as the same explicit intent so trusted-network automation
        // cannot resurrect the tunnel. Do not call VpnService's default stopSelf(); stopVpn()
        // first performs the joined native/TUN teardown and then stops the service.
        broadcastLog("Android revoked the VPN service", level = "warn")
        userRequestedDisconnect = true
        setConnectionDesired(false)
        pausedByTrustedWifi = false
        trustedWaitConfig = null
        trustedResumeJob?.cancel()
        liveTrustedSsid = ""
        stopVpn()
    }

    @Synchronized
    override fun onDestroy() {
        pendingReconfigureConfig = null
        // Normal destruction happens only after stopVpn has joined the native runner and called
        // stopSelf. If Android destroys us independently, do the strongest synchronous cleanup
        // available; process death is the final descriptor boundary after this callback.
        val unexpectedDestruction = !stopping && connectionDesired()
        // onDestroy is also a terminal adapter boundary when the process survives.
        // A queued event must not establish another TUN after this callback.
        stopping = true
        if (unexpectedDestruction) {
            broadcastLog(
                "VPN service destroyed while the connection is still desired; awaiting redelivery",
                level = "warn",
            )
        } else {
            debugLog("VPN service destroyed after an intentional stop")
        }
        if (transportCore != null || vpnInterface != null) {
            val core = transportCore
            runCatching { core?.stop() }
            supervisor?.cancel()
            try { vpnInterface?.close() } catch (_: Exception) {}
            vpnInterface = null
            activeTunFingerprint = null
            transportCore = null
            runCatching { core?.close() }
        }
        releaseTunnelWakeLock()
        unregisterNetworkCallback()
        unregisterScreenReceiver()
        trustedResumeJob?.cancel()
        teardownSupervisor.cancel()
        synchronized(carrierDnsLock) {
            carrierDnsRequests.values.forEach { it.future.cancel(true) }
            carrierDnsRequests.clear()
        }
        carrierDnsExecutor.shutdownNow()
        super.onDestroy()
    }

    @Synchronized
    private fun acquireTunnelWakeLock() {
        if (stopping) return
        releaseTunnelWakeLock()
        try {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            val lock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Qeli::TunnelLock")
            lock.setReferenceCounted(false)
            lock.acquire(TRANSITION_WAKE_LOCK_TIMEOUT_MS)
            wakeLock = lock
        } catch (error: Exception) {
            releaseTunnelWakeLock()
            Log.e("VpnSvc", "WakeLock failed: ${error.message}", error)
        }
    }

    @Synchronized
    private fun releaseTunnelWakeLock() {
        val lock = wakeLock
        wakeLock = null
        try {
            if (lock?.isHeld == true) lock.release()
        } catch (error: Exception) {
            Log.w("VpnSvc", "WakeLock release failed: ${error.message}", error)
        }
    }

    private fun createNotificationChannel() {
        VpnForegroundNotification.createChannel(this)
    }

    /**
     * Resolve a string in the language the user picked in Settings.
     *
     * Not just `getString`: the app forces its locale in MainActivity.attachBaseContext,
     * but that only wraps the *Activity* — this Service keeps the device locale, so its
     * notification would sit in the phone's language while the rest of the UI is in the
     * chosen one. Wrap the same way here (mirrors QeliApp.wrap).
     */
    private fun s(resId: Int, vararg args: Any): String {
        val cfg = android.content.res.Configuration(resources.configuration)
        cfg.setLocale(java.util.Locale.forLanguageTag(QeliApp.language(this)))
        val ctx = createConfigurationContext(cfg)
        return if (args.isEmpty()) ctx.getString(resId) else ctx.getString(resId, *args)
    }

    private fun showNotification(text: String): Boolean {
        return try {
            val notification = VpnForegroundNotification.build(this, text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // A connected SSID is location-sensitive even though Qeli only compares it
                // locally. Add the location type only during a user-visible Activity lifetime;
                // after that first promotion it remains active while the service survives.
                // Explicit types avoid breaking boot/always-on/background starts that cannot
                // legally activate a while-in-use location type on Android 14+.
                var serviceTypes = 0
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    serviceTypes = serviceTypes or ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                }
                val trusted = trustedWifiSettings()
                val locationGranted = PermissionChecker.checkSelfPermission(
                    this,
                    Manifest.permission.ACCESS_FINE_LOCATION,
                ) == PermissionChecker.PERMISSION_GRANTED
                val mayActivateLocationType = TrustedWifiPolicy.shouldActivateLocationForegroundType(
                    uiVisible = MainActivity.uiVisible,
                    trustedWifiArmed = trusted.enabled && trusted.ssids.isNotEmpty(),
                    locationGranted = locationGranted,
                )
                if (!trustedWifiLocationTypeActive && mayActivateLocationType) {
                    trustedWifiLocationTypeActive = true
                }
                if (trustedWifiLocationTypeActive && trusted.enabled &&
                    trusted.ssids.isNotEmpty() && locationGranted) {
                    serviceTypes = serviceTypes or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
                }
                startForeground(NOTIFICATION_ID, notification, serviceTypes)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            currentNotificationText = text
            true
        } catch (e: Exception) {
            Log.e("VpnSvc", "startForeground failed: ${e.javaClass.simpleName}: ${e.message}", e)
            false
        }
    }

    /** Satisfy startForegroundService's promotion contract even when the final config gate
     * rejects the request before a tunnel generation exists. A live/waiting controller must
     * remain untouched; only a fresh, otherwise-idle service instance is stopped here. */
    @Synchronized
    private fun rejectForegroundConnect(message: String) {
        Log.e("VpnSvc", message)
        if (transportCore != null || vpnInterface != null || transportJob?.isActive == true ||
            pausedByTrustedWifi || trustedPauseInFlight || stopping || teardownJob?.isActive == true) {
            broadcastLog("Connect request rejected: $message", level = "warn")
            return
        }
        broadcastLog("Connect request rejected: $message", level = "error")
        broadcastStatus(STATUS_ERROR, message)
        showNotification(message)
        disarmRecoveryRecord()
        stopping = true
        teardownJob = teardownScope.launch {
            val logsCleared = finishDiagnosticSession(terminalError = true)
            withContext(Dispatchers.Main) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                broadcastStatus(STATUS_ERROR, message, logsCleared)
                stopSelf()
            }
        }
    }

    private data class TrustedWifiSettings(val enabled: Boolean, val ssids: List<String>)

    private fun trustedWifiSettings(): TrustedWifiSettings {
        val prefs = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
        return TrustedWifiSettings(
            enabled = prefs.getBoolean(MainActivity.PREF_TRUSTED_WIFI_ENABLED, false),
            ssids = TrustedWifiPolicy.parse(
                prefs.getString(MainActivity.PREF_TRUSTED_WIFI_SSIDS, ""),
            ),
        )
    }

    private fun connectionDesired(): Boolean =
        getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
            .getBoolean(MainActivity.PREF_CONNECTION_DESIRED, false)

    private fun setConnectionDesired(desired: Boolean) {
        if (!desired) disarmRecoveryRecord()
        val stored = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(MainActivity.PREF_CONNECTION_DESIRED, desired)
            .commit()
        if (!stored) Log.e("VpnSvc", "Failed to persist connection_desired=$desired")
        if (!desired) runCatching { ProfileStore.clearConnectionConfig(this) }
            .onFailure { Log.e("VpnSvc", "Failed to remove connection recovery configuration") }
    }

    private fun hasConnectionController(): Boolean = transportCore != null || vpnInterface != null ||
        transportJob?.isActive == true || pausedByTrustedWifi || trustedPauseInFlight

    private fun recoveryConfig(): VpnConfig? = runCatching {
        ProfileStore.connectionConfigText(this)?.let { VpnConfig.parse(it) }
    }.getOrNull()

    private fun saveRecoveryConfig(config: VpnConfig): Boolean {
        val saved = runCatching {
            ProfileStore.saveConnectionConfig(this, config.toIni())
        }.isSuccess
        if (!saved) {
            rejectForegroundConnect("Could not persist connection recovery configuration")
            return false
        }
        recoveryConfigReady = true
        return true
    }

    private fun armRecoveryRecord() {
        if (recoveryRecordArmed || !recoveryConfigReady || !connectionDesired()) return
        try {
            startForegroundService(Intent(this, VpnRecoveryService::class.java))
            recoveryRecordArmed = true
        } catch (error: Exception) {
            Log.w("VpnSvc", "VPN recovery record could not be started", error)
        }
    }

    private fun disarmRecoveryRecord() {
        recoveryRecordArmed = false
        stopService(Intent(this, VpnRecoveryService::class.java))
    }

    private fun diagnosticSessionId(): String {
        if (diagnosticSessionIdCache.isNotBlank()) return diagnosticSessionIdCache
        diagnosticSessionIdCache =
            getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
                .getString(MainActivity.PREF_DIAGNOSTIC_SESSION_ID, "")
                .orEmpty()
        return diagnosticSessionIdCache
    }

    private fun prepareDiagnosticSession(origin: String, redelivered: Boolean) {
        synchronized(diagnosticLogLock) { diagnosticLogClosed = false }
        val prefs = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
        val existing = diagnosticSessionId()
        diagnosticJournal.initializeRetention(prefs.getBoolean(MainActivity.PREF_RETAIN_ERROR_REPORT, false))
        val hasLiveController = transportCore != null || vpnInterface != null ||
            transportJob?.isActive == true || pausedByTrustedWifi || trustedPauseInFlight
        val createNew = existing.isBlank() || (!redelivered && !hasLiveController)
        if (!createNew) {
            diagnosticJournal.beginSession(existing)
            logApplicationBuild()
            return
        }
        val sessionId = UUID.randomUUID().toString().substring(0, 8)
        diagnosticSessionIdCache = sessionId
        diagnosticJournal.beginSession(sessionId)
        prefs.edit().putString(MainActivity.PREF_DIAGNOSTIC_SESSION_ID, sessionId).apply()
        diagnosticSessionEndingLogged = false
        broadcastLog("=== VPN session $sessionId started ($origin) ===")
        logApplicationBuild()
    }

    @Suppress("DEPRECATION")
    private fun logApplicationBuild() {
        try {
            val installed = packageManager.getPackageInfo(packageName, 0)
            broadcastLog(androidApplicationBuildLog(
                installed.versionName ?: "unknown", installed.longVersionCode, Build.VERSION.SDK_INT
            ))
        } catch (error: Exception) {
            // Diagnostic metadata must not prevent a connection if an OEM PackageManager fails.
            broadcastLog("Qeli Android version=unavailable api=${Build.VERSION.SDK_INT} " +
                "package_info_error=${error.javaClass.simpleName}")
        }
    }

    @Suppress("DEPRECATION")
    private fun observedWifiSsid(caps: NetworkCapabilities): String? {
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
        val fromCapabilities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            (caps.transportInfo as? WifiInfo)?.ssid
        } else {
            null
        }
        if (TrustedWifiPolicy.normalizeObservedSsid(fromCapabilities) != null) return fromCapabilities
        return runCatching {
            getSystemService(WifiManager::class.java)?.connectionInfo?.ssid
        }.getOrNull()
    }

    private fun classifyNetwork(caps: NetworkCapabilities?): TrustedWifiPolicy.NetworkKind {
        val settings = trustedWifiSettings()
        return TrustedWifiPolicy.classify(
            enabled = settings.enabled,
            configuredSsids = settings.ssids,
            hasNetwork = caps != null,
            isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
            observedSsid = caps?.let(::observedWifiSsid),
        )
    }

    /** Used before Builder.establish(), while Android's active network is still physical. */
    private fun currentNetworkKind(): TrustedWifiPolicy.NetworkKind {
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: return TrustedWifiPolicy.NetworkKind.NO_NETWORK
        val network = currentNetwork ?: runCatching { cm.activeNetwork }.getOrNull()
            ?: return TrustedWifiPolicy.NetworkKind.NO_NETWORK
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        return classifyNetwork(caps)
    }

    private fun currentTrustedSsid(): String {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return ""
        val network = currentNetwork ?: runCatching { cm.activeNetwork }.getOrNull() ?: return ""
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return ""
        return TrustedWifiPolicy.normalizeObservedSsid(observedWifiSsid(caps)).orEmpty()
    }

    private fun shouldPauseForTrustedNetwork(caps: NetworkCapabilities?): Boolean {
        val config = activeConfig ?: trustedWaitConfig ?: return false
        return TrustedWifiPolicy.shouldPause(
            networkKind = classifyNetwork(caps),
            configKillSwitch = config.killSwitch,
            systemLockdown = preEstablishmentLockdownState().second,
        )
    }

    private fun startTrustedAware(config: VpnConfig) {
        if (!saveRecoveryConfig(config)) return
        trustedWaitConfig = config
        userRequestedDisconnect = false
        // A requested/system lockdown cannot coexist with an intentionally absent TUN.
        val pauseAllowed = TrustedWifiPolicy.canPause(
            configKillSwitch = config.killSwitch,
            systemLockdown = preEstablishmentLockdownState().second,
        )
        if (!pauseAllowed) {
            startVpn(config)
            return
        }
        if (currentNetworkKind() == TrustedWifiPolicy.NetworkKind.TRUSTED_WIFI) {
            enterTrustedWifiWait(config, currentTrustedSsid())
        } else {
            startVpn(config)
        }
    }

    private fun enterTrustedWifiWait(config: VpnConfig, ssid: String) {
        trustedWaitConfig = config
        liveTrustedSsid = ssid
        trustedResumeJob?.cancel()
        if (trustedPauseInFlight) return
        // Capability callbacks continue while waiting. Re-registering from inside every
        // callback produces an unregister/register/onAvailable loop on several Android builds.
        if (pausedByTrustedWifi && !trustedPauseInFlight && netCallback != null) return
        if (transportCore != null || vpnInterface != null || transportJob?.isActive == true) {
            pauseTunnelForTrustedWifi(config, ssid)
            return
        }
        pausedByTrustedWifi = true
        trustedPauseInFlight = false
        stopping = false
        if (!registerNetworkCallback()) {
            // Waiting without an observer is a permanent fail-open state: after leaving this
            // SSID nothing can restore the TUN. Keep privacy protection up when Android/OEM
            // refuses the callback, even though that means Trusted Wi-Fi pause is unavailable.
            pausedByTrustedWifi = false
            trustedWaitConfig = null
            liveTrustedSsid = ""
            broadcastLog("Trusted Wi-Fi pause unavailable: no network observer; keeping VPN active")
            startVpn(config)
            return
        }
        if (!showNotification(
                s(R.string.notif_trusted_wifi, ssid.ifBlank { s(R.string.trusted_wifi_unknown) })
            )) {
            pausedByTrustedWifi = false
            stopVpn("Notification permission denied")
            return
        }
        broadcastStatus(STATUS_WAITING_TRUSTED)
        armRecoveryRecord()
    }

    @Synchronized
    private fun pauseTunnelForTrustedWifi(config: VpnConfig, ssid: String) {
        if (trustedPauseInFlight || pausedByTrustedWifi) return
        trustedPauseInFlight = true
        trustedWaitConfig = config
        liveTrustedSsid = ssid
        stopping = true
        teardownJob = teardownScope.launch {
            teardownAndWait(keepNetworkObserver = true)
            releaseTunnelWakeLock()
            liveIp = ""
            liveAddresses = ""
            liveConnectedAt = 0L
            liveDns = ""
            liveMtu = 0
            liveStreams = 1
            liveRoutes = 0
            liveLockdown = false
            livePushed = PushedFacts()
            pushedRoutesInstalled = -1
            liveBytesUp = 0L
            liveBytesDown = 0L
            withContext(Dispatchers.Main.immediate) {
                stopping = false
                trustedPauseInFlight = false
                // Disconnect can arrive while the native runner is being joined. stopVpn()
                // intentionally cannot start a second teardown then, so honor the persisted
                // user intent at this single completion point instead of publishing WAITING.
                if (!connectionDesired()) {
                    pausedByTrustedWifi = false
                    stopVpn()
                    return@withContext
                }
                pausedByTrustedWifi = true
                // The handoff may finish after the phone has already left Wi-Fi (or after the
                // user removed this SSID in Settings). Re-evaluate now because callbacks that
                // arrived during teardown saw `pausedByTrustedWifi == false` and could not arm
                // the resume job yet.
                val pauseAllowed = TrustedWifiPolicy.canPause(
                    configKillSwitch = config.killSwitch,
                    systemLockdown = preEstablishmentLockdownState().second,
                )
                val observerAvailable = netCallback != null || registerNetworkCallback()
                when (TrustedWifiPolicy.pauseCompletionAction(
                    connectionDesired = connectionDesired(),
                    pauseAllowed = pauseAllowed,
                    networkKind = currentNetworkKind(),
                    observerAvailable = observerAvailable,
                )) {
                    TrustedWifiPolicy.PauseCompletionAction.STOP -> {
                        pausedByTrustedWifi = false
                        stopVpn()
                        return@withContext
                    }
                    TrustedWifiPolicy.PauseCompletionAction.RESUME -> {
                        if (!observerAvailable)
                            broadcastLog("Trusted Wi-Fi observer was lost; restoring VPN fail-closed")
                        scheduleTrustedResume(
                            250L,
                            resumeEvenIfTrusted = !pauseAllowed || !observerAvailable,
                        )
                        return@withContext
                    }
                    TrustedWifiPolicy.PauseCompletionAction.RESUME_AFTER_REDACTION -> {
                        scheduleTrustedResume(2_000L)
                        return@withContext
                    }
                    TrustedWifiPolicy.PauseCompletionAction.WAIT -> Unit
                }
                if (!showNotification(
                        s(R.string.notif_trusted_wifi, ssid.ifBlank { s(R.string.trusted_wifi_unknown) }),
                    )) {
                    pausedByTrustedWifi = false
                    stopVpn("Notification permission denied")
                    return@withContext
                }
                broadcastStatus(STATUS_WAITING_TRUSTED)
            }
        }
    }

    private fun scheduleTrustedResume(delayMs: Long, resumeEvenIfTrusted: Boolean = false) {
        if (!pausedByTrustedWifi || !connectionDesired()) return
        trustedResumeJob?.cancel()
        trustedResumeJob = teardownScope.launch {
            delay(delayMs)
            val kind = currentNetworkKind()
            if (!TrustedWifiPolicy.shouldResumeAfterDelay(kind, resumeEvenIfTrusted) ||
                !pausedByTrustedWifi || !connectionDesired()) return@launch
            val config = trustedWaitConfig ?: ProfileStore.activeProfileConfigText(this@VpnServiceImpl)
                ?.let { runCatching { VpnConfig.parse(it) }.getOrNull() }
            if (config == null) {
                withContext(Dispatchers.Main.immediate) { stopVpn("No usable active profile") }
                return@launch
            }
            withContext(Dispatchers.Main.immediate) {
                pausedByTrustedWifi = false
                trustedPauseInFlight = false
                liveTrustedSsid = ""
                broadcastLog(
                    if (resumeEvenIfTrusted)
                        "Trusted Wi-Fi pause is no longer safe — restoring the previous connection"
                    else
                        "Left trusted Wi-Fi — restoring the previous connection"
                )
                startVpn(config)
            }
        }
    }

    private fun reevaluateTrustedWifi(caps: NetworkCapabilities? = null) {
        if (!connectionDesired()) return
        val kind = caps?.let(::classifyNetwork) ?: currentNetworkKind()
        when (kind) {
            TrustedWifiPolicy.NetworkKind.TRUSTED_WIFI -> {
                val config = activeConfig ?: trustedWaitConfig ?: return
                val pauseAllowed = TrustedWifiPolicy.canPause(
                    configKillSwitch = config.killSwitch,
                    systemLockdown = preEstablishmentLockdownState().second,
                )
                if (!pauseAllowed) {
                    // The initial connect path already has this guard. Repeat it here because a
                    // Settings edit or network callback can otherwise dismantle a live lockdown
                    // tunnel. If we were already waiting, restore the TUN even though the SSID is
                    // still trusted; Android's lockdown contract is authoritative.
                    if (pausedByTrustedWifi) {
                        scheduleTrustedResume(250L, resumeEvenIfTrusted = true)
                    }
                    return
                }
                val ssid = caps?.let(::observedWifiSsid)
                    ?.let(TrustedWifiPolicy::normalizeObservedSsid)
                    .orEmpty()
                    .ifBlank(::currentTrustedSsid)
                enterTrustedWifiWait(config, ssid)
            }
            TrustedWifiPolicy.NetworkKind.OTHER_NETWORK -> scheduleTrustedResume(250L)
            // Missing/redacted SSID is never allowed to keep VPN suppressed. The short delay
            // absorbs Android's transient redaction while a Wi-Fi handoff is still settling.
            TrustedWifiPolicy.NetworkKind.UNKNOWN_WIFI -> scheduleTrustedResume(2_000L)
            TrustedWifiPolicy.NetworkKind.NO_NETWORK -> Unit
        }
    }

    @Synchronized
    private fun requestReconfiguration(config: VpnConfig) {
        if (stopping || teardownJob?.isActive == true) {
            broadcastLog("Reconfiguration ignored while VPN is disconnecting")
            return
        }
        val error = killSwitchError(currentKillSwitchReadiness(config))
        if (error != null) {
            rejectForegroundConnect(error)
            return
        }
        if (!saveRecoveryConfig(config)) return
        setConnectionDesired(true)
        if (transportCore == null && vpnInterface == null && transportJob?.isActive != true) {
            prepareDiagnosticSession("settings", redelivered = false)
            startTrustedAware(config)
            return
        }
        pendingReconfigureConfig = config
        userRequestedDisconnect = true // stop retries while draining the previous generation
        stopVpn()
    }

    @Synchronized
    private fun startVpn(config: VpnConfig) {
        if (stopping || teardownJob?.isActive == true) {
            broadcastLog("Connect ignored while the previous VPN is still disconnecting")
            return
        }
        if (transportCore != null || vpnInterface != null || transportJob?.isActive == true) {
            broadcastLog("Connect ignored because a VPN generation is already active")
            return
        }
        // Android owns the only kill switch that survives this process: Always-on VPN with
        // "Block connections without VPN". A profile may request it, but the app cannot turn
        // the system policy on. Bind the portable config flag to the observable OS state and
        // refuse to connect unless the guarantee is already active. This check happens before
        // tearing down an existing generation and is repeated when the authenticated plan is
        // applied, closing the Settings-change race between connect and NetworkPlan ACK.
        val killSwitchReadiness = currentKillSwitchReadiness(config)
        val killSwitchError = killSwitchError(killSwitchReadiness)
        if (killSwitchError != null) {
            Log.e("VpnSvc", "Refusing unprotected kill-switch connection: $killSwitchError")
            broadcastLog("SECURITY: $killSwitchError")
            broadcastStatus(STATUS_ERROR, killSwitchError)
            // ACTION_CONNECT arrives through startForegroundService on current Android. Keep
            // the promotion contract, then stop this rejected foreground instance so Android
            // can start it normally after the user changes the system policy. The next retry
            // recomputes the prepared-provider + secure-lockdown proof from live state.
            showNotification(killSwitchError)
            if (transportCore == null && vpnInterface == null) {
                rejectForegroundConnect(killSwitchError)
            }
            return
        }
        when (killSwitchReadiness) {
            AndroidKillSwitchReadiness.READY -> broadcastLog(s(R.string.kill_switch_active))
            AndroidKillSwitchReadiness.SPLIT_TUNNEL_IGNORED ->
                broadcastLog(s(R.string.kill_switch_split_ignored))
            else -> Unit
        }

        // The guards above require the previous generation to be fully gone. This is
        // what prevents "Disconnect then Connect" from overlapping two scopes/TUNs.
        stopping = false
        diagnosticSessionEndingLogged = false
        pausedByTrustedWifi = false
        trustedPauseInFlight = false
        liveTrustedSsid = ""
        userRequestedDisconnect = false
        activeConfig = config
        roamingUpdateJob?.cancel()
        roamingUpdateJob = null
        cancelCarrierReplacementWait()
        activePlanGeneration = 0L
        pathUpdateSequence.set(0)
        nativeFatalError = null
        var initialCoreEvents: List<TransportCoreEvent> = emptyList()
        transportCore = runCatching {
            val stableDeviceId = deviceId()
            val roamingCapabilities = AndroidRoamingPolicy.platformCapabilities(
                pathAllowedByConfig = config.allowsNativePathRoaming,
                coreSupportsPathTransactions = TransportCore.supportsPathTransactions(),
                coreSupportsPathRefreshRequests = TransportCore.supportsPathRefreshRequests(),
            )
            val core = try {
                TransportCore.create(
                    config.toTransportCoreIni(),
                    deviceId = stableDeviceId,
                    platformCapabilities = TransportCore.PLATFORM_ROUTES or
                        TransportCore.PLATFORM_DNS or
                        TransportCore.PLATFORM_TUN_FD or
                        TransportCore.PLATFORM_SOCKET_PROTECT or
                        TransportCore.PLATFORM_SERVER_IDENTITY or
                        TransportCore.PLATFORM_IPV6_TUN or
                        TransportCore.PLATFORM_IPV6_ROUTES or
                        TransportCore.PLATFORM_IPV6_DNS or
                        TransportCore.PLATFORM_MANAGEMENT_EVENTS or
                        (if (killSwitchReadiness == AndroidKillSwitchReadiness.READY)
                            TransportCore.PLATFORM_KILL_SWITCH or
                                TransportCore.PLATFORM_IPV6_KILL_SWITCH else 0L) or
                        roamingCapabilities,
                )
            } finally {
                stableDeviceId.fill(0)
            }
            try {
                core.start()
                val lifecycle = core.drainEvents()
                check(lifecycle.filter {
                    it.kind == TransportCoreEventCodec.KIND_STATE_CHANGED
                }.map { it.state } == listOf(
                    TransportCore.STATE_CREATED,
                    TransportCore.STATE_CONNECTING,
                )) { "unexpected transport core lifecycle events" }
                initialCoreEvents = lifecycle.filter {
                    it.kind != TransportCoreEventCodec.KIND_STATE_CHANGED
                }
                core
            } catch (error: Throwable) {
                try { core.close() } catch (_: Throwable) {}
                throw error
            }
        }.getOrElse { error ->
            broadcastLog("ERROR: native transport core unavailable (${error.message})")
            null
        }
        if (transportCore == null) {
            activeConfig = null
            rejectForegroundConnect("Native transport core unavailable")
            return
        }
        transportCore?.let { core ->
            debugLog(
                "Shared native transport active: ABI ${TransportCore.abiVersionDescription()}, " +
                    "state=${core.state()}, lifecycle events drained"
            )
        }
        if (transportCore?.pathTransactionsEnabled == true) {
            val transport = if (config.isUdp) "UDP" else "TCP"
            broadcastLog(
                "Experimental $transport roaming path adapter active"
            )
        }
        broadcastLog("Service started: ${config.protocol.uppercase()}/${config.wireMode}" +
            if (config.isUdp && config.quicEnabled) "+QUIC" else "")
        broadcastLog(
            "Connecting to ${logValue(config.serverAddress)}:${config.port} " +
                "as user '${logValue(config.username)}'"
        )
        val batteryUnrestricted = runCatching {
            getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(packageName) == true
        }.getOrDefault(false)
        if (batteryUnrestricted) {
            debugLog("Background diagnostics: battery optimization is disabled for Qeli")
        } else {
            broadcastLog(
                "Background warning: Android battery optimization may stop the VPN service",
                level = "warn",
            )
        }
        supervisor = SupervisorJob()
        coroutineScope = CoroutineScope(supervisor!! + Dispatchers.IO)
        transportCore?.let { core -> launchTransportCoreEventPump(core, initialCoreEvents) }
        registerNetworkCallback()
        registerScreenReceiver()
        broadcastStatus(STATUS_CONNECTING)

        if (!showNotification(s(R.string.notif_connecting))) {
            stopVpn("Notification permission denied")
            return
        }
        armRecoveryRecord()

        // Publish the Job before it can enter JNI. Otherwise an immediate native failure
        // can call stopVpn before teardown has a runner to join.
        val runner = coroutineScope!!.launch(start = CoroutineStart.LAZY) {
            try {
                connectWithRetry(config)
            } catch (e: kotlinx.coroutines.CancellationException) {
                // normal teardown — ignore
            } catch (e: Exception) {
                Log.e("VpnSvc", "Unhandled: ${e.message}", e)
                broadcastLog("FATAL: ${e.javaClass.simpleName}: ${e.message}")
                stopVpn(e.message ?: "VPN service failed")
            }
        }
        transportJob = runner
        runner.start()
    }

    private fun launchTransportCoreEventPump(
        core: TransportCore,
        initialEvents: List<TransportCoreEvent> = emptyList(),
    ) {
        val scope = coroutineScope ?: return
        scope.launch {
            var pollDelayMs = TRANSPORT_CORE_POLL_MIN_MS
            try {
                initialEvents.forEach { event -> dispatchTransportCoreEvent(core, event) }
                while (currentCoroutineContext().isActive && transportCore === core) {
                    val event = core.pollEvent()
                    if (event == null) {
                        delay(pollDelayMs)
                        pollDelayMs = (pollDelayMs * 2).coerceAtMost(TRANSPORT_CORE_POLL_MAX_MS)
                        continue
                    }
                    pollDelayMs = TRANSPORT_CORE_POLL_MIN_MS
                    // One event that cannot be answered must not end the loop. This dispatcher
                    // is the ONLY thing that answers protect()/plan/identity requests, so
                    // killing it does not fail one generation — it fails every generation from
                    // then on (PLATFORM_REJECTED, rc=-10) until the service is restarted by
                    // hand. Each event has already been consumed by pollEvent, so continuing
                    // cannot spin on the same failure.
                    try {
                        dispatchTransportCoreEvent(core, event)
                    } catch (error: kotlinx.coroutines.CancellationException) {
                        throw error
                    } catch (error: Throwable) {
                        broadcastLog(
                            "WARN: transport event ${event.kind} not handled " +
                                "(${error.message}) — the tunnel keeps retrying"
                        )
                    }
                }
            } catch (error: kotlinx.coroutines.CancellationException) {
                throw error
            } catch (error: Throwable) {
                if (transportCore === core) {
                    broadcastLog("ERROR: native transport event dispatcher failed (${error.message})")
                    runCatching { core.stop() }
                }
            }
        }
        debugLog("Native transport platform dispatcher active")
    }

    private fun dispatchTransportCoreEvent(core: TransportCore, event: TransportCoreEvent) {
        when (event.kind) {
            TransportCoreEventCodec.KIND_STATE_CHANGED ->
                Log.d("VpnSvc", "Shared transport core state=${event.state}")
            TransportCoreEventCodec.KIND_SOCKET_PROTECT -> {
                val outcome = TransportCoreEventDispatcher.protectSocket(
                    event,
                    attempt = { fd -> protectAndBindCarrierSocket(core, fd) },
                    beforeRetry = {
                        try {
                            Thread.sleep(100)
                        } catch (error: InterruptedException) {
                            Thread.currentThread().interrupt()
                            throw error
                        }
                    },
                )
                core.socketProtectResult(outcome.sequence, outcome.protected, outcome.reason)
                if (!outcome.protected) {
                    broadcastLog("ERROR: ${outcome.reason ?: "socket protection rejected"}")
                }
            }
            TransportCoreEventCodec.KIND_SERVER_IDENTITY -> {
                val outcome = TransportCoreEventDispatcher.verifyServerIdentity(event) {
                        serverId, publicKey ->
                    val config = activeConfig ?: throw SecurityException("server identity has no active profile")
                    val scopedId = ServerIdentityPolicy.storageId(
                        serverId, config.protocol, config.serverAddress, config.port,
                    )
                    if (!ServerIdentityPolicy.verifyExplicit(publicKey, config.serverPublicKeyHex)
                        && !checkKnownHost(scopedId, publicKey)) {
                        // Rust emits this event only after the peer proves possession of the
                        // key, so persisting here cannot be poisoned by an unauthenticated reply.
                        try {
                            recordKnownHost(scopedId, publicKey)
                        } catch (error: SecurityException) {
                            if (activeConfig?.allowUnpinnedTofu != true) throw error
                            broadcastLog(
                                "WARN: ${error.message}; continuing unpinned because " +
                                    "allow_unpinned_tofu = true"
                            )
                        }
                    }
                }
                if (!outcome.trusted) {
                    nativeFatalError = SecurityException(
                        outcome.reason ?: "server identity rejected"
                    )
                }
                core.serverIdentityResult(outcome.sequence, outcome.trusted, outcome.reason)
            }
            TransportCoreEventCodec.KIND_ERROR -> {
                val message = if (event.payloadFormat == TransportCoreEventCodec.PAYLOAD_UTF8) {
                    event.payload.toString(Charsets.UTF_8).take(512)
                } else {
                    "malformed error payload"
                }
                broadcastLog("Native transport error ${event.errorCode}: $message", level = "error")
                if (ServerIdentityPolicy.isKeyMismatch(message)) {
                    nativeFatalError = SecurityException(message)
                }
            }
            TransportCoreEventCodec.KIND_PATH_COMMAND ->
                dispatchTransportCorePathCommand(core, event)
            TransportCoreEventCodec.KIND_PATH_REFRESH ->
                dispatchTransportCorePathRefresh(core, event)
            TransportCoreEventCodec.KIND_NOTICE -> {
                val notice = TransportCoreEventCodec.decodeManagement(event)
                broadcastLog("NOTICE: ${notice.message}")
                showNotification(notice.message)
            }
            TransportCoreEventCodec.KIND_KICK -> {
                val kick = TransportCoreEventCodec.decodeManagement(event)
                broadcastLog("KICK: ${kick.message}")
                if (!kick.reconnectAllowed) {
                    nativeFatalError = ServerKickException(kick.message)
                    broadcastStatus(STATUS_ERROR, kick.message)
                }
                core.stop()
            }
            TransportCoreEventCodec.KIND_NETWORK_PLAN -> applyNativeNetworkPlan(core, event)
            else -> throw IllegalStateException("unknown transport core event ${event.kind}")
        }
    }

    private fun dispatchTransportCorePathCommand(
        core: TransportCore,
        event: TransportCoreEvent,
    ) {
        val command = TransportCoreEventCodec.decodePathCommand(event)
        var platformCommitApplied = false
        val failure = runCatching {
            if (command.action == "abort_path") return@runCatching
            // Run candidate validation and platform mutation under the same monitor
            // as network callbacks. A completed command must never replace their
            // newer choice. Send the native acknowledgement outside the monitor.
            synchronized(this) {
                check(transportCore === core && activePlanGeneration == command.generation) {
                    "stale Android path command generation"
                }
                val handle = command.path.networkToken.toLongOrNull()
                    ?.takeIf { it > 0 }
                    ?: throw IllegalArgumentException("invalid Android network handle")
                val network = Network.fromNetworkHandle(handle)
                val cm = getSystemService(ConnectivityManager::class.java)
                    ?: throw IllegalStateException("ConnectivityManager is unavailable")
                check(currentNetwork == network) {
                    "candidate Android network was superseded"
                }
                check(usableCarrierNetwork(cm, network)) {
                    "candidate Android network is no longer usable"
                }
                when (command.action) {
                    "prepare_path" -> Unit
                    "bind_socket" -> check(
                        bindProtectedCandidateSocket(network, command.socketFd!!)
                    ) { "could not bind/protect the candidate socket" }
                    "commit_path" -> {
                        check(vpnInterface != null) { "Android TUN is no longer active" }
                        val attempt = checkNotNull(activeCarrierAttempt) { "no Android carrier attempt" }
                        check(!attempt.invalidated) { "stale Android carrier attempt" }
                        check(setUnderlyingNetworks(arrayOf(network))) {
                            "Android rejected the committed underlying network"
                        }
                        platformCommitApplied = true
                        check(attempt.commit(network)) { "stale Android carrier attempt" }
                        networkSignatures[network] = physicalNetworkSignature(cm, network)
                    }
                    else -> error("unsupported path command ${command.action}")
                }
            }
        }.exceptionOrNull()
        val reason = failure?.message ?: failure?.javaClass?.simpleName
        if (failure != null && platformCommitApplied) {
            terminateGenerationAfterCommittedPathFailure(
                core = core,
                platformPathId = command.path.platformPathId,
                detail = reason ?: "unknown platform error",
            )
            return
        }
        val acknowledgement = TransportCoreEventDispatcher.acknowledgePathCommand(
            action = command.action,
            platformCommitApplied = platformCommitApplied,
        ) {
            core.pathCommandResult(
                generation = command.generation,
                candidateId = command.candidateId,
                requestSequence = command.sequence,
                accepted = failure == null,
                reason = reason,
            )
        }
        if (acknowledgement.reconnectGeneration) {
            terminateGenerationAfterCommittedPathFailure(
                core = core,
                platformPathId = command.path.platformPathId,
                detail = acknowledgement.error?.message ?: "JNI acknowledgement failed",
            )
            return
        }
        acknowledgement.error?.let { throw it }
        if (failure != null) {
            broadcastLog(
                "WARN: Android ${command.action} rejected for ${command.path.platformPathId}: " +
                    (reason ?: "unknown platform error")
            )
        } else if (command.action == "commit_path") {
            broadcastLog("Roaming path committed: ${command.path.platformPathId}")
        }
    }

    /** A committed Android path cannot be rolled back through ABORT_PATH (which is a no-op on
     * Android). Stop this exact native generation without the normal network-change debounce so
     * the retry loop rebuilds Rust and platform state from a single authoritative snapshot. */
    private fun terminateGenerationAfterCommittedPathFailure(
        core: TransportCore,
        platformPathId: String,
        detail: String,
    ) {
        if (transportCore !== core) return
        broadcastLog(
            "ERROR: Android committed roaming path $platformPathId but could not complete " +
                "its acknowledgement ($detail); forcing a full reconnect"
        )
        activePlanGeneration = 0L
        declareNoUnderlyingNetwork()
        forcedReconnectInFlight = true
        runCatching { core.stop() }
            .onFailure {
                broadcastLog("Committed-path native stop failed: ${it.message}")
            }
    }

    private fun dispatchTransportCorePathRefresh(
        core: TransportCore,
        event: TransportCoreEvent,
    ) {
        val generation = TransportCoreEventCodec.decodePathRefreshGeneration(event)
        if (transportCore !== core || activePlanGeneration != generation ||
            liveStatus != STATUS_CONNECTED
        ) {
            debugLog("Ignoring stale Android path refresh for generation $generation")
            return
        }
        val scheduled = scheduleRoamingUpdate(
            why = "UDP same-network NAT recovery",
            reason = "same_network_nat_failure",
            expectedGeneration = generation,
            reconnectOnFailure = false,
        )
        if (!scheduled) {
            broadcastLog(
                "UDP same-network NAT refresh could not be scheduled; " +
                    "the shared core reconnect fallback remains active"
            )
        }
    }

    /** Execute the authenticated Rust plan with Android APIs, then transfer a duplicate of
     * the established TUN to the native packet pump before acknowledging Running. */
    @Synchronized
    private fun applyNativeNetworkPlan(core: TransportCore, event: TransportCoreEvent) {
        val plan = TransportCoreEventCodec.decodeNetworkPlan(event)
        val config = activeConfig
        // Shares the service monitor with stop/revoke/destroy and TUN detach. Coroutine
        // cancellation alone cannot interrupt synchronous Builder.establish().
        if (stopping || config == null || transportCore !== core) {
            runCatching {
                core.networkPlanResult(plan.generation, false, "VPN service is stopping")
            }
            return
        }
        val username = logValue(config.username)
        broadcastLog("Auth OK: user='$username', IP ${plan.tunnelAddress}")
        plan.connectionLog.forEach(::broadcastLog)
        var attachment: TunAttachment? = null
        var acknowledged = false
        val previousPushedRoutesInstalled = pushedRoutesInstalled
        try {
            check(plan.fullTunnel == config.isFullTunnel) {
                "native plan routing mode differs from the active profile"
            }
            val expectedKillSwitch = config.killSwitch && config.isFullTunnel
            check(plan.killSwitch == expectedKillSwitch) {
                "native plan kill-switch differs from the active profile"
            }
            if (plan.killSwitch) {
                val readiness = currentKillSwitchReadiness(config)
                check(readiness == AndroidKillSwitchReadiness.READY) {
                    killSwitchError(readiness) ?: "Android lockdown changed"
                }
            }
            val unsupportedDns = plan.dnsServers.firstOrNull { it.port != 53 }
            check(unsupportedDns == null) {
                "Android VpnService cannot apply DNS ${unsupportedDns?.address}:${unsupportedDns?.port}; only port 53 is supported"
            }
            val preparedAttachment = setupTunInterface(config, plan)
            attachment = preparedAttachment
            val tun = preparedAttachment.descriptor
            vpnInterface = tun
            if (plan.killSwitch) {
                // Before establish(), Android's public isAlwaysOn/isLockdownEnabled calls
                // deliberately return false because the app is not yet the current VPN owner.
                // Once Builder.establish() succeeds they become the strongest possible check:
                // require both live owner flags before giving Rust the TUN or ACKing the plan.
                val readiness = currentKillSwitchReadiness(config, requireEstablishedOwner = true)
                check(readiness == AndroidKillSwitchReadiness.READY) {
                    killSwitchError(readiness) ?: "Android lockdown changed during TUN setup"
                }
            }
            core.setTunFd(plan.generation, tun.fd)
            core.networkPlanResult(plan.generation, applied = true)
            activePlanGeneration = plan.generation
            pathUpdateSequence.set(0)
            acknowledged = true
            liveDns = plan.dnsServers.firstOrNull()?.address.orEmpty()
            liveMtu = plan.mtu
            liveRoutes = plan.routes.size
            liveStreams = plan.maxStreams
            livePushed = PushedFacts(
                routes = plan.pushedRoutes.take(PushedFacts.ROUTE_SAMPLE),
                routeCount = plan.pushedRoutes.size,
                multipathAdaptive = plan.adaptive,
                paddingEnabled = plan.dataPlane.paddingEnabled,
                paddingMin = plan.dataPlane.paddingMin,
                paddingMax = plan.dataPlane.paddingMax,
                heartbeatEnabled = plan.dataPlane.heartbeatEnabled,
                heartbeatIntervalMs = plan.dataPlane.heartbeatIntervalMs,
                shapingEnabled = plan.dataPlane.shapingEnabled,
                familyMode = plan.familyMode,
                carrierAddress = plan.carrierAddress,
                recordizerMode = plan.dataPlane.recordizerMode,
                recordizerPolicy = plan.dataPlane.recordizerPolicy,
                roamingMode = plan.dataPlane.roamingMode,
                roamingPolicy = plan.dataPlane.roamingPolicy,
            )
            liveLockdown = currentOwnerLockdownState().second
            broadcastLog(
                "Native NetworkPlan ${plan.generation} APPLIED: mode=" +
                    "${if (plan.fullTunnel) "full" else "split"} " +
                    "address=${plan.tunnelAddress}/${plan.prefixLength} mtu=${plan.mtu} " +
                    "dns=${plan.dnsServers.joinToString { "${it.address}:${it.port}" }.ifEmpty { "system unchanged" }} " +
                    "pushed_routes=$pushedRoutesInstalled/${plan.pushedRoutes.size} " +
                    "plan_routes=${plan.routes.size}; Rust owns the TUN payload"
            )
            waitForVpnPublication(core, plan, tun)
        } catch (error: Throwable) {
            if (!acknowledged) {
                pushedRoutesInstalled = previousPushedRoutesInstalled
                runCatching {
                    core.networkPlanResult(
                        plan.generation,
                        applied = false,
                        reason = error.message ?: "Android failed to apply NetworkPlan",
                    )
                }
            }
            val failedTun = attachment?.descriptor
            if (attachment?.reused != true) {
                try { failedTun?.close() } catch (_: Throwable) {}
                if (vpnInterface === failedTun) vpnInterface = null
                activeTunFingerprint = null
            } else {
                broadcastLog("Preserving the reusable Android TUN for the next generation")
            }
            if (acknowledged) {
                activePlanGeneration = 0L
                vpnPublicationJob?.cancel()
                vpnPublicationJob = null
                runCatching { core.stop() }
            }
            broadcastLog("ERROR: Native NetworkPlan ${plan.generation} failed: ${error.message}")
        }
    }

    /** ACK starts Rust's packet pump, but does not publish app routing in Android. A fresh
     * passive VPN callback also reports an already published, reused TUN. The VPN owner can
     * observe its own VPN even when per-app include mode excludes the owner's UID. */
    @Synchronized
    private fun waitForVpnPublication(
        core: TransportCore,
        plan: TransportCoreNetworkPlan,
        tun: ParcelFileDescriptor,
    ) {
        vpnPublicationJob?.cancel()
        val scope = coroutineScope ?: error("VPN session scope is unavailable")
        check(scope.isActive) { "VPN session scope is stopping" }
        val timeoutMs = activeConfig!!.connectionTimeoutSecs.coerceIn(1, 30) * 1000L
        val publicationJob = scope.launch(start = CoroutineStart.LAZY) {
            val ownerJob = currentCoroutineContext()[Job]
            try {
                val network = awaitAndroidVpnPublication(plan, timeoutMs)
                    ?: throw TimeoutException("Android VPN publication timed out")
                synchronized(this@VpnServiceImpl) {
                    if (ownerJob?.isActive != true || stopping || transportCore !== core ||
                        activePlanGeneration != plan.generation || vpnInterface !== tun ||
                        liveStatus != STATUS_CONNECTING
                    ) return@synchronized
                    announceConnected(
                        plan.tunnelAddress,
                        plan.tunnelGateway,
                        plan.addresses.joinToString { "${it.address}/${it.prefixLength}" },
                    )
                    activeCarrierAttempt?.let { attempt ->
                        prepareWakeProbe(scope, core, attempt, plan, network)
                    }
                    releaseTunnelWakeLock()
                    broadcastLog(
                        "Android VPN CONNECTED: generation=${plan.generation} " +
                            "network=$network device_ms=${liveConnectedAt}"
                    )
                }
            } catch (error: kotlinx.coroutines.CancellationException) {
                throw error
            } catch (error: Exception) {
                synchronized(this@VpnServiceImpl) {
                    if (stopping || transportCore !== core ||
                        activePlanGeneration != plan.generation || vpnInterface !== tun
                    ) return@synchronized
                    // Keep the Java TUN and system lockdown policy while the normal retry
                    // loop replaces this generation. Never report a publication timeout as
                    // a second failed ACK after Rust already accepted the plan.
                    activePlanGeneration = 0L
                    nativeFatalError = error
                    broadcastLog("ERROR: Android VPN publication failed: ${error.message}")
                    runCatching { core.stop() }
                }
            } finally {
                synchronized(this@VpnServiceImpl) {
                    if (vpnPublicationJob === ownerJob) vpnPublicationJob = null
                }
            }
        }
        vpnPublicationJob = publicationJob
        publicationJob.start()
    }

    private suspend fun awaitAndroidVpnPublication(
        plan: TransportCoreNetworkPlan,
        timeoutMs: Long,
    ): Long? {
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: error("ConnectivityManager is unavailable")
        val expectedAddresses = plan.addresses.mapTo(HashSet()) {
            "${InetAddress.getByName(it.address).hostAddress}/${it.prefixLength}"
        }
        val publication = AndroidVpnPublicationState(expectedAddresses, plan.mtu)
        val changes = Channel<Unit>(Channel.CONFLATED)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                publication.available(network.networkHandle)
                changes.trySend(Unit)
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                publication.capabilities(network.networkHandle,
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                changes.trySend(Unit)
            }
            override fun onLinkPropertiesChanged(network: Network, links: LinkProperties) {
                publication.links(network.networkHandle, links.interfaceName,
                    if (Build.VERSION.SDK_INT >= 29) links.mtu else null,
                    links.linkAddresses.mapTo(HashSet()) {
                        "${it.address.hostAddress}/${it.prefixLength}"
                    })
                changes.trySend(Unit)
            }
            override fun onLost(network: Network) {
                publication.lost(network.networkHandle)
                changes.trySend(Unit)
            }
        }
        // NetworkRequest's defaults include NOT_VPN; clear them and do not require INTERNET
        // or VALIDATED, which are not guaranteed for split/private VPNs. Query no synchronous
        // ConnectivityManager snapshots from callbacks: their state can already be newer.
        val request = NetworkRequest.Builder().apply {
            if (Build.VERSION.SDK_INT >= 30) {
                clearCapabilities()
            } else {
                removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            }
            addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        }.build()
        cm.registerNetworkCallback(request, callback)
        try {
            broadcastLog("Android VPN publication waiting: generation=${plan.generation} " +
                "timeout_ms=$timeoutMs ${publication.diagnostics()}")
            val readyNetwork = withTimeoutOrNull(timeoutMs) {
                var ready: Long? = null
                while (ready == null) {
                    changes.receive()
                    ready = publication.readyNetwork()
                }
                ready
            }
            broadcastLog("Android VPN publication ${if (readyNetwork == null) "timeout" else "ready"}: " +
                "generation=${plan.generation} ${publication.diagnostics()}")
            return readyNetwork
        } finally {
            runCatching { cm.unregisterNetworkCallback(callback) }
            changes.close()
        }
    }

    /**
     * The public owner checks are authoritative after Builder.establish(). AOSP intentionally
     * returns false before that point: VpnManagerService.getVpnIfOwner() has no owner UID until
     * an interface exists. Keep failures visible instead of silently weakening the policy.
     */
    private fun currentOwnerLockdownState(): Pair<Boolean, Boolean> {
        // Both public owner-state APIs were added in API 29.  runCatching only handles a
        // runtime exception; it is not an SDK availability guard and lintRelease correctly
        // rejects an unconditional reference when minSdk is 28.  Older Android versions are
        // already fail-closed by AndroidKillSwitchPolicy as LOCKDOWN_NOT_OBSERVABLE.
        if (Build.VERSION.SDK_INT < AndroidKillSwitchPolicy.LOCKDOWN_STATUS_API) {
            return false to false
        }
        val alwaysOn = runCatching { isAlwaysOn }.getOrElse { error ->
            Log.w("VpnSvc", "Cannot query Android Always-on owner state", error)
            false
        }
        val lockdown = runCatching { isLockdownEnabled }.getOrElse { error ->
            Log.w("VpnSvc", "Cannot query Android lockdown owner state", error)
            false
        }
        return alwaysOn to lockdown
    }

    /**
     * Pre-establishment proof uses only public/readable system contracts:
     *  - VpnService.prepare(this) == null proves Qeli is the currently prepared VPN provider;
     *  - always_on_vpn_lockdown is a read-only-to-apps Settings.Secure policy owned by Android.
     * Android cannot set lockdown without an Always-on package, so their conjunction proves that
     * this prepared provider is protected. The owner APIs are rechecked after establish().
     */
    private fun preEstablishmentLockdownState(): Pair<Boolean, Boolean> {
        if (Build.VERSION.SDK_INT < AndroidKillSwitchPolicy.LOCKDOWN_STATUS_API) {
            return false to false
        }
        val prepared = runCatching { VpnService.prepare(this) == null }.getOrElse { error ->
            Log.w("VpnSvc", "Cannot verify the prepared Android VPN provider", error)
            false
        }
        val lockdownPolicy = runCatching {
            Settings.Secure.getInt(contentResolver, "always_on_vpn_lockdown", 0) == 1
        }.getOrElse { error ->
            Log.w("VpnSvc", "Cannot read Android Always-on lockdown policy", error)
            false
        }
        return prepared to (prepared && lockdownPolicy)
    }

    private fun currentKillSwitchReadiness(
        config: VpnConfig,
        requireEstablishedOwner: Boolean = false,
    ): AndroidKillSwitchReadiness {
        val (alwaysOn, lockdown) = if (requireEstablishedOwner) {
            currentOwnerLockdownState()
        } else {
            preEstablishmentLockdownState()
        }
        return AndroidKillSwitchPolicy.evaluate(
            requested = config.killSwitch,
            fullTunnel = config.isFullTunnel,
            apiLevel = Build.VERSION.SDK_INT,
            alwaysOn = alwaysOn,
            lockdown = lockdown,
        )
    }

    private fun killSwitchError(readiness: AndroidKillSwitchReadiness): String? = when (readiness) {
        AndroidKillSwitchReadiness.LOCKDOWN_NOT_OBSERVABLE -> s(R.string.kill_switch_android_too_old)
        AndroidKillSwitchReadiness.ALWAYS_ON_DISABLED -> s(R.string.kill_switch_enable_always_on)
        AndroidKillSwitchReadiness.LOCKDOWN_DISABLED -> s(R.string.kill_switch_enable_lockdown)
        else -> null
    }

    /** One generation of the synchronous Rust owner plus Android UI statistics polling. */
    private suspend fun runNativeTransport(config: VpnConfig, carrierGeneration: Int) {
        val core = transportCore ?: throw IllegalStateException("native transport is unavailable")
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: throw IllegalStateException("ConnectivityManager is unavailable")
        val attempt = synchronized(this) {
            check(transportCore === core && !stopping) { "stale Android carrier attempt" }
            val network = selectPhysicalCarrierNetwork(cm)
                ?: throw IllegalStateException("No physical network is available for the VPN carrier")
            if (core.state() != TransportCore.STATE_CONNECTING) {
                core.stop()
                core.start()
            }
            AndroidCarrierAttempt(network).also { activeCarrierAttempt = it }
        }
        try {
            runNativeTransportOnCarrier(core, config, carrierGeneration, attempt)
        } finally {
            synchronized(this) {
                if (activeCarrierAttempt === attempt) {
                    activeCarrierAttempt = null
                    clearWakeProbeSession()
                }
            }
        }
    }

    private suspend fun runNativeTransportOnCarrier(
        core: TransportCore, config: VpnConfig, carrierGeneration: Int,
        attempt: AndroidCarrierAttempt<Network>,
    ) {
        // Explicit dns_servers or the authenticated server push are the only sources.
        val fallbackDns = emptyList<String>()
        val network = attempt.network
        val carrierAddresses = resolvePhysicalCarrierAddresses(config, carrierGeneration, network) {
            activeCarrierAttempt === attempt && !attempt.invalidated && currentNetwork == network
        }
        check(!attempt.invalidated) { "physical network changed before carrier connect" }
        debugLog("Physical carrier candidates: ${carrierAddresses.joinToString(", ")}")
        val carrierDiagnosticsSampler = CarrierDiagnosticsSampler()
        fun captureCarrierDiagnostics(finalSample: Boolean = false, includeCarrierLines: Boolean = true) {
            synchronized(diagnosticLogLock) {
                if (diagnosticLogClosed || transportCore !== core) return
                val sample = carrierDiagnosticsSampler.sample(
                    runCatching { core.carrierDiagnostics() }.getOrNull(), includeCarrierLines,
                )
                if (config.peerDirectEnabled && activeCarrierAttempt === attempt) {
                    liveDirectPeerActivity = if (finalSample) null else sample.directPeerActivity
                }
                diagnosticJournal.updateCarrierDiagnostics(sample.snapshot, preserveLastOnUnavailable = finalSample)
                sample.lines.forEach { broadcastLog(it) }
            }
        }
        kotlinx.coroutines.coroutineScope {
            val statsJob = launch {
                var previous = core.stats()
                var previousAt = SystemClock.elapsedRealtime()
                var reportedKernelDrops = previous.udpKernelDrops
                var reportedInternalDrops = previous.udpInternalDrops
                var lastTelemetryAt = previousAt
                var lastCarrierDiagnosticsAt = previousAt
                var udpReadyLogged = false
                while (currentCoroutineContext().isActive && transportCore === core) {
                    delay(1000)
                    val current = runCatching { core.stats() }.getOrElse { break }
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastCarrierDiagnosticsAt >= 20_000) {
                        captureCarrierDiagnostics()
                        lastCarrierDiagnosticsAt = now
                    } else if (config.peerDirectEnabled) {
                        captureCarrierDiagnostics(includeCarrierLines = false)
                    }
                    val elapsed = (now - previousAt).coerceAtLeast(1)
                    liveBytesUp = current.txBytes
                    liveBytesDown = current.rxBytes
                    broadcastStats(
                        (current.txBytes - previous.txBytes).coerceAtLeast(0) * 1000 / elapsed,
                        (current.rxBytes - previous.rxBytes).coerceAtLeast(0) * 1000 / elapsed,
                        current.txBytes,
                        current.rxBytes,
                    )
                    if (current.udpKernelDrops < previous.udpKernelDrops ||
                        current.udpInternalDrops < previous.udpInternalDrops ||
                        current.udpBufferGrows < previous.udpBufferGrows
                    ) {
                        reportedKernelDrops = 0
                        reportedInternalDrops = 0
                        lastTelemetryAt = now
                        udpReadyLogged = false
                    }
                    val changed = current.udpRecvBufferBytes != previous.udpRecvBufferBytes ||
                        current.udpKernelDrops != previous.udpKernelDrops ||
                        current.udpInternalDrops != previous.udpInternalDrops ||
                        current.udpBufferGrows != previous.udpBufferGrows
                    val grew = current.udpBufferGrows > previous.udpBufferGrows
                    if (!udpReadyLogged && current.udpRecvBufferBytes > 0) {
                        broadcastLog("UDP ready: receive buffer ${current.udpRecvBufferBytes / 1024} KiB")
                        udpReadyLogged = true
                    } else if (grew) {
                        broadcastLog(
                            "UDP receive buffer grew to ${current.udpRecvBufferBytes / 1024} KiB " +
                                "(growths=${current.udpBufferGrows})"
                        )
                    }
                    val pendingKernel = (current.udpKernelDrops - reportedKernelDrops).coerceAtLeast(0)
                    val pendingInternal = (current.udpInternalDrops - reportedInternalDrops).coerceAtLeast(0)
                    val detailed = detailedLog(config)
                    val reportDetailed = detailed && changed && now - lastTelemetryAt >= 5_000
                    val reportCompact = !detailed && (pendingKernel > 0 || pendingInternal > 0) &&
                        (pendingKernel + pendingInternal >= 32 || now - lastTelemetryAt >= 30_000)
                    if (reportDetailed || reportCompact) {
                        val prefix = if (detailed) "UDP telemetry" else "WARN: UDP packet loss"
                        broadcastLog(
                            "$prefix: kernel +$pendingKernel (${current.udpKernelDrops} total), " +
                                "internal +$pendingInternal (${current.udpInternalDrops} total), " +
                                "buffer=${current.udpRecvBufferBytes / 1024} KiB, " +
                                "grows=${current.udpBufferGrows}"
                        )
                        reportedKernelDrops = current.udpKernelDrops
                        reportedInternalDrops = current.udpInternalDrops
                        lastTelemetryAt = now
                    }
                    previous = current
                    previousAt = now
                }
            }
            val result = try {
                core.runTransport(fallbackDns, carrierAddresses)
            } finally {
                if (transportCore === core) attemptEndedAt = SystemClock.elapsedRealtime()
                statsJob.cancel()
                // Native has frozen its last generation snapshot before returning. Capture it
                // on this IO runner before a retry calls start() or teardown closes the core.
                captureCarrierDiagnostics(finalSample = true)
                if (transportCore === core) {
                    roamingUpdateJob?.cancel()
                    roamingUpdateJob = null
                    cancelCarrierReplacementWait()
                    synchronized(this@VpnServiceImpl) {
                        activePlanGeneration = 0L
                        vpnPublicationJob?.cancel()
                        vpnPublicationJob = null
                    }
                }
            }
            nativeFatalError?.let { fatal ->
                nativeFatalError = null
                throw fatal
            }
            if (!currentCoroutineContext().isActive) {
                throw kotlinx.coroutines.CancellationException("VPN service stopped")
            }
            if (result != 0) {
                throw IllegalStateException("native transport generation failed (rc=$result)")
            }
            throw IllegalStateException("native transport generation stopped")
        }
    }

    /**
     * Resolve every A/AAAA record through Android's selected non-VPN Network. `InetAddress` and
     * Tokio's system resolver may be captured by the retained TUN during reconnect, creating
     * an infinite DNS/reconnect loop. Network.getAllByName is explicitly bound to the physical
     * link. Rotate the stable answer set between generations so UDP (whose connect is local and
     * cannot prove reachability) also fails over after a dead first address.
     */
    private suspend fun resolvePhysicalCarrierAddresses(
        config: VpnConfig,
        generation: Int,
        selected: Network,
        stillCurrent: () -> Boolean,
    ): List<String> = withContext(Dispatchers.IO) {
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: throw IllegalStateException("ConnectivityManager is unavailable")
        check(stillCurrent() && usableCarrierNetwork(cm, selected)) {
            "No physical network is available for carrier DNS on the selected path"
        }
        val timeoutMs = config.connectionTimeoutSecs.coerceIn(1, 30) * 1000L
        val key = "${selected.networkHandle}:${config.serverAddress}"
        val request = synchronized(carrierDnsLock) {
            carrierDnsRequests.entries.removeAll { (requestKey, request) ->
                requestKey != key && request.future.isDone
            }
            carrierDnsRequests[key] ?: run {
                if (carrierDnsRequests.size >= MAX_CARRIER_DNS_REQUESTS) {
                    throw IllegalStateException(
                        "Too many physical-network DNS lookups are still blocked; " +
                            "cannot resolve ${config.serverAddress} on the current network",
                    )
                }
                CarrierDnsRequest(
                    key = key,
                    deadlineAt = SystemClock.elapsedRealtime() + timeoutMs,
                    future = carrierDnsExecutor.submit<List<String>> {
                        selected.getAllByName(config.serverAddress)
                            .filter { address ->
                                address is Inet4Address ||
                                    (address is Inet6Address && !address.isLinkLocalAddress)
                            }
                            .mapNotNull { it.hostAddress }
                            .distinct()
                    },
                ).also { carrierDnsRequests[key] = it }
            }
        }
        val addresses = try {
            awaitCarrierLookup(request.future, request.deadlineAt, SystemClock::elapsedRealtime, stillCurrent)
        } catch (error: TimeoutException) {
            // Do not call Future.cancel(): getAllByName ignores interruption on affected
            // Android builds, while Future would still become isDone immediately and let a
            // retry create another stuck worker. Retain this keyed request until it really
            // completes so the resolver population stays bounded.
            throw IllegalStateException(
                "Timed out resolving ${config.serverAddress} on the physical network",
                error,
            )
        } finally {
            if (request.future.isDone) {
                synchronized(carrierDnsLock) {
                    if (carrierDnsRequests[request.key] === request) {
                        carrierDnsRequests.remove(request.key)
                    }
                }
            }
        }
        if (addresses.isEmpty()) {
            throw IllegalStateException(
                "${config.serverAddress} has no usable IPv4 or IPv6 address on the physical network",
            )
        }
        val offset = Math.floorMod(generation, addresses.size)
        addresses.drop(offset) + addresses.take(offset)
    }

    private suspend fun connectWithRetry(config: VpnConfig) {
        var attempt = 0L
        var carrierGeneration = 0
        val baseMs = config.reconnectBaseDelaySecs * 1000
        val maxMs = config.reconnectMaxDelaySecs * 1000
        var lastAttemptStart = 0L
        var firstAttempt = true        // very first connect: no reconnect gating / delay / status change
        // Why the loop gave up, for the give-up broadcast below; null = still running / cancelled.
        var giveUpReason: String? = null
        // THIS coroutine's own liveness, not the service field. `coroutineScope?.isActive` read
        // the SERVICE field, which teardown() nulls and startVpn() immediately replaces — so a
        // cancelled retry loop that was still parked in a blocking JNI call looked at the NEW
        // scope, decided it was alive, and carried on operating on the new session's state.
        // (Audit 2026-07-27, M3)
        while (currentCoroutineContext().isActive) {
            try {
                // Check the budget before parking for a carrier. Offline waiting must not
                // keep a disabled/exhausted session alive or erase previous failed attempts.
                val retryData = org.json.JSONObject()
                        .put("attempt", attempt).put("enabled", config.reconnectEnabled)
                        .put("max_retries", config.reconnectMaxRetries)
                        .put("base", baseMs).put("cap", maxMs)
                        .put("elapsed_ms", SystemClock.elapsedRealtime() - lastAttemptStart)
                val decision = if (firstAttempt) null else
                    ConfigCore.policy("retry_decision", retryData).getJSONObject("value")
                val reason = decision?.takeUnless { it.isNull("reason") }?.getString("reason")
                if (reason != null) {
                    giveUpReason = if (reason == "disabled") "Reconnect is disabled — giving up"
                        else "Max reconnect retries (${config.reconnectMaxRetries}) reached — giving up"
                    broadcastLog(giveUpReason)
                    break
                }
                if (!firstAttempt) broadcastStatus(STATUS_CONNECTING)
                val resumedFromOffline = awaitUsableCarrier()
                if (!firstAttempt) {
                    showNotification(s(R.string.notif_reconnecting, attempt.coerceAtLeast(1)))
                    // Carrier restoration bypasses the stale delay, but retains the retry budget.
                    val readyDecision = if (resumedFromOffline) ConfigCore.policy("retry_decision",
                        retryData.put("carrier_restored", true)
                            .put("elapsed_ms", SystemClock.elapsedRealtime() - lastAttemptStart)
                    ).getJSONObject("value") else decision!!
                    val delayMs = readyDecision.getLong("delay_ms")
                    broadcastLog("Reconnect attempt ${attempt.coerceAtLeast(1)} in ${"%.1f".format(delayMs / 1000.0)}s")
                    delay(delayMs)
                }
                firstAttempt = false
                lastAttemptStart = SystemClock.elapsedRealtime()
                attemptConnectedAt = -1L
                attemptEndedAt = -1L
                // The native generation owns its carriers; stop/free cancellation is the only
                // cross-thread teardown path.
                // The pump may deliver the final security event just after runTransport
                // returns. Consume it instead of erasing it in the next generation.
                nativeFatalError?.let { fatal ->
                    nativeFatalError = null
                    throw fatal
                }
                // Only an active connection attempt needs a wake lock. Carrier
                // waits and retry backoff above can last indefinitely.
                acquireTunnelWakeLock()
                try {
                    runNativeTransport(config, carrierGeneration++)
                } finally {
                    releaseTunnelWakeLock()
                }
                broadcastLog("Connection closed cleanly")
                if (userRequestedDisconnect) break
                val forced = forcedReconnectInFlight
                forcedReconnectInFlight = false
                attempt = nextAttempt(attempt, forced)
            } catch (e: kotlinx.coroutines.CancellationException) {
                // Genuine cancellation (user disconnect / service stop) — never
                // treat as a retryable error, or the loop spins on delay() which
                // re-throws CancellationException immediately.
                throw e
            } catch (e: ServerKickException) {
                giveUpReason = e.message ?: "Session terminated by server"
                broadcastLog("Server stopped reconnect: $giveUpReason")
                break
            } catch (e: SecurityException) {
                broadcastLog("[SECURITY] ${e.message}", level = "error")
                stopVpn(e.message ?: "VPN permission denied")
                return
            } catch (e: Exception) {
                // Our OWN context, not the service scope — see the loop condition. A blocking
                // native generation may return only after its stop token is observed; reading
                // the service field here made a cancelled attempt log an
                // alarming ERR and keep retrying against the new session. (Audit 2026-07-27, M3)
                if (!currentCoroutineContext().isActive) break
                val forced = forcedReconnectInFlight
                if (forced) {
                    // We stopped the native generation ourselves for a network change; the
                    // "Network changed — reconnecting" line already told the user. Do not
                    // surface its completion error as another ERR.
                    forcedReconnectInFlight = false
                } else {
                    broadcastLog("ERR: [${e.javaClass.simpleName}] ${e.message}", level = "error")
                    var cause = e.cause
                    while (cause != null) { broadcastLog("  <- ${cause.message}", level = "error"); cause = cause.cause }
                }
                attempt = nextAttempt(attempt, forced)
                // Keep the Java TUN descriptor open across backoff so routing remains
                // captured fail-closed; stop only the native transport generation.
                runCatching { transportCore?.stop() }
            }
        }
        // We are out of the retry loop.
        //
        // If our own coroutine was cancelled, the teardown belongs to whoever cancelled us
        // (stopVpn, or a startVpn that already replaced this session) — running it here would
        // dismantle the NEW session. (Audit 2026-07-27, M3)
        if (!currentCoroutineContext().isActive) return
        // Full teardown on EVERY exit, user disconnect or give-up alike. The give-up path used
        // to run only partial transport cleanup: the PARTIAL_WAKE_LOCK (taken without a timeout) was
        // held forever, stopForeground never ran, and the last status broadcast was still
        // CONNECTING — so the notification, the Quick Settings tile and the UI all sat on
        // "Reconnecting…" over a service that had stopped trying, until the user force-stopped
        // the app. (Audit 2026-07-27, B4)
        // Reconnect was disabled or max-retries ran out — preserve that as the terminal
        // status, but publish it only after the native runner has released its TUN.
        stopVpn(if (!userRequestedDisconnect) giveUpReason ?: "Connection lost" else null)
    }

    /** Cancel the native generation, then wait until it has released the TUN. */
    private suspend fun teardownAndWait(keepNetworkObserver: Boolean = false) {
        if (!keepNetworkObserver) unregisterNetworkCallback()
        unregisterScreenReceiver()

        roamingUpdateJob?.cancel()
        roamingUpdateJob = null
        cancelCarrierReplacementWait()
        val (core, runner) = synchronized(this) {
            activePlanGeneration = 0L
            vpnPublicationJob?.cancel()
            vpnPublicationJob = null
            pathUpdateSequence.set(0)
            val core = transportCore
            val runner = transportJob
            runCatching { core?.stop() }
            supervisor?.cancel()

            // Detach under the same monitor as plan establishment. Native owns a duplicate
            // until the runner exits; do not announce DISCONNECTED before the join below.
            try { vpnInterface?.close() } catch (_: Exception) {}
            vpnInterface = null
            activeTunFingerprint = null
            core to runner
        }

        if (runner != null) {
            val stoppedPromptly = withTimeoutOrNull(NATIVE_TEARDOWN_WARN_MS) {
                runner.join()
                true
            } == true
            if (!stoppedPromptly) {
                Log.w(
                    "VpnSvc",
                    "Native transport teardown exceeded ${NATIVE_TEARDOWN_WARN_MS}ms; waiting for TUN release"
                )
                runner.join()
            }
        }

        try { core?.close() } catch (error: Exception) {
            Log.w("VpnSvc", "Shared transport core teardown failed: ${error.message}")
        }
        transportJob = null
        transportCore = null
        supervisor = null
        coroutineScope = null
        activeConfig = null
        nativeFatalError = null
    }

    // ── physical-network change: soft roam or reconnect fallback ────────────
    /** Register an UNDERLYING-network watcher. When the underlying network changes
     *  (Wi-Fi <-> mobile) AFTER we are connected, submit a candidate to a feature TCP core.
     *  If the loaded core/transport does not support path transactions, stop the native
     *  generation so the retry loop reconnects on the new network at once instead of waiting
     *  for its dead-connection timeout.
     *
     *  Must NOT watch the default network / must exclude VPN: when we establish, our
     *  own tun becomes the default network, and watching it makes the tunnel's own
     *  bring-up look like a "network change" → immediate reconnect loop (even on a
     *  stable LAN). The NetworkRequest requires NOT_VPN and onAvailable also skips
     *  TRANSPORT_VPN, so our tun is never treated as a network change.
     *
     *  (Audit 2026-07-27, M2) It must equally not watch EVERY network. A plain
     *  `registerNetworkCallback(INTERNET + NOT_VPN)` fires for every matching network on the
     *  device, and the old `prev != network` test read any newly-appearing one as an
     *  underlying switch: a phone parked on stable Wi-Fi with mobile data on tore its tunnel
     *  down and re-handshaked every time the cell radio re-registered (lift, basement,
     *  train) — while the default route never moved. The mirror case was worse: losing Wi-Fi
     *  while LTE is ALREADY up produces no onAvailable at all, and onLost was not
     *  implemented, so the one switch that really matters was noticed only by rxDead, ≥30 s
     *  later. API 31+ therefore uses registerBestMatchingNetworkCallback, whose onAvailable
     *  means "the best match CHANGED"; older releases (minSdk is 28) fall back to tracking
     *  the set of candidates, recovering on loss and preferring a validated Wi-Fi/Ethernet
     *  carrier over cellular without reacting to equivalent secondary-radio registrations.
     *  registerDefaultNetworkCallback is deliberately NOT the fallback: a VPN app is subject
     *  to its own VPN, so once we establish, our default network IS the tun. */
    @Synchronized
    private fun dispatchNetworkCallback(owner: ConnectivityManager.NetworkCallback, action: () -> Unit) {
        // Unregister/replacement cannot retract a callback that was already queued. Check its
        // owner under the lifecycle monitor before touching carrier or trusted-Wi-Fi state.
        // Intentional trusted pause keeps this observer alive while its runner is joined.
        if (netCallback !== owner || (stopping && !trustedPauseInFlight)) return
        action()
    }

    @Synchronized
    private fun registerNetworkCallback(): Boolean {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: run {
            broadcastLog("network callback unavailable: ConnectivityManager missing")
            return false
        }
        // NOT_VPN → our own tun is never reported (else it self-triggers a reconnect
        // loop right after connecting); INTERNET → ignore transient link-only networks.
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val bestMatching = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val snapshots = AndroidCarrierSnapshots<Network, NetworkCapabilities, LinkProperties>()
        fun preferObservedCarrier(network: Network): Boolean = preferCarrierNetwork(
            cm, network, currentNetwork, snapshots[network], currentNetwork?.let { snapshots[it] },
        )
        fun handleAvailable(network: Network, snapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = snapshots[network]) {
            carrierGate.signalChange()
            // Belt-and-suspenders: never react to our own VPN tun (the NOT_VPN
            // request should already exclude it).
            val caps = snapshot?.capabilities ?: cm.getNetworkCapabilities(network)
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            if (!usableCarrierNetwork(cm, network, snapshot)) return
            val replacementAfterLoss = waitingForCarrierReplacement.getAndSet(false)
            if (replacementAfterLoss) {
                carrierReplacementSequence.incrementAndGet()
                carrierReplacementJob?.cancel()
                carrierReplacementJob = null
            }
            val enteringTrustedWifi = shouldPauseForTrustedNetwork(caps)
            val prev = currentNetwork
            if (bestMatching) {
                // Best-matching callback: every onAvailable IS a change of the best
                // (non-VPN, internet-capable) network — i.e. of the link we ride on.
                currentNetwork = network
                networkSignatures[network] = physicalNetworkSignature(cm, network, snapshot)
                networkSignatures.retainOnly(network)
                snapshots.retainOnly(network)
                if (AndroidRoamingPolicy.availableNetworkAction(
                        hadCurrentNetwork = prev != null,
                        waitingForReplacement = replacementAfterLoss,
                        networkChanged = prev != network,
                        enteringTrustedWifi = enteringTrustedWifi,
                    ) == AndroidRoamingPolicy.AvailableNetworkAction.ROAM
                ) {
                    switchedNetwork(
                        "Network changed",
                        carrierWasLost = replacementAfterLoss,
                    )
                }
                reevaluateTrustedWifi(caps)
                return
            }
            // Pre-31 observes every candidate. A newly validated Wi-Fi can supersede LTE
            // without waiting for LTE to disappear; an equivalent secondary carrier cannot.
            if (prev == network || preferObservedCarrier(network)) {
                currentNetwork = network
                networkSignatures[network] = physicalNetworkSignature(cm, network, snapshot)
                if (AndroidRoamingPolicy.availableNetworkAction(
                        hadCurrentNetwork = prev != null,
                        waitingForReplacement = replacementAfterLoss,
                        networkChanged = prev != network,
                        enteringTrustedWifi = enteringTrustedWifi,
                    ) == AndroidRoamingPolicy.AvailableNetworkAction.ROAM
                ) {
                    switchedNetwork(
                        "Network changed",
                        carrierWasLost = replacementAfterLoss,
                    )
                }
            }
            if (network == currentNetwork) reevaluateTrustedWifi(caps)
        }

        fun handleCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val snapshot = snapshots.capabilities(network, NetworkCapabilities(caps), currentNetwork)
            // Same-Network suspended -> resumed is a readiness event even while CONNECTING.
            carrierGate.signalChange()
            if ((waitingForCarrierReplacement.get() ||
                    (network != currentNetwork &&
                        (bestMatching || preferObservedCarrier(network)))) &&
                usableCarrierNetwork(cm, network, snapshot)
            ) {
                handleAvailable(network, snapshot)
                return
            }
            if (!TrustedWifiPolicy.shouldEvaluateCallback(network == currentNetwork)) return
            reevaluateTrustedWifi(caps)
            if (shouldPauseForTrustedNetwork(caps)) return
            underlyingNetworkStateChanged(cm, network, "Network capabilities changed", snapshot)
        }

        fun handleLinkPropertiesChanged(network: Network, links: LinkProperties) {
            // Treat the callback's LinkProperties as read-only; its copy constructor is not
            // part of the public SDK. The service never mutates this object or its lists.
            val snapshot = snapshots.links(network, links, currentNetwork)
            carrierGate.signalChange()
            if ((waitingForCarrierReplacement.get() ||
                    (network != currentNetwork &&
                        (bestMatching || preferObservedCarrier(network)))) &&
                usableCarrierNetwork(cm, network, snapshot)
            ) {
                handleAvailable(network, snapshot)
                return
            }
            underlyingNetworkStateChanged(cm, network, "Network link properties changed", snapshot)
        }

        fun handleLost(network: Network) {
            carrierGate.signalChange()
            networkSignatures.remove(network)
            snapshots.remove(network)
            // Only the link we are actually on matters; any other one going away is
            // none of our business.
            if (network != currentNetwork) return
            // Pre-31 we may already know a replacement (LTE that was up all along) —
            // adopt it so the retry loop lands there immediately instead of waiting
            // out rxDead. On 31+ a replacement may already be present in allNetworks before
            // its best-matching onAvailable callback is delivered. Adopt it synchronously so
            // the roaming core can make a candidate instead of forcing a full reconnect in
            // that callback gap.
            val replacement = firstUsableCarrierNetwork(cm, excluding = network)
            currentNetwork = replacement
            if (replacement != null) {
                val replacementCaps = cm.getNetworkCapabilities(replacement)
                val enteringTrustedWifi = shouldPauseForTrustedNetwork(replacementCaps)
                if (!enteringTrustedWifi) {
                    switchedNetwork("Network lost", carrierWasLost = true)
                }
                replacementCaps?.let(::reevaluateTrustedWifi)
            } else {
                val waitScope = coroutineScope
                val shouldWait = AndroidRoamingPolicy.shouldWaitForReplacement(
                    connected = liveStatus == STATUS_CONNECTED,
                    generation = activePlanGeneration,
                    hasServiceScope = waitScope != null,
                    replacementAvailable = false,
                )
                if (shouldWait && waitScope != null) {
                    roamingUpdateJob?.cancel()
                    roamingUpdateJob = null
                    declareNoUnderlyingNetwork()
                    carrierReplacementJob?.cancel()
                    val waitSequence = carrierReplacementSequence.incrementAndGet()
                    val attempt = activeCarrierAttempt
                    waitingForCarrierReplacement.set(true)
                    carrierReplacementJob = waitScope.launch(Dispatchers.IO) {
                        val deadline =
                            SystemClock.elapsedRealtime() + CARRIER_REPLACEMENT_WAIT_MS
                        while (currentCoroutineContext().isActive &&
                            carrierReplacementSequence.get() == waitSequence &&
                            waitingForCarrierReplacement.get()
                        ) {
                            val lateReplacement =
                                firstUsableCarrierNetwork(cm, excluding = network)
                            if (lateReplacement != null &&
                                waitingForCarrierReplacement.compareAndSet(true, false)
                            ) {
                                carrierReplacementJob = null
                                if (carrierReplacementSequence.get() != waitSequence) return@launch
                                currentNetwork = lateReplacement
                                networkSignatures[lateReplacement] =
                                    physicalNetworkSignature(cm, lateReplacement)
                                val caps = cm.getNetworkCapabilities(lateReplacement)
                                val enteringTrustedWifi = shouldPauseForTrustedNetwork(caps)
                                if (!enteringTrustedWifi) {
                                    switchedNetwork(
                                        "Replacement network discovered",
                                        carrierWasLost = true,
                                    )
                                }
                                caps?.let(::reevaluateTrustedWifi)
                                return@launch
                            }
                            if (SystemClock.elapsedRealtime() >= deadline) break
                            delay(250)
                        }
                        if (carrierReplacementSequence.get() != waitSequence ||
                            !waitingForCarrierReplacement.compareAndSet(true, false)
                        ) {
                            return@launch
                        }
                        carrierReplacementJob = null
                        if (liveStatus == STATUS_CONNECTED) {
                            broadcastLog(
                                "Replacement network did not appear within " +
                                    "${CARRIER_REPLACEMENT_WAIT_MS / 1000}s — using full reconnect"
                            )
                            forceReconnect(attempt)
                        }
                    }
                    broadcastLog("Network lost — waiting for a replacement carrier")
                } else {
                    switchedNetwork("Network lost")
                }
            }
        }

        // Android 12+ strips location-sensitive fields (including WifiInfo.ssid) from
        // callback capabilities unless this flag is requested explicitly. The synchronous
        // WifiManager fallback may appear to work while MainActivity is visible, then return
        // <unknown ssid> after the task is removed. Keep the flagged constructor behind its
        // API gate so API 28-30 never resolve a constructor that does not exist there.
        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(
                ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO,
            ) {
                override fun onAvailable(network: Network) =
                    dispatchNetworkCallback(this) { handleAvailable(network) }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    dispatchNetworkCallback(this) { handleCapabilitiesChanged(network, caps) }
                override fun onLinkPropertiesChanged(
                    network: Network,
                    linkProperties: android.net.LinkProperties,
                ) = dispatchNetworkCallback(this) { handleLinkPropertiesChanged(network, linkProperties) }
                override fun onLost(network: Network) =
                    dispatchNetworkCallback(this) { handleLost(network) }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) =
                    dispatchNetworkCallback(this) { handleAvailable(network) }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    dispatchNetworkCallback(this) { handleCapabilitiesChanged(network, caps) }
                override fun onLinkPropertiesChanged(
                    network: Network,
                    linkProperties: android.net.LinkProperties,
                ) = dispatchNetworkCallback(this) { handleLinkPropertiesChanged(network, linkProperties) }
                override fun onLost(network: Network) =
                    dispatchNetworkCallback(this) { handleLost(network) }
            }
        }
        currentNetwork = null
        // Pre-31 seed: we are called from startVpn BEFORE establish(), so at THIS moment the
        // app's active network really is the underlying default (afterwards it is our own
        // tun, which is why we can't just keep asking). Without the seed the fallback path
        // adopts whichever candidate happens to call back first — often the cell radio while
        // the phone is really on Wi-Fi — and would then miss the Wi-Fi loss it exists to
        // catch. (Audit 2026-07-27, M2)
        if (!bestMatching) {
            val active = try { cm.activeNetwork } catch (_: Exception) { null }
            val activeCaps = active?.let { cm.getNetworkCapabilities(it) }
            if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                currentNetwork = active
                if (usableCarrierNetwork(cm, active)) carrierGate.signalChange()
            }
        }
        netCallback = cb
        try {
            if (bestMatching) {
                cm.registerBestMatchingNetworkCallback(
                    req, cb, android.os.Handler(android.os.Looper.getMainLooper())
                )
            } else {
                cm.registerNetworkCallback(req, cb)
            }
        } catch (e: Exception) {
            broadcastLog("network callback unavailable: ${e.message}"); netCallback = null
            return false
        }
        return true
    }

    /** A Network object can survive screen-off, DHCP renewal and Wi-Fi reassociation. Watching
     * only onAvailable/onLost misses exactly that case: the native socket remains tied to a dead
     * path until heartbeat timeout. Compare stable link facts (addresses/routes/DNS and the
     * validated/suspended capabilities), excluding RSSI/bandwidth noise. */
    private fun underlyingNetworkStateChanged(
        cm: ConnectivityManager,
        network: Network,
        why: String,
        snapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
    ) {
        if (network != currentNetwork) return
        val next = physicalNetworkSignature(cm, network, snapshot)
        val previous = networkSignatures[network] ?: return
        if (previous == next) return
        // Going into Android's suspended state is not a usable reconnect target: wait for
        // NOT_SUSPENDED (or the screen-on settling path) before replacing the generation,
        // otherwise screen-off itself starts a backoff loop while Wi-Fi sleeps.
        //
        // Crucially, do NOT record `next` on the way out. Storing a signature we did not act
        // on destroys the only evidence that the link changed: the later NOT_SUSPENDED event
        // then compares the new signature against itself and sees no change, and so does the
        // screen-on path — which is how a phone that changed networks while asleep came back
        // to "same network, keeping the tunnel" and sat on a dead link. The baseline must stay
        // at the last state we actually reconnected onto.
        val caps = snapshot?.capabilities ?: cm.getNetworkCapabilities(network)
        if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) != true) return
        networkSignatures[network] = next
        if (next.isMtuOnlyChange(previous)) {
            reportCarrierMtuChange(previous, next)
            return
        }
        switchedNetwork(why)
    }

    /** A link we could actually reach the server over: not our own tun, and internet-capable. */
    private fun usableCarrierNetwork(
        cm: ConnectivityManager,
        network: Network,
        snapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
    ): Boolean {
        val caps = snapshot?.capabilities ?: try { cm.getNetworkCapabilities(network) } catch (_: Exception) { null }
        val links = snapshot?.links ?: try { cm.getLinkProperties(network) } catch (_: Exception) { null }
        val hasUsableAddress = links?.linkAddresses?.any { isUsableCarrierSourceAddress(it.address) } == true
        return caps != null
            && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
            && hasUsableAddress
    }

    private fun carrierPreference(
        cm: ConnectivityManager,
        network: Network,
        snapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
    ): AndroidCarrierPreference {
        val caps = snapshot?.capabilities ?: runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        return AndroidCarrierPreference(
            usable = usableCarrierNetwork(cm, network, snapshot),
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            kind = when {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> AndroidCarrierKind.ETHERNET
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> AndroidCarrierKind.WIFI
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> AndroidCarrierKind.CELLULAR
                else -> AndroidCarrierKind.OTHER
            },
        )
    }

    private fun preferCarrierNetwork(
        cm: ConnectivityManager,
        candidate: Network,
        current: Network?,
        candidateSnapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
        currentSnapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
    ): Boolean =
        AndroidCarrierPreferencePolicy.shouldReplace(
            current = current?.let { carrierPreference(cm, it, currentSnapshot) },
            candidate = carrierPreference(cm, candidate, candidateSnapshot),
        )

    /** Last-resort lookup when the tracked network is gone: prefer a validated link, but take
     *  an unvalidated one over failing the attempt outright — captive portals and networks
     *  that have not finished probing still carry our UDP fine. */
    private fun firstUsableCarrierNetwork(
        cm: ConnectivityManager,
        excluding: Network? = null,
    ): Network? {
        val candidates = try {
            @Suppress("DEPRECATION")
            cm.allNetworks.filter { it != excluding && usableCarrierNetwork(cm, it) }
        } catch (_: Exception) {
            return null
        }
        return AndroidCarrierPreferencePolicy.bestOf(candidates) { carrierPreference(cm, it) }
    }

    /**
     * Select one concrete non-VPN carrier and retain it for DNS, socket binding and the
     * VpnService underlying-network declaration. Merely calling protect(fd) excludes the
     * carrier from the TUN; it does not pin a Wi-Fi/LTE path on a multi-homed device.
     */
    private fun selectPhysicalCarrierNetwork(cm: ConnectivityManager): Network? {
        val tracked = currentNetwork?.takeIf { usableCarrierNetwork(cm, it) }
        // A missed pre-31 capability callback must not pin every future attempt to LTE.
        val preferred = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) firstUsableCarrierNetwork(cm) else null
        if (tracked != null && (preferred == null || !preferCarrierNetwork(cm, preferred, tracked))) return tracked
        val active = runCatching { cm.activeNetwork }.getOrNull()
            ?.takeIf { usableCarrierNetwork(cm, it) }
        val candidate = AndroidCarrierPreferencePolicy.bestOf(listOfNotNull(active, preferred)) {
            carrierPreference(cm, it)
        }
            ?: firstUsableCarrierNetwork(cm)
            ?: return null
        synchronized(this) {
            currentNetwork?.takeIf { usableCarrierNetwork(cm, it) }?.let {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S || !preferCarrierNetwork(cm, candidate, it)) return it
            }
            currentNetwork = candidate
            networkSignatures.putIfAbsent(candidate, physicalNetworkSignature(cm, candidate))
            return candidate
        }
    }

    /**
     * Park the reconnect loop while no physical network can carry Qeli. Keeping the Java TUN
     * open preserves fail-closed capture, while avoiding doomed handshakes and a stale
     * exponential delay after Android reports that Wi-Fi/LTE is usable again.
     *
     * @return true when this call actually waited; the caller then skips its old backoff.
     */
    private suspend fun awaitUsableCarrier(): Boolean {
        val waited = carrierGate.awaitUsable(
            isUsable = {
                val cm = getSystemService(ConnectivityManager::class.java)
                    ?: throw IllegalStateException("ConnectivityManager is unavailable")
                selectPhysicalCarrierNetwork(cm) != null
            },
            onWaiting = {
                declareNoUnderlyingNetwork()
                broadcastStatus(STATUS_CONNECTING)
                showNotification("Waiting for Wi-Fi or mobile network")
                broadcastLog(
                    "No usable physical network; reconnect parked until a carrier appears"
                )
            },
        )
        if (waited) {
            broadcastLog("Physical network available; reconnecting immediately")
        }
        return waited
    }

    /**
     * The core asks before connect(), while the descriptor is still unconnected. Protect the
     * socket from the VPN and bind the same open file description to the selected carrier.
     * ParcelFileDescriptor.fromFd duplicates the descriptor; closing the wrapper cannot close
     * Rust's original fd. When a fail-closed TUN is retained during reconnect, update its live
     * declaration only after the replacement socket has actually been bound.
     */
    private fun bindProtectedCandidateSocket(network: Network, fd: Int): Boolean {
        return try {
            ParcelFileDescriptor.fromFd(fd).use { duplicate ->
                network.bindSocket(duplicate.fileDescriptor)
            }
            check(protect(fd)) { "VpnService.protect rejected the candidate socket" }
            true
        } catch (error: Exception) {
            Log.w(
                "VpnSvc",
                "Could not bind/protect candidate socket on network ${network.networkHandle}: " +
                    error.message,
            )
            false
        }
    }

    @Synchronized
    private fun protectAndBindCarrierSocket(core: TransportCore, fd: Int): Boolean {
        // A polled protect request may outlive cancellation or replacement of its owner.
        // Serialize each attempt with stop/revoke/plan application, before any carrier or
        // socket mutation. Retry sleeps and the JNI acknowledgement remain outside the lock.
        if (stopping || transportCore !== core || activeConfig == null) return false
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val network = usableAttemptNetwork(cm) ?: return false
        if (!bindProtectedCandidateSocket(network, fd)) return false
        return try {
            if (vpnInterface != null && !setUnderlyingNetworks(arrayOf(network))) {
                throw IllegalStateException("Android rejected the live underlying network")
            }
            true
        } catch (error: Exception) {
            Log.w(
                "VpnSvc",
                "Could not publish underlying network ${network.networkHandle}: " +
                    error.message,
            )
            false
        }
    }

    /** DNS, socket protection and tunnel publication all use the same physical network. */
    private fun usableAttemptNetwork(cm: ConnectivityManager): Network? {
        val attempt = activeCarrierAttempt ?: return null
        if (attempt.invalidated) return null
        return attempt.network.takeIf { usableCarrierNetwork(cm, it) }
    }

    /** During teardown or a carrier handoff, tell Android that the retained fail-closed TUN
     * currently has no usable upstream. This prevents the OS from attributing it to the dead
     * path while the core is between generations. */
    private fun declareNoUnderlyingNetwork() {
        if (vpnInterface == null) return
        runCatching { setUnderlyingNetworks(emptyArray()) }
            .onFailure { Log.w("VpnSvc", "Could not clear underlying networks: ${it.message}") }
    }

    private fun physicalNetworkSignature(
        cm: ConnectivityManager,
        network: Network,
        snapshot: AndroidCarrierSnapshot<NetworkCapabilities, LinkProperties>? = null,
    ): AndroidPhysicalNetworkSignature {
        val caps = snapshot?.capabilities ?: cm.getNetworkCapabilities(network)
        val links = snapshot?.links ?: cm.getLinkProperties(network)
        val transports = listOf(
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR,
            NetworkCapabilities.TRANSPORT_ETHERNET,
        ).filter { caps?.hasTransport(it) == true }.joinToString(",")
        val addresses = links?.linkAddresses?.map { it.toString() }?.sorted().orEmpty()
        val routes = links?.routes?.map { it.toString() }?.sorted().orEmpty()
        val dns = links?.dnsServers?.mapNotNull { it.hostAddress }?.sorted().orEmpty()
        val path = buildString {
            append(links?.interfaceName.orEmpty())
            append("|t=").append(transports)
            append("|validated=").append(caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true)
            append("|active=").append(caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) == true)
            append("|a=").append(addresses.joinToString(","))
            append("|r=").append(routes.joinToString(","))
            append("|d=").append(dns.joinToString(","))
        }
        // LinkProperties.getMtu() is public only from API 29; API 28 still supports
        // carrier observation, with an explicit unknown MTU instead of a hidden API call.
        val observedMtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) links?.mtu ?: 0 else 0
        return AndroidPhysicalNetworkSignature(path, observedMtu)
    }

    private fun reportCarrierMtuChange(previous: AndroidPhysicalNetworkSignature, next: AndroidPhysicalNetworkSignature) {
        // The ABI has no narrow MTU-reprobe input. A new roaming candidate would unnecessarily
        // replace a working socket/epoch. Runtime PMTU confirmation owns the UDP packet budget;
        // TCP owns its path MTU in the kernel. Do not infer either budget from this link hint.
        broadcastLog("Carrier link MTU changed ${previous.mtu} -> ${next.mtu}; keeping the current tunnel")
    }

    private fun registerScreenReceiver() {
        unregisterScreenReceiver()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenOffAt = SystemClock.elapsedRealtime()
                        wakeReconnectJob?.cancel()
                        debugLog("Screen turned off")
                    }
                    Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                        val sleptAt = screenOffAt
                        if (sleptAt == 0L) return
                        screenOffAt = 0L
                        val screenOffMs = SystemClock.elapsedRealtime() - sleptAt
                        debugLog("Screen turned on after ${screenOffMs / 1000}s")
                        scheduleWakeReconnect(screenOffMs)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(receiver, filter)
            }
            screenReceiver = receiver
        } catch (error: Exception) {
            broadcastLog("screen wake callback unavailable: ${error.message}")
        }
    }

    /** Calibrate once after publication; some servers or per-app policies never pass ICMP.
     * An unconfirmed gateway can prove a live path, but silence alone then proves nothing. */
    private fun prepareWakeProbe(
        scope: CoroutineScope,
        core: TransportCore,
        attempt: AndroidCarrierAttempt<Network>,
        plan: TransportCoreNetworkPlan,
        vpnNetworkHandle: Long,
    ) {
        clearWakeProbeSession()
        if (activeConfig?.reconnectEnabled != true || plan.tunnelGateway.isBlank()) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val session = WakeProbeSession(
            core, attempt, plan.generation, vpnNetworkHandle, plan.tunnelAddress, plan.tunnelGateway,
        )
        wakeProbeSession = session
        wakeCalibrationJob = scope.launch {
            if (!isCurrentWakeProbe(session)) return@launch
            val result = probeWakeGateway(cm, session, AndroidWakeCheck.PROBE_TIMEOUT_MS)
            if (isCurrentWakeProbe(session)) session.check.observe(result)
        }
    }

    private fun isCurrentWakeProbe(session: WakeProbeSession): Boolean =
        wakeProbeSession === session && !stopping && !userRequestedDisconnect &&
            !pausedByTrustedWifi && !trustedPauseInFlight && liveStatus == STATUS_CONNECTED &&
            transportCore === session.core && activeCarrierAttempt === session.attempt &&
            !session.attempt.invalidated && activePlanGeneration == session.generation

    private suspend fun probeWakeGateway(
        cm: ConnectivityManager,
        session: WakeProbeSession,
        timeoutMs: Int,
    ): TunnelEchoResult = TunnelPing.probe(
        cm, session.localIp, session.gateway, timeoutMs, session.vpnNetworkHandle,
    )

    @Synchronized
    private fun clearWakeProbeSession() {
        wakeProbeSession = null
        wakeCalibrationJob?.cancel()
        wakeCalibrationJob = null
    }

    /** A usable physical link does not prove that the *existing* carrier survived the nap. */
    private fun scheduleWakeReconnect(screenOffMs: Long) {
        // Wake also helps a reconnect already waiting for the same physical Network.
        carrierGate.signalChange()
        if (screenOffMs < 1_000L || liveStatus != STATUS_CONNECTED) return
        val sessionAtWake = wakeProbeSession
        wakeReconnectJob?.cancel()
        wakeReconnectJob = coroutineScope?.launch {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return@launch
            val deadline = SystemClock.elapsedRealtime() + 15_000L
            while (currentCoroutineContext().isActive && SystemClock.elapsedRealtime() < deadline) {
                val network = currentNetwork
                if (network != null && usableCarrierNetwork(cm, network)) break
                delay(250)
            }
            if (liveStatus == STATUS_CONNECTED) {
                val net = currentNetwork ?: return@launch
                // The screen-wake budget expiring does not make an APIPA-only link usable.
                // Network callbacks and transport liveness still handle a real outage.
                if (!usableCarrierNetwork(cm, net)) return@launch
                val signature = physicalNetworkSignature(cm, net)
                val before = networkSignatures[net]
                if (signature == before) {
                    if (screenOffMs >= AndroidWakeCheck.MIN_SCREEN_OFF_MS && sessionAtWake != null) {
                        checkWakeGateway(cm, sessionAtWake, net, signature, screenOffMs)
                        return@launch
                    }
                    broadcastLog(
                        "Device woke after ${screenOffMs / 1000}s screen-off — same network, " +
                            "keeping the tunnel"
                    )
                    return@launch
                }
                if (before != null && signature.isMtuOnlyChange(before)) {
                    networkSignatures[net] = signature
                    reportCarrierMtuChange(before, signature)
                    return@launch
                }
                // Adopt the signature we are about to reconnect onto, so the capability events
                // that follow the reconnect do not read as yet another change.
                networkSignatures[net] = signature
                switchedNetwork("Device woke after ${screenOffMs / 1000}s screen-off", wake = true)
            }
        }
    }

    private suspend fun checkWakeGateway(
        cm: ConnectivityManager,
        session: WakeProbeSession,
        network: Network,
        signature: AndroidPhysicalNetworkSignature,
        screenOffMs: Long,
    ) {
        val owner = currentCoroutineContext()[Job]
        val pathUpdateAtWake = pathUpdateSequence.get()
        fun current(): Boolean =
            owner?.isActive == true && screenOffAt == 0L && isCurrentWakeProbe(session) &&
                currentNetwork == network && session.attempt.network == network &&
                networkSignatures[network] == signature && pathUpdateSequence.get() == pathUpdateAtWake &&
                !waitingForCarrierReplacement.get() && roamingUpdateJob?.isActive != true
        if (!current()) return
        val result = session.check.afterWake(screenOffMs, ::current) { timeoutMs ->
            probeWakeGateway(cm, session, timeoutMs)
        }
        synchronized(this) {
            if (!current()) return
            val context = "Device woke after ${screenOffMs / 1000}s screen-off — same network"
            when (result) {
                AndroidWakeCheck.Decision.SKIP -> Unit
                AndroidWakeCheck.Decision.ALIVE ->
                    broadcastLog("$context, keeping the tunnel (VPN gateway replied)")
                AndroidWakeCheck.Decision.INCONCLUSIVE ->
                    broadcastLog("$context, keeping the tunnel (VPN gateway check inconclusive)")
                AndroidWakeCheck.Decision.RECOVER -> {
                    // Finish on the same path and generation that began the probe. A newer
                    // callback/reconnect owns recovery otherwise. Keep the existing fail-closed TUN.
                    if (!usableCarrierNetwork(cm, network) || physicalNetworkSignature(cm, network) != signature) {
                        return
                    }
                    switchedNetwork("$context, VPN gateway did not reply", wake = true)
                }
            }
        }
    }

    /** Capture this generation's established time before cleanup or UI changes. */
    private fun nextAttempt(attempt: Long, forced: Boolean): Long {
        val connectedAt = attemptConnectedAt
        val endedAt = attemptEndedAt.takeIf { it >= 0 } ?: SystemClock.elapsedRealtime()
        attemptConnectedAt = -1L
        attemptEndedAt = -1L
        val connectedMs = if (connectedAt < 0) 0L else
            (endedAt - connectedAt).coerceAtLeast(0)
        return ConfigCore.policy("next_attempt", org.json.JSONObject()
            .put("attempt", attempt).put("forced", forced)
            .put("established", connectedAt >= 0).put("connected_ms", connectedMs))
            .getLong("value")
    }

    private fun switchedNetwork(
        why: String,
        wake: Boolean = false,
        carrierWasLost: Boolean = false,
    ) {
        val attempt = activeCarrierAttempt ?: return
        if (liveStatus != STATUS_CONNECTED) {
            if (currentNetwork != attempt.network && forceReconnect(attempt)) {
                broadcastLog("$why — restarting an unfinished attempt on the replacement network")
            }
            return
        }
        if (scheduleRoamingUpdate(
                why = why,
                reason = if (wake) "wake" else "network_changed",
                settleDelayMs = AndroidRoamingPolicy.pathPreparationDelayMs(carrierWasLost),
            )
        ) return
        broadcastLog("$why — reconnecting on the current network")
        forceReconnect(attempt)
    }

    private fun scheduleRoamingUpdate(
        why: String,
        reason: String,
        expectedGeneration: Long? = null,
        reconnectOnFailure: Boolean = true,
        settleDelayMs: Long = AndroidRoamingPolicy.pathPreparationDelayMs(false),
    ): Boolean {
        val core = transportCore ?: return false
        val config = activeConfig ?: return false
        val attempt = activeCarrierAttempt ?: return false
        val generation = activePlanGeneration
        val network = currentNetwork ?: return false
        if (expectedGeneration != null && generation != expectedGeneration) return false
        val scope = coroutineScope ?: return false
        if (!AndroidRoamingPolicy.canSchedulePathUpdate(core.pathTransactionsEnabled, generation)) {
            return false
        }

        roamingUpdateJob?.cancel()
        roamingUpdateJob = scope.launch(Dispatchers.IO) {
            try {
                if (settleDelayMs > 0L) delay(settleDelayMs)
                submitRoamingPath(core, config, network, generation, reason)
            } catch (_: kotlinx.coroutines.CancellationException) {
                return@launch
            } catch (error: Throwable) {
                if (transportCore === core && activeCarrierAttempt === attempt &&
                    currentNetwork == network && activePlanGeneration == generation &&
                    liveStatus == STATUS_CONNECTED
                ) {
                    if (reconnectOnFailure) {
                        broadcastLog(
                            "$why — soft roaming failed (${error.message}); using full reconnect"
                        )
                        forceReconnect(attempt)
                    } else {
                        broadcastLog(
                            "$why — path refresh failed (${error.message}); " +
                                "the shared core will decide the reconnect fallback"
                        )
                    }
                }
            }
        }
        broadcastLog("$why — preparing a soft roaming path")
        return true
    }

    private suspend fun submitRoamingPath(
        core: TransportCore,
        config: VpnConfig,
        network: Network,
        generation: Long,
        reason: String,
    ) {
        val cm = getSystemService(ConnectivityManager::class.java)
            ?: throw IllegalStateException("ConnectivityManager is unavailable")
        check(currentNetwork == network && usableCarrierNetwork(cm, network)) {
            "physical network changed while preparing the candidate"
        }
        val links = cm.getLinkProperties(network)
            ?: throw IllegalStateException("candidate link properties are unavailable")
        val localAddresses = links.linkAddresses
            .map { it.address }
            .filter(::isUsableCarrierSourceAddress)
            .mapNotNull { InetAddress.getByAddress(it.address).hostAddress }
            .distinct()
            .take(16)
        check(localAddresses.isNotEmpty()) { "candidate network has no usable local address" }
        val resolvedAddresses = resolvePhysicalCarrierAddresses(
            config,
            generation = 0,
            selected = network,
        ) { currentNetwork == network && activePlanGeneration == generation }
        check(currentNetwork == network && activePlanGeneration == generation) {
            "candidate path was superseded during DNS resolution"
        }
        val interfaceIndex = links.interfaceName?.let { name ->
            runCatching { NetworkInterface.getByName(name)?.index }.getOrNull()
        }?.takeIf { it > 0 }
        val updateId = pathUpdateSequence.incrementAndGet()
        check(updateId > 0) { "path update id overflow" }
        val update = TransportCoreEventCodec.encodePathUpdate(
            generation = generation,
            updateId = updateId,
            platformPathId = "android:${network.networkHandle}",
            reason = reason,
            networkToken = network.networkHandle.toString(),
            interfaceIndex = interfaceIndex,
            localAddresses = localAddresses,
            resolvedAddresses = resolvedAddresses.take(16),
        )
        val candidateId = core.pathUpdate(update)
        debugLog(
            "Submitted Android roaming candidate $candidateId on network ${network.networkHandle}"
        )
    }

    private fun cancelCarrierReplacementWait() {
        waitingForCarrierReplacement.set(false)
        carrierReplacementSequence.incrementAndGet()
        carrierReplacementJob?.cancel()
        carrierReplacementJob = null
    }

    @Synchronized
    private fun unregisterNetworkCallback() {
        cancelCarrierReplacementWait()
        val cb = netCallback
        netCallback = null
        networkSignatures.clear()
        if (cb != null) {
            try { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) } catch (_: Exception) {}
        }
    }

    private fun unregisterScreenReceiver() {
        wakeReconnectJob?.cancel()
        wakeReconnectJob = null
        clearWakeProbeSession()
        screenOffAt = 0L
        val receiver = screenReceiver
        screenReceiver = null
        if (receiver != null) {
            try { unregisterReceiver(receiver) } catch (_: Exception) {}
        }
    }

    /** Cancel the live native generation (not the TUN) so the retry loop reconnects. Does NOT set
     *  userRequestedDisconnect, so the reconnect proceeds. */
    @Synchronized
    private fun forceReconnect(attempt: AndroidCarrierAttempt<Network>?): Boolean {
        if (stopping || userRequestedDisconnect || attempt == null || activeCarrierAttempt !== attempt) return false
        val core = transportCore ?: return false
        // Coalesce duplicate callbacks for this attempt, not for a wall-clock interval.
        if (!attempt.invalidate()) return false
        cancelCarrierReplacementWait()
        activePlanGeneration = 0L
        declareNoUnderlyingNetwork()
        forcedReconnectInFlight = true
        runCatching { core.stop() }
            .onFailure { broadcastLog("Network-change native stop failed: ${it.message}") }
        return true
    }

    @Synchronized
    private fun stopVpn(finalError: String? = null) {
        if (stopping) return
        if (!diagnosticSessionEndingLogged && diagnosticSessionId().isNotBlank()) {
            diagnosticSessionEndingLogged = true
            val reason = when {
                finalError != null -> finalError
                userRequestedDisconnect || !connectionDesired() -> "user disconnect"
                else -> "service stop"
            }
            broadcastLog(
                "=== VPN session ending: ${logValue(reason)} ===",
                level = if (finalError == null) "info" else "error",
            )
        }
        stopping = true
        if (transportCore != null || vpnInterface != null || transportJob?.isActive == true) {
            broadcastStatus(STATUS_DISCONNECTING)
            showNotification(s(R.string.disconnecting))
        }

        teardownJob = teardownScope.launch {
            teardownAndWait()
            releaseTunnelWakeLock()
            // NB: do NOT reset userRequestedDisconnect here — the retry loop may still
            // be unwinding and must see it as true so it does not reconnect. It is
            // reset in startVpn() on the next explicit Connect.
            liveIp = ""
            liveGateway = ""
            liveAddresses = ""
            liveConnectedAt = 0L
            // Clear the negotiated snapshot only after native teardown; until then the
            // system still owns a live VPN generation and its routes/DNS snapshot.
            liveDns = ""
            liveMtu = 0
            liveStreams = 1
            liveRoutes = 0
            liveLockdown = false
            livePushed = PushedFacts()
            pushedRoutesInstalled = -1
            liveBytesUp = 0L
            liveBytesDown = 0L
            pausedByTrustedWifi = false
            trustedPauseInFlight = false
            trustedWaitConfig = null
            trustedResumeJob?.cancel()
            liveTrustedSsid = ""

            withContext(Dispatchers.Main.immediate) {
                val reconfigure = synchronized(this@VpnServiceImpl) {
                    pendingReconfigureConfig.also { pendingReconfigureConfig = null }
                }
                if (reconfigure != null && finalError == null && connectionDesired()) {
                    // Native runner and TUN are fully drained. Keep the foreground controller;
                    // never weaken the active-generation guard or race a stopped service instance.
                    teardownJob = null
                    stopping = false
                    prepareDiagnosticSession("settings", redelivered = false)
                    startTrustedAware(reconfigure)
                    return@withContext
                }
                disarmRecoveryRecord()
                stopForeground(STOP_FOREGROUND_REMOVE)
                val logsCleared = finishDiagnosticSession(terminalError = finalError != null)
                if (finalError == null) {
                    broadcastStatus(STATUS_DISCONNECTED, logsCleared = logsCleared)
                } else {
                    broadcastStatus(STATUS_ERROR, finalError, logsCleared = logsCleared)
                }
                stopSelf()
            }
        }
    }

    private suspend fun finishDiagnosticSession(terminalError: Boolean): Boolean {
        val prefs = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
        diagnosticJournal.initializeRetention(prefs.getBoolean(MainActivity.PREF_RETAIN_ERROR_REPORT, false))
        // Error details must remain in the visible and persistent journal. The preference
        // applies to ordinary stops; it must not turn a failed Connect into an empty Log tab.
        val clearCurrent = !terminalError && prefs.getBoolean(MainActivity.PREF_CLEAR_LOG_ON_DISCONNECT,
            MainActivity.DEFAULT_CLEAR_LOG_ON_DISCONNECT)
        val completion = synchronized(diagnosticLogLock) {
            diagnosticLogClosed = true
            diagnosticJournal.finishSession(diagnosticSessionId(), terminalError, clearCurrent)
        }
        return try {
            if (withTimeoutOrNull(2_000) { completion.await(); true } == true) clearCurrent else {
                // Slow storage must not keep a fully stopped VPN stuck in DISCONNECTING.
                // The process-owned writer still completes its ordered cleanup in the background.
                Log.w("VpnSvc", "Diagnostic cleanup remains queued after VPN shutdown")
                false
            }
        } catch (error: Exception) {
            Log.w("VpnSvc", "Unable to finalize diagnostic journal", error)
            false
        }
    }

    private fun broadcastStatus(status: String, error: String? = null, logsCleared: Boolean = false) {
        val previous = liveStatus
        if (status != STATUS_STATS) {
            liveStatus = status
            if (status != STATUS_CONNECTED) {
                liveUpdatePrivatePath = false
                liveConnectionProperties = null
                liveDirectPeerActivity = null
            }
        }
        sendBroadcast(Intent(BROADCAST_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATUS, status)
            putExtra(EXTRA_LOG_EPOCH, diagnosticJournal.epoch)
            if (logsCleared) {
                putExtra(EXTRA_LOG_CLEARED, true)
            }
            error?.let { putExtra(EXTRA_ERROR, it) }
        })
        publishShortcutPhase(previous)
    }

    private fun publishShortcutPhase(previous: String) {
        if (previous != liveStatus) {
            sendBroadcast(Intent(BROADCAST_CONNECTION_PHASE).setPackage(packageName))
        }
    }

    private fun broadcastLog(msg: String, level: String = "info") = synchronized(diagnosticLogLock) {
        if (diagnosticLogClosed) return@synchronized
        val record = diagnosticJournal.append(msg, diagnosticSessionId(), level)
        val entry = record.entry
        when (entry.level) {
            "error" -> Log.e("VpnSvc", entry.message)
            "warn" -> Log.w("VpnSvc", entry.message)
            else -> Log.d("VpnSvc", entry.message)
        }
        sendBroadcast(Intent(BROADCAST_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_LOG, entry.message)
            putExtra(EXTRA_LOG_TIME_MS, entry.timestampMs)
            putExtra(EXTRA_LOG_SESSION_ID, entry.sessionId)
            putExtra(EXTRA_LOG_LEVEL, entry.level)
            putExtra(EXTRA_LOG_EPOCH, record.epoch)
            putExtra(EXTRA_LOG_SEQUENCE, record.sequence)
        })
    }

    private fun effectiveLogLevel(config: VpnConfig? = activeConfig): String {
        val prefs = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
        val configured = if (prefs.contains(MainActivity.PREF_LOG_LEVEL)) {
            prefs.getString(MainActivity.PREF_LOG_LEVEL, MainActivity.DEFAULT_LOG_LEVEL)
        } else {
            config?.loggingLevel
        }
        return configured?.lowercase()?.takeIf { it == "debug" || it == "trace" } ?: "info"
    }

    private fun detailedLog(config: VpnConfig? = activeConfig): Boolean =
        effectiveLogLevel(config) != "info"

    private fun debugLog(message: String) {
        if (detailedLog()) broadcastLog(message, level = effectiveLogLevel())
    }

    private fun logValue(value: String): String = value
        .asSequence()
        .filterNot { it.isISOControl() }
        .take(128)
        .joinToString("")
        .ifEmpty { "?" }

    private fun broadcastStats(upRate: Long, downRate: Long, upTotal: Long, downTotal: Long) {
        sendBroadcast(Intent(BROADCAST_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATUS, STATUS_STATS)
            putExtra(EXTRA_UP, upRate)
            putExtra(EXTRA_DOWN, downRate)
            putExtra(EXTRA_UP_TOTAL, upTotal)
            putExtra(EXTRA_DOWN_TOTAL, downTotal)
        })
    }

    /** Trust-on-first-use with persistence (parity with the Rust/desktop known_hosts):
     *  pin the server's static key on first sight (keyed by tcp://host:port or udp://host:port) and
     *  verify it on every later connect — a changed key throws SecurityException as a
     *  probable MITM instead of being silently accepted. Kept in private prefs (server
     *  public keys are not secrets). */
    /** Check a received key against an existing pin. Returns true when a pin exists
     *  and matches, false when the host is unknown; throws on a mismatch.
     *
     *  Split from [recordKnownHost] on purpose: checking must happen as early as
     *  possible (fail fast on a changed key), but RECORDING has to wait until the peer
     *  has proved it owns the key — see the call site. */
    private fun checkKnownHost(serverId: String, receivedHex: String): Boolean {
        val prefs = getSharedPreferences("qeli_known_hosts", Context.MODE_PRIVATE)
        return ServerIdentityPolicy.checkKnownHost(serverId, receivedHex) { prefs.getString(it, null) }
    }

    /** Persist a first-use pin. Call ONLY after the auth proof verified. */
    private fun recordKnownHost(serverId: String, receivedHex: String) {
        val persisted = getSharedPreferences("qeli_known_hosts", Context.MODE_PRIVATE)
            .edit().putString(serverId, receivedHex).commit()
        if (!persisted) {
            throw SecurityException("could not persist the proven server key for $serverId")
        }
        broadcastLog("Pinned server key for $serverId on first use (TOFU); a future change will abort as MITM")
    }

    /**
     * Load (or first-time generate + persist) this device's stable 16-byte id, kept
     * in SharedPreferences so it survives reinstalls of the VPN profile and reconnects.
     */
    private fun deviceId(): ByteArray {
        val prefs = getSharedPreferences("qeli_device", Context.MODE_PRIVATE)
        val stored = prefs.getString("device_id", null)
        if (stored != null && stored.length == 32) {
            try {
                val id = ByteArray(16) { stored.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
                // An all-zero id (corrupted prefs) would give every such device the
                // SAME identity, so their sessions would supersede each other; treat
                // it as corrupt and regenerate below.
                if (id.any { b -> b != 0.toByte() }) return id
            } catch (_: Exception) { /* corrupt -> regenerate below */ }
        }
        val id = ByteArray(16)
        SecureRandom().nextBytes(id)
        prefs.edit().putString("device_id", id.joinToString("") { "%02x".format(it) }).apply()
        return id
    }

    // ── Android TUN / route / DNS adapter ──

    /**
     * Debug-build runtime gate for the highest-risk Android adapter. Unlike JVM tests this
     * reaches VpnService.Builder.establish() on both a pre-33 and a current emulator in CI.
     * It covers split IPv4, full IPv4 with an exclusion/synthetic IPv6 sink, and full dual
     * stack. The service is non-exported and [onStartCommand] rejects this action in release.
     */
    private fun runDebugTunSelfTest() {
        val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
        val carrier = checkNotNull(selectPhysicalCarrierNetwork(cm)) {
            "No physical network is available for the VPN carrier self-test"
        }
        fun ipv4Address() = TransportCoreNetworkAddress(
            family = "ipv4",
            address = "10.71.0.2",
            prefixLength = 32,
            onLinkPrefixLength = 24,
            gateway = "10.71.0.1",
        )
        fun ipv6Address() = TransportCoreNetworkAddress(
            family = "ipv6",
            address = "fd71:71e1::2",
            prefixLength = 128,
            onLinkPrefixLength = 64,
            gateway = "fd71:71e1::1",
        )
        fun plan(fullTunnel: Boolean, dual: Boolean): TransportCoreNetworkPlan {
            val addresses = if (dual) listOf(ipv4Address(), ipv6Address()) else listOf(ipv4Address())
            val routes = buildList {
                add(TransportCoreNetworkRoute("10.72.0.0/16", "10.71.0.1", 10))
                if (dual) add(TransportCoreNetworkRoute("2001:db8:200::/64", "fd71:71e1::1", 10))
            }
            return TransportCoreNetworkPlan(
                generation = 1,
                familyMode = if (dual) "dual" else "ipv4",
                addresses = addresses,
                tunnelAddress = "10.71.0.2",
                prefixLength = 24,
                mtu = 1400,
                tunnelGateway = "10.71.0.1",
                routes = routes,
                pushedRoutes = routes.map { it.cidr },
                dnsServers = buildList {
                    add(TransportCoreNetworkDns("10.71.0.53", 53))
                    if (dual) add(TransportCoreNetworkDns("fd71:71e1::53", 53))
                },
                fullTunnel = fullTunnel,
                killSwitch = false,
                allowIpv4Leak = false,
                allowIpv6Leak = false,
                maxStreams = 1,
                adaptive = false,
                dataPlane = TransportCoreDataPlaneFacts(),
                connectionLog = emptyList(),
            )
        }

        val cases = listOf(
            VpnConfig(
                serverAddress = "vpn.invalid",
                port = 443,
                username = "selftest",
                password = "selftest",
                routingMode = "split-tunnel",
                addDefaultGateway = false,
            ) to plan(fullTunnel = false, dual = false),
            VpnConfig(
                serverAddress = "vpn.invalid",
                port = 443,
                username = "selftest",
                password = "selftest",
                excludeRoutes = listOf("203.0.113.0/24"),
            ) to plan(fullTunnel = true, dual = false),
            VpnConfig(
                serverAddress = "vpn.invalid",
                port = 443,
                username = "selftest",
                password = "selftest",
            ) to plan(fullTunnel = true, dual = true),
        )

        cases.forEachIndexed { index, (config, networkPlan) ->
            val tun = buildTunInterface(
                config, networkPlan, carrier, withIpv6 = true, allowLan = config.allowLan)
            try {
                check(tun.fd >= 0) { "case $index returned a closed TUN descriptor" }
            } finally {
                tun.close()
            }
        }
    }

    private fun setupTunInterface(
        config: VpnConfig,
        plan: TransportCoreNetworkPlan,
    ): TunAttachment {
        // Some devices/ROMs reject the IPv6 capture address (fd00:71e1::1/128) at
        // establish() with "Cannot set address" even though addAddress() itself did
        // NOT throw (the failure surfaces only at establish, which is outside any
        // try/catch). Try WITH the synthetic IPv6 sink first for a negotiated IPv4-only
        // plan; if establish fails, retry without it. Android still blocks an unmentioned
        // family unless allowIpv6Leak explicitly calls allowFamily(AF_INET6), so this
        // compatibility retry does not turn into an IPv6 leak. A real negotiated IPv6
        // address is authoritative and may never take this fallback.
        // Capture the previous TUN: on a clean-path reconnect it is still open here.
        // establish() below replaces it at the OS level, so we close the old fd only
        // AFTER the new one is up — no no-TUN gap (hence no leak window), but we also
        // don't orphan the old descriptor across reconnects.
        val effectiveAllowLan = plan.fullTunnel && (config.allowLan ||
            getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
                .getBoolean(MainActivity.PREF_ALLOW_LAN, false))
        val fingerprint = androidTunPlanFingerprint(
            config, plan, effectiveAllowLan, Build.VERSION.SDK_INT
        )
        val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
        val carrier = checkNotNull(usableAttemptNetwork(cm)) {
            "No physical network is available for the VPN carrier"
        }
        val previous = vpnInterface
        if (previous != null && previous.fd >= 0 && activeTunFingerprint == fingerprint) {
            if (setUnderlyingNetworks(arrayOf(carrier))) {
                broadcastLog("Android TUN reused for NetworkPlan ${plan.generation}")
                return TunAttachment(previous, reused = true)
            }
            broadcastLog("Android rejected TUN carrier refresh; rebuilding the interface")
        }
        val tun = try {
            buildTunInterface(config, plan, carrier, withIpv6 = true, allowLan = effectiveAllowLan)
        } catch (e: Exception) {
            // A negotiated IPv6 address is authoritative. Only the legacy synthetic
            // IPv6 black-hole used by an IPv4-only plan may degrade on broken ROMs.
            if (plan.addresses.any { it.family == "ipv6" }) throw e
            broadcastLog("TUN establish with IPv6 failed (${e.message}); retrying IPv4-only")
            buildTunInterface(config, plan, carrier, withIpv6 = false, allowLan = effectiveAllowLan)
        }
        if (previous != null && previous !== tun) {
            try { previous.close() } catch (_: Exception) {}
        }

        // Only NOW is a route a fact. Everything before this merely ASKED the builder for one,
        // and `establish()` is what turns the whole set into an interface — so publishing the
        // count earlier (where `logServerPush` runs, before this function is even called)
        // described an intention as though it were the state of the device. Published here, and
        // only after a build that returned: a failed establish throws out of the calls above,
        // so the card is never told the routes are in force.
        //
        // `buildTunInterface` may have run twice (IPv6, then IPv4-only), and the field holds
        // the LAST attempt's count — which is the attempt that produced this `tun`.
        livePushed = livePushed.copy(routesInstalled = pushedRoutesInstalled)
        val requested = livePushed.routeCount
        if (pushedRoutesInstalled in 0 until requested) {
            broadcastLog(
                "WARNING: ${requested - pushedRoutesInstalled} of $requested pushed route(s) " +
                    "were NOT installed — traffic for them is NOT in the tunnel"
            )
        }
        activeTunFingerprint = fingerprint
        return TunAttachment(tun, reused = false)
    }

    private fun buildTunInterface(
        config: VpnConfig,
        plan: TransportCoreNetworkPlan,
        carrierNetwork: Network,
        withIpv6: Boolean,
        allowLan: Boolean,
    ): ParcelFileDescriptor {
        val tunnelMtu = plan.mtu
        val fullTunnel = plan.fullTunnel
        val hasIpv4 = plan.addresses.any { it.family == "ipv4" }
        val hasIpv6 = plan.addresses.any { it.family == "ipv6" }
        // A full tunnel must account for both families. If the authenticated plan is
        // IPv6-only, route IPv4 into a local synthetic sink so public IPv4 stays
        // fail-closed while API 33 excludeRoute/pre-33 complements can still carve LAN
        // and explicit physical bypasses out of that capture.
        val needsIpv4Sink = RouteComplements.needsSyntheticSink(
            fullTunnel = fullTunnel,
            hasAddress = hasIpv4,
            allowLeak = plan.allowIpv4Leak,
        )
        val captureIpv4 = hasIpv4 || needsIpv4Sink
        val effectiveRouteExcludes = buildList {
            addAll(config.excludeRoutes)
            if (allowLan) {
                addAll(LAN_BYPASS_IPV4_EXCLUDES)
                addAll(LAN_BYPASS_IPV6_EXCLUDES)
            }
        }
        val protectedDnsCidrs = plan.dnsServers.mapTo(HashSet()) { dns ->
            "${dns.address}/${RouteComplements.hostPrefix(dns.address)}"
        }
        plan.addresses.forEach { assigned ->
            assigned.gateway?.let { gateway ->
                effectiveRouteExcludes.forEach { excluded ->
                    val overrides = RouteComplements.overridesOnLinkGateway(
                        excluded,
                        gateway,
                        assigned.onLinkPrefixLength,
                    ) ?: throw IllegalArgumentException("invalid route exclusion $excluded")
                    require(!overrides) {
                        "route exclusion $excluded overrides tunnel gateway $gateway at or " +
                            "above the on-link /${assigned.onLinkPrefixLength} prefix"
                    }
                }
            }
        }
        return Builder().apply {
            setMtu(tunnelMtu)
            // Initial establishment cannot use VpnService.setUnderlyingNetworks yet. Declare
            // the exact carrier already used by the protected, Network-bound socket here.
            setUnderlyingNetworks(arrayOf(carrierNetwork))
            plan.addresses.forEach { assigned ->
                addAddress(assigned.address, assigned.prefixLength)
            }
            if (needsIpv4Sink) {
                addAddress("198.18.0.1", 32)
            }
            // NetworkPlan v2 assigns /32 and /128 to an L3 TUN so the kernel never tries
            // ARP/NDP on it. The negotiated pool still needs an explicit connected route,
            // in full tunnel as well as split tunnel: a more-specific allow_lan/user bypass
            // can otherwise beat the default route and send the tunnel gateway, DNS server
            // or another client towards the physical network.
            plan.addresses.forEach { assigned ->
                addRoute(
                    subnetBase(assigned.address, assigned.onLinkPrefixLength),
                    assigned.onLinkPrefixLength,
                )
            }

            if (fullTunnel) {
                // LAN bypass: per-profile allow_lan OR the global Settings toggle. When on,
                // the local/private ranges are carved out of the tunnel so Wi-Fi/LAN devices
                // stay reachable directly (no need to disconnect the VPN).
                // User excludes that must be handled HERE rather than by excludeRoute():
                // below API 33 the only way to exclude is to never route it in, and a route
                // cannot be removed once added — so the decision has to happen before any
                // `0.0.0.0/0`. (C-22)
                val pre13Ipv4Excludes = if (Build.VERSION.SDK_INT < 33)
                    (if (allowLan) LAN_BYPASS_IPV4_EXCLUDES else emptyList()) +
                        config.excludeRoutes.filterNot { ':' in it }
                else emptyList()
                val pre13Ipv6Excludes = if (Build.VERSION.SDK_INT < 33)
                    (if (allowLan) LAN_BYPASS_IPV6_EXCLUDES else emptyList()) +
                        config.excludeRoutes.filter { ':' in it }
                else emptyList()
                if (captureIpv4) when {
                    allowLan && Build.VERSION.SDK_INT >= 33 -> {
                        addRoute("0.0.0.0", 0)
                        for (cidr in LAN_BYPASS_IPV4_EXCLUDES) {
                            try {
                                val slash = cidr.indexOf('/')
                                excludeRoute(android.net.IpPrefix(
                                    android.system.Os.inet_pton(
                                        android.system.OsConstants.AF_INET,
                                    cidr.substring(0, slash)),
                                    cidr.substring(slash + 1).toInt()))
                            } catch (e: Exception) {
                                throw IllegalStateException(
                                    "Android could not apply IPv4 LAN bypass for $cidr",
                                    e,
                                )
                            }
                        }
                        broadcastLog("LAN bypass ON — local networks reachable directly")
                    }
                    // Pre-13: one complement covering BOTH the LAN ranges (when the
                    // bypass is on) and the user's excludes. Computing
                    // them separately would let the second set re-add what the first
                    // carved out.
                    pre13Ipv4Excludes.isNotEmpty() -> {
                        val carveOut = pre13Ipv4Excludes
                        val complement = RouteComplements.ipv4(carveOut)
                        when {
                            complement == null -> throw IllegalArgumentException(
                                "cannot build a complete pre-Android-13 IPv4 route split for " +
                                    carveOut.joinToString(", "))
                            complement.isEmpty() ->
                                broadcastLog("exclude routes cover the entire address space — " +
                                    "no IPv4 traffic is routed into the tunnel")
                            else -> {
                                for (cidr in complement) addCidrRoute(cidr)
                                broadcastLog("pre-13 route split: ${complement.size} prefixes, " +
                                    "excluding ${carveOut.joinToString(", ")}")
                            }
                        }
                    }
                    else -> addRoute("0.0.0.0", 0)
                }
                // A negotiated IPv6 address gets a real full-tunnel route. Without one, block
                // the family by routing it to the legacy synthetic sink unless the user
                // explicitly permits native IPv6 to bypass an IPv4-only tunnel.
                if (hasIpv6) {
                    if (pre13Ipv6Excludes.isEmpty()) {
                        addRoute("::", 0)
                    } else {
                        val complement = RouteComplements.ipv6(pre13Ipv6Excludes)
                            ?: throw IllegalArgumentException(
                                "cannot build a complete pre-Android-13 IPv6 route split for " +
                                    pre13Ipv6Excludes.joinToString(", "))
                        for (cidr in complement) addCidrRoute(cidr)
                        broadcastLog(
                            "pre-13 IPv6 route split: ${complement.size} prefixes, excluding " +
                                pre13Ipv6Excludes.joinToString(", "))
                    }
                    allowFamily(android.system.OsConstants.AF_INET6)
                } else if (plan.allowIpv6Leak) {
                    // Android BLOCKS an address family the VPN never mentions. Merely
                    // skipping the capture therefore killed IPv6 outright — the exact
                    // opposite of what this opt-out promises (and of the comment above).
                    // allowFamily() is what actually lets IPv6 keep flowing on the
                    // physical interface. (C-14)
                    allowFamily(android.system.OsConstants.AF_INET6)
                } else if (withIpv6) {
                    addAddress("fd00:71e1::1", 128)
                    if (pre13Ipv6Excludes.isEmpty()) {
                        addRoute("::", 0)
                    } else {
                        val complement = RouteComplements.ipv6(pre13Ipv6Excludes)
                            ?: throw IllegalArgumentException(
                                "cannot build a complete pre-Android-13 IPv6 route split for " +
                                    pre13Ipv6Excludes.joinToString(", "))
                        for (cidr in complement) addCidrRoute(cidr)
                        broadcastLog(
                            "pre-13 IPv6 route split: ${complement.size} prefixes, excluding " +
                                pre13Ipv6Excludes.joinToString(", "))
                    }
                    allowFamily(android.system.OsConstants.AF_INET6)
                }
                if (allowLan && Build.VERSION.SDK_INT >= 33 &&
                    (hasIpv6 || (!plan.allowIpv6Leak && withIpv6))) {
                    for (cidr in LAN_BYPASS_IPV6_EXCLUDES) {
                        try {
                            val slash = cidr.indexOf('/')
                            excludeRoute(android.net.IpPrefix(
                                android.system.Os.inet_pton(
                                    android.system.OsConstants.AF_INET6,
                                    cidr.substring(0, slash)),
                                cidr.substring(slash + 1).toInt()))
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "Android could not apply IPv6 LAN bypass for $cidr",
                                e,
                            )
                        }
                    }
                    broadcastLog("IPv6 LAN bypass ON — ULA/link-local/multicast reachable directly")
                }
            } else {
                if (!hasIpv4) allowFamily(android.system.OsConstants.AF_INET)
                if (!hasIpv6) allowFamily(android.system.OsConstants.AF_INET6)
            }

            // Subnets the server advertised (`route = …` on the profile / per-user) are a
            // specific, explicit admin decision — always honoured, like OpenVPN's
            // `push "route …"`. Until 0.7.12 these sat behind routeLocalNetworks, so a
            // correctly configured route was silently dropped on every default client.
            pushedRoutesInstalled = applyCoreNetworkRoutes(
                this,
                plan.routes,
                pushedCidrs = plan.pushedRoutes.toHashSet(),
                excluded = effectiveRouteExcludes,
                protectedCidrs = protectedDnsCidrs,
                fullTunnel = fullTunnel,
            )

            // Split-tunnel exclude (parity with Rust/win/mac): carve these destinations out
            // of the tunnel. VpnService.Builder.excludeRoute is API 33+; older Android has no
            // clean per-route exclusion, so we log and skip.
            if (config.excludeRoutes.isNotEmpty()) {
                if (Build.VERSION.SDK_INT >= 33) {
                    for (cidr in config.excludeRoutes) {
                        try {
                            val slash = cidr.indexOf('/')
                            val addr = if (slash < 0) cidr else cidr.substring(0, slash)
                            val prefix = if (slash < 0) RouteComplements.hostPrefix(addr)
                                else cidr.substring(slash + 1).toIntOrNull()
                                    ?: throw IllegalArgumentException("prefix is not a number")
                            val family = if (':' in addr) android.system.OsConstants.AF_INET6
                                else android.system.OsConstants.AF_INET
                            val address = android.system.Os.inet_pton(family, addr)
                                ?: throw IllegalArgumentException("not an IP literal")
                            excludeRoute(android.net.IpPrefix(address, prefix))
                            broadcastLog("exclude $cidr from tunnel")
                        } catch (e: Exception) {
                            throw IllegalStateException(
                                "Android could not exclude route $cidr from the tunnel",
                                e,
                            )
                        }
                    }
                } else if (config.isFullTunnel) {
                    // Pre-13 full-tunnel excludes were already applied as a complement route
                    // split in the routing decision above — they HAVE to be, because a route
                    // cannot be removed once `0.0.0.0/0` is in the builder. Nothing to do
                    // here; the log line there reports what was installed. (C-22)
                } else {
                    // Split tunnel: nothing routes into the tunnel by default, so an exclude
                    // is honoured simply by not adding that route.
                    broadcastLog("exclude routes: split-tunnel mode already leaves " +
                        "${config.excludeRoutes.size} destination(s) outside the tunnel")
                }
            }

            // Rust has already resolved config/push/fallback priority; Android only applies
            // the canonical DNS list attached to this authenticated generation.
            if (config.dnsMode != "tunnel") {
                broadcastLog("dns = ${config.dnsMode}: leaving the system resolver alone")
            }
            val dns = plan.dnsServers.map { it.address }
            dns.forEach { server ->
                try {
                    addDnsServer(server)
                } catch (error: Exception) {
                    throw IllegalStateException(
                        "Android could not apply canonical DNS server $server",
                        error,
                    )
                }
            }

            // Per-app split tunnel. "include" = only the listed apps enter the tunnel;
            // "exclude" = every app except the listed ones. Uninstalled packages are
            // skipped (addAllowed/Disallowed throws NameNotFoundException). Our own
            // package is never added in include mode — its tunnel socket is protect()ed,
            // and self-including would loop traffic.
            //
            // If a mode ends up matching NO app, Android applies no per-app restriction at
            // all and routes EVERY app through the tunnel. That direction is safe (it
            // over-captures — nothing escapes the VPN), but it is the opposite of what the
            // user asked for, so it must never be silent: an imported profile or apps
            // uninstalled since the list was made land here. The UI cannot produce it (an
            // empty include selection collapses back to "all"), which is exactly why it
            // would otherwise go unnoticed.
            when (config.appsMode) {
                "include" -> {
                    var added = 0
                    for (pkg in config.apps) {
                        if (pkg == packageName) continue
                        try { addAllowedApplication(pkg); added++ }
                        catch (_: PackageManager.NameNotFoundException) { broadcastLog("split: app not installed: $pkg") }
                    }
                    if (added > 0) broadcastLog("split-tunnel: only $added app(s) routed through VPN")
                    else throw IllegalStateException(
                        "split-tunnel 'include' matched no installed app; refusing to route every " +
                            "app through the VPN. Check whether the selected apps were uninstalled."
                    )
                }
                "exclude" -> {
                    var excluded = 0
                    for (pkg in config.apps) {
                        if (pkg == packageName) continue
                        try { addDisallowedApplication(pkg); excluded++ }
                        catch (_: PackageManager.NameNotFoundException) { broadcastLog("split: app not installed: $pkg") }
                    }
                    if (excluded > 0) broadcastLog("split-tunnel: $excluded app(s) excluded from VPN")
                    else if (config.apps.isNotEmpty()) broadcastLog(
                        "split-tunnel WARNING: 'exclude' matched no installed app — every app, " +
                        "including the ones meant to stay outside, is going through the VPN. " +
                        "Check the app list (were they uninstalled?)."
                    )
                }
            }

            if (hasIpv4 || !fullTunnel || plan.allowIpv4Leak)
                allowFamily(android.system.OsConstants.AF_INET)
        }.establish() ?: throw Exception("Failed to establish VPN interface")
    }

    /** Apply the canonical Rust route list and return how many routes landed. */
    private fun applyCoreNetworkRoutes(
        builder: Builder,
        routes: List<TransportCoreNetworkRoute>,
        pushedCidrs: Set<String>,
        excluded: List<String>,
        protectedCidrs: Set<String>,
        fullTunnel: Boolean,
    ): Int {
        val seen = HashSet<String>()
        val installedFragments = HashSet<String>()
        for (route in routes) {
            if (!seen.add(route.cidr)) continue
            val protected = route.cidr in protectedCidrs
            val overlapsExclude = !protected &&
                excluded.any { RouteComplements.overlaps(it, route.cidr) }
            // Exact subtraction is required on every Android version. API 33's include/exclude
            // API uses longest-prefix matching, so blindly adding a pushed /24 after excluding
            // a broader /8 would make the /24 win and silently undo the user's exclusion. A DNS
            // host route is the deliberate exception: the shared core rejects an equal /32 or
            // /128 conflict and the more-specific host route keeps tunnel DNS from leaking.
            val appliedCidrs = if (protected) listOf(route.cidr) else
                RouteComplements.subtract(route.cidr, excluded)
                    ?: throw IllegalStateException(
                        "Android could not subtract excludes from canonical route ${route.cidr}")
            for (cidr in appliedCidrs) {
                check(builder.addCidrRoute(cidr)) {
                    "Android could not apply canonical route fragment $cidr"
                }
                installedFragments += cidr
            }
            val detail = buildString {
                append("core plan route: ").append(route.cidr)
                when {
                    appliedCidrs.isEmpty() -> append(" -> EXCLUDED")
                    overlapsExclude -> append(" -> PARTIALLY APPLIED (exclude wins; ")
                        .append(appliedCidrs.size).append(" route fragment(s))")
                    else -> append(" -> APPLIED")
                }
                if (route.gateway.isNotEmpty() || route.metric > 0) {
                    append(" (Android ignores next-hop/metric; interface route)")
                }
                if (fullTunnel) append(" [covered by full tunnel]")
            }
            broadcastLog(detail)
        }
        return RouteComplements.countInstalledOriginals(
            originals = pushedCidrs,
            installedFragments = installedFragments,
            excludes = excluded,
            protectedCidrs = protectedCidrs,
        )
    }

    /**
     * Add one CIDR to the builder. Returns whether it actually went in.
     *
     * The result used to be discarded, so a malformed prefix or a builder rejection was logged
     * and then reported as applied anyway — the caller had no way to know. Anything that counts
     * routes for the user has to count what the builder TOOK.
     */
    private fun Builder.addCidrRoute(cidr: String): Boolean {
        val slash = cidr.indexOf('/')
        if (slash < 0) {
            val hostPrefix = RouteComplements.hostPrefix(cidr)
            return try { addRoute(cidr, hostPrefix); true }
            catch (e: Exception) { broadcastLog("bad route $cidr: ${e.message}"); false }
        }
        val addr = cidr.substring(0, slash)
        val prefix = cidr.substring(slash + 1).toIntOrNull() ?: run {
            broadcastLog("bad route $cidr: prefix is not a number")
            return false
        }
        return try { addRoute(addr, prefix); true }
        catch (e: Exception) { broadcastLog("bad route $cidr: ${e.message}"); false }
    }

    /**
     * Network address of [ip] under [prefix]. The old version zeroed the last octet,
     * which is only correct for /24 — with a /16 or /20 tunnel it produced a base
     * address outside the actual subnet, so the split-tunnel route covered the wrong
     * range. (C-13)
     */
    private fun subnetBase(ip: String, prefix: Int): String {
        val bytes = java.net.InetAddress.getByName(ip).address
        require(prefix in 0..(bytes.size * 8)) { "invalid subnet prefix" }
        val fullBytes = prefix / 8
        val remaining = prefix % 8
        if (remaining != 0) {
            val mask = (0xff shl (8 - remaining)) and 0xff
            bytes[fullBytes] = (bytes[fullBytes].toInt() and mask).toByte()
        }
        val zeroFrom = fullBytes + if (remaining == 0) 0 else 1
        for (index in zeroFrom until bytes.size) bytes[index] = 0
        return java.net.InetAddress.getByAddress(bytes).hostAddress
            ?: throw IllegalArgumentException("subnet has no textual address")
    }

    private fun announceConnected(clientIp: String, tunnelGateway: String, tunnelAddresses: String) {
        // activeConfig is the immutable config handed to this native generation. The profile
        // editor may already contain different text by the time the Activity receives this.
        val globalAllowLan = getSharedPreferences(MainActivity.PREFS_STATE, Context.MODE_PRIVATE)
            .getBoolean(MainActivity.PREF_ALLOW_LAN, false)
        val connectedConfig = activeConfig
        liveUpdatePrivatePath = connectedConfig?.let {
            UpdateChecker.hasPrivatePath(it, globalAllowLan)
        } == true
        liveDirectPeerActivity = null
        liveConnectionProperties = connectedConfig?.let {
            LiveConnectionProperties.of(it, globalAllowLan)
        }
        // Publish CONNECTED only after all generation-owned facts are visible. A recreated
        // Activity can read these fields as soon as it observes liveStatus; the volatile
        // status write is therefore the publication barrier for this complete snapshot.
        liveIp = clientIp
        liveGateway = tunnelGateway
        liveConnectedAt = System.currentTimeMillis()
        liveAddresses = tunnelAddresses
        liveBytesUp = 0L
        liveBytesDown = 0L
        if (attemptConnectedAt < 0) attemptConnectedAt = SystemClock.elapsedRealtime()
        val previous = liveStatus
        liveStatus = STATUS_CONNECTED
        sendBroadcast(Intent(BROADCAST_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATUS, STATUS_CONNECTED)
            putExtra(EXTRA_IP, clientIp)
            putExtra(EXTRA_GATEWAY, tunnelGateway)
        })
        publishShortcutPhase(previous)
        showNotification(s(R.string.notif_connected, clientIp))
    }
}
