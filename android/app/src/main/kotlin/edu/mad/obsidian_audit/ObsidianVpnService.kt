package edu.mad.obsidian_audit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/** Lets the forwarders write replies back into the TUN, protect their sockets
 *  from the tunnel, and hand captured packets to the capture sink. */
interface TunGateway {
    fun writeToTun(packet: ByteArray)
    fun protect(socket: java.net.Socket): Boolean
    fun protect(socket: java.net.DatagramSocket): Boolean
    fun emit(packet: ByteArray)
}

/**
 * No-root packet capture. Establishes a local TUN that routes all IPv4 traffic
 * (IPv6 is left off-tunnel so it keeps working), reads each IP packet, forwards
 * TCP/UDP through protected sockets so connectivity survives, and streams every
 * captured packet (both directions) to Dart for the Dissector.
 *
 * Authorized testing only — it carries this device's own traffic.
 */
class ObsidianVpnService : VpnService(), TunGateway {
    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var out: FileOutputStream? = null
    private val writeLock = Any()
    private lateinit var tcp: TcpForwarder
    private lateinit var udp: UdpForwarder
    @Volatile private var running = false

    // Simple emit rate limiter: capture stays responsive under heavy traffic
    // without starving forwarding (packets are always forwarded, only the
    // capture feed is throttled).
    private var emitWindowStart = 0L
    private var emitCount = 0

    // App attribution: resolve the owning app per flow (getConnectionOwnerUid),
    // then cache it so each packet of that flow is labelled cheaply.
    private val appCache = ConcurrentHashMap<String, String>() // flow key -> label ("" = unknown)
    private val uidLabel = ConcurrentHashMap<Int, String>()
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture()
            return START_NOT_STICKY
        }
        if (running) return START_STICKY
        startForegroundNotice()
        if (!establish()) {
            stopCapture()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun establish(): Boolean {
        return try {
            tcp = TcpForwarder(this)
            udp = UdpForwarder(this)
            val builder = Builder()
                .setSession("Obsidian capture")
                .addAddress("10.111.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")
                .setMtu(MTU)
            builder.setBlocking(true)
            val pfd = builder.establish() ?: return false
            tun = pfd
            out = FileOutputStream(pfd.fileDescriptor)
            running = true
            reader = Thread({ readLoop(FileInputStream(pfd.fileDescriptor)) }, "tun-reader").apply {
                isDaemon = true
                start()
            }
            running = true
            notifyState(true)
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun readLoop(input: FileInputStream) {
        val buf = ByteArray(MTU + 100)
        try {
            while (running) {
                val n = input.read(buf)
                if (n <= 0) continue
                val pkt = buf.copyOfRange(0, n)
                if (PacketUtils.version(pkt) != 4) continue
                emit(pkt) // capture the outbound (client -> net) packet
                when (PacketUtils.protocol(pkt)) {
                    PacketUtils.PROTO_TCP -> tcp.handle(pkt)
                    PacketUtils.PROTO_UDP -> udp.handle(pkt)
                    else -> { /* ICMP etc. need raw sockets (root); dropped */ }
                }
            }
        } catch (_: Exception) {
        }
    }

    // ---- TunGateway ----
    override fun writeToTun(packet: ByteArray) {
        synchronized(writeLock) {
            try {
                out?.write(packet)
                out?.flush()
            } catch (_: Exception) {}
        }
    }

    override fun emit(packet: ByteArray) {
        val listener = packetListener ?: return
        val now = System.currentTimeMillis()
        if (now - emitWindowStart >= 1000) { emitWindowStart = now; emitCount = 0 }
        if (emitCount >= EMIT_PER_SEC) return
        emitCount++
        try { listener(packet, appFor(packet)) } catch (_: Exception) {}
    }

    /** Resolve the app that owns this packet's flow, cached per flow. */
    private fun appFor(packet: ByteArray): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val proto = PacketUtils.protocol(packet)
        if (proto != PacketUtils.PROTO_TCP && proto != PacketUtils.PROTO_UDP) return null
        if (packet.size < PacketUtils.l4Offset(packet) + 4) return null
        val src = PacketUtils.srcAddr(packet)
        val dst = PacketUtils.dstAddr(packet)
        val sIp = PacketUtils.ipToString(src)
        val dIp = PacketUtils.ipToString(dst)
        val sPort = PacketUtils.srcPort(packet)
        val dPort = PacketUtils.dstPort(packet)
        val clientPort: Int
        val remoteIp: ByteArray
        val remotePort: Int
        when (CLIENT_IP) {
            sIp -> { clientPort = sPort; remoteIp = dst; remotePort = dPort }
            dIp -> { clientPort = dPort; remoteIp = src; remotePort = sPort }
            else -> return null
        }
        val key = "$proto:$clientPort:${PacketUtils.ipToString(remoteIp)}:$remotePort"
        appCache[key]?.let { return it.ifEmpty { null } }
        val label = try {
            val local = InetSocketAddress(InetAddress.getByName(CLIENT_IP), clientPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(remoteIp), remotePort)
            val uid = cm.getConnectionOwnerUid(proto, local, remote)
            if (uid < 0) "" else labelForUid(uid)
        } catch (_: Exception) { "" }
        appCache[key] = label
        return label.ifEmpty { null }
    }

    private fun labelForUid(uid: Int): String {
        uidLabel[uid]?.let { return it }
        val l = try {
            val pkgs = packageManager.getPackagesForUid(uid)
            if (pkgs.isNullOrEmpty()) "uid $uid" else {
                val pkg = pkgs[0]
                try {
                    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
                } catch (_: Exception) { pkg }
            }
        } catch (_: Exception) { "uid $uid" }
        uidLabel[uid] = l
        return l
    }

    private fun stopCapture() {
        running = false
        notifyState(false)
        try { if (this::tcp.isInitialized) tcp.shutdown() } catch (_: Exception) {}
        try { if (this::udp.isInitialized) udp.shutdown() } catch (_: Exception) {}
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        out = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }

    override fun onRevoke() {
        // The user (or another VPN app) revoked us.
        stopCapture()
        super.onRevoke()
    }

    private fun startForegroundNotice() {
        val channelId = "obsidian_capture"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(channelId) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(channelId, "Packet capture", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val pi = PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) Notification.Builder(this, channelId)
        else @Suppress("DEPRECATION") Notification.Builder(this)
        val notif = builder
            .setContentTitle("Obsidian capture active")
            .setContentText("Capturing this device's traffic. Tap to open.")
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    companion object {
        const val ACTION_STOP = "edu.mad.obsidian_audit.STOP_CAPTURE"
        private const val NOTIF_ID = 43
        private const val MTU = 1500
        private const val EMIT_PER_SEC = 400
        const val CLIENT_IP = "10.111.0.2"

        /** Set by the EventChannel while Dart is listening; receives each captured
         *  packet and the owning app's label (null if unknown). */
        @Volatile var packetListener: ((ByteArray, String?) -> Unit)? = null

        /** Set by the MethodChannel to receive running-state changes. */
        @Volatile var stateListener: ((Boolean) -> Unit)? = null

        fun start(ctx: Context) {
            val i = Intent(ctx, ObsidianVpnService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(i) else ctx.startService(i)
        }

        fun stop(ctx: Context) {
            val i = Intent(ctx, ObsidianVpnService::class.java).apply { action = ACTION_STOP }
            ctx.startService(i)
        }
    }

    private fun notifyState(on: Boolean) {
        try { stateListener?.invoke(on) } catch (_: Exception) {}
    }
}
