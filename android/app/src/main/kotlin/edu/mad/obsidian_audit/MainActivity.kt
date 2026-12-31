package edu.mad.obsidian_audit

import android.Manifest
import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.io.File

class MainActivity : FlutterActivity() {
    private val channelName = "obsidian/mediastore"
    private val captureChannelName = "obsidian/capture"
    private val packetsEventName = "obsidian/capture/packets"
    private val reqPickText = 4211
    private val reqVpnPrepare = 4212
    private val maxReadChars = 2_000_000
    private var pendingPick: MethodChannel.Result? = null
    private var pendingVpn: MethodChannel.Result? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        // Capture (VpnService) control channel.
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, captureChannelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "startCapture" -> startCapture(result)
                    "stopCapture" -> {
                        ObsidianVpnService.stop(this)
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }

        // Stream of captured IP packets (Base64), delivered on the main thread.
        EventChannel(flutterEngine.dartExecutor.binaryMessenger, packetsEventName)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    ObsidianVpnService.packetListener = { pkt, app ->
                        val b64 = Base64.encodeToString(pkt, Base64.NO_WRAP)
                        val map = hashMapOf<String, Any?>("p" to b64, "app" to app)
                        mainHandler.post { events?.success(map) }
                    }
                }

                override fun onCancel(arguments: Any?) {
                    ObsidianVpnService.packetListener = null
                }
            })

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "saveToDownloads" -> {
                        try {
                            val name = call.argument<String>("filename") ?: "obsidian-ca.crt"
                            val content = call.argument<String>("content") ?: ""
                            val mime = call.argument<String>("mime") ?: "application/octet-stream"
                            result.success(saveToDownloads(name, content.toByteArray(Charsets.UTF_8), mime))
                        } catch (e: Exception) {
                            result.error("SAVE_FAILED", e.message, null)
                        }
                    }
                    "pickTextFile" -> pickTextFile(result)
                    "startProxyService" -> {
                        ensureNotificationPermission()
                        ProxyKeepAliveService.start(this)
                        result.success(true)
                    }
                    "stopProxyService" -> {
                        ProxyKeepAliveService.stop(this)
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    /** Start the capture VpnService, asking for VPN consent first if needed.
     *  The system consent dialog requires a user tap; on approval the service
     *  starts and returns true, on refusal false. */
    private fun startCapture(result: MethodChannel.Result) {
        try {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                if (pendingVpn != null) { result.error("BUSY", "VPN consent already in progress", null); return }
                pendingVpn = result
                startActivityForResult(prepare, reqVpnPrepare)
            } else {
                ensureNotificationPermission()
                ObsidianVpnService.start(this)
                result.success(true)
            }
        } catch (e: Exception) {
            result.error("CAPTURE_FAILED", e.message, null)
        }
    }

    /** Ask for POST_NOTIFICATIONS (Android 13+) so the proxy's keep-alive
     *  notification is visible. The service runs regardless, but OEMs behave
     *  better when the notification can be shown. */
    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            try {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 5120)
            } catch (_: Exception) {
            }
        }
    }

    /** Launch the system document picker and return {name, content} of a text file. */
    private fun pickTextFile(result: MethodChannel.Result) {
        if (pendingPick != null) {
            result.error("BUSY", "A file pick is already in progress", null)
            return
        }
        pendingPick = result
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/*", "application/octet-stream", "text/plain", "text/csv"))
            }
            startActivityForResult(intent, reqPickText)
        } catch (e: Exception) {
            pendingPick = null
            result.error("PICK_FAILED", e.message, null)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == reqVpnPrepare) {
            val r = pendingVpn
            pendingVpn = null
            if (resultCode == Activity.RESULT_OK) {
                ensureNotificationPermission()
                ObsidianVpnService.start(this)
                r?.success(true)
            } else {
                r?.success(false) // user declined consent
            }
            return
        }
        if (requestCode != reqPickText) return
        val r = pendingPick
        pendingPick = null
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            r?.success(null) // cancelled
            return
        }
        try {
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { reader ->
                val buf = StringBuilder()
                val chunk = CharArray(8192)
                while (buf.length < maxReadChars) {
                    val n = reader.read(chunk)
                    if (n < 0) break
                    buf.append(chunk, 0, n)
                }
                buf.toString()
            } ?: ""
            var name = "payloads.txt"
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst() && c.columnCount > 0) name = c.getString(0) ?: name
            }
            r?.success(mapOf("name" to name, "content" to text))
        } catch (e: Exception) {
            r?.error("READ_FAILED", e.message, null)
        }
    }

    /**
     * Writes [bytes] into the device's public Downloads folder so the file is
     * immediately visible to the system certificate installer and file pickers.
     * On API 29+ this uses MediaStore (no storage permission needed); on older
     * devices it falls back to the legacy public Downloads path.
     */
    private fun saveToDownloads(name: String, bytes: ByteArray, mime: String): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = applicationContext.contentResolver
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            // Remove any previous copy so repeated exports don't pile up as "(1)".
            try {
                resolver.delete(collection, "${MediaStore.Downloads.DISPLAY_NAME}=?", arrayOf(name))
            } catch (_: Exception) {
            }
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, mime)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(collection, values)
                ?: throw IllegalStateException("MediaStore insert returned null")
            resolver.openOutputStream(uri)?.use { it.write(bytes) }
                ?: throw IllegalStateException("Could not open output stream")
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            return "Download/$name"
        } else {
            @Suppress("DEPRECATION")
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            if (!dir.exists()) dir.mkdirs()
            val file = File(dir, name)
            file.writeBytes(bytes)
            return file.absolutePath
        }
    }
}
