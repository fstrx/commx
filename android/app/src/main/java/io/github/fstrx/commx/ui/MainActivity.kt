package io.github.fstrx.commx.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import io.github.fstrx.commx.Commx
import io.github.fstrx.commx.CommxService
import io.github.fstrx.commx.NativeBridge
import io.github.fstrx.commx.inviteIn

/** How long something copied here stays on the clipboard, like in the desktop client. */
private const val CLIPBOARD_MS = 60_000L

/** What we last put on the clipboard. Outlives the screen, which Android may rebuild any time. */
private object Copied {
    var label = ""
    var text: String? = null
    var until = 0L
}

class MainActivity : ComponentActivity() {
    private var onMicResult: ((Boolean) -> Unit)? = null
    private val micPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        onMicResult?.invoke(granted)
        onMicResult = null
    }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private var room: String? = null
    private var fileNo = 0
    private var fileName = ""
    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val to = room
        if (uri != null && to != null) {
            sent = to to uri
            send(to, uri, asIs = false)
        }
    }
    /** The last file picked, in case it takes a second look. */
    private var sent: Pair<String, Uri>? = null

    private fun send(to: String, uri: Uri, asIs: Boolean) =
        withFile(uri, "r") { fd -> NativeBridge.sendFile(to, fd, nameOf(uri), asIs) }

    private val pickDest = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val from = room
        if (uri != null && from != null) withFile(uri, "wt") { fd -> NativeBridge.saveFile(from, fileNo, fd, fileName) }
    }

    /** Hand the core an open file; the contents never pass through a copy on disk. */
    private fun withFile(uri: Uri, mode: String, use: (Int) -> String?) {
        val err = try {
            contentResolver.openFileDescriptor(uri, mode)?.let { use(it.detachFd()) } ?: return
        } catch (e: Exception) {
            "can't open that file"
        }
        Commx.notify(err, true)
    }

    private fun nameOf(uri: Uri): String =
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        } ?: "file"

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        openInvite(intent)
    }

    /** A `commx:` link, often from the camera app reading a QR code. */
    private fun openInvite(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        intent.dataString?.let(::inviteIn)?.let { Commx.openInvite(it) }
        // Not again when the screen is rebuilt.
        intent.data = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        openInvite(intent)
        // No screenshots, no screen recording, no thumbnail in Recents.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 33) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        CommxService.start(this)
        setContent {
            CommxApp(
                requestMic = { cb ->
                    onMicResult = cb
                    micPermission.launch(Manifest.permission.RECORD_AUDIO)
                },
                copySecret = ::copySecret,
                pasteText = ::pasteText,
                pickFile = { roomId ->
                    room = roomId
                    pickFile.launch(arrayOf("*/*"))
                },
                sendAnyway = { roomId ->
                    val (to, uri) = sent ?: (null to null)
                    if (to == roomId && uri != null) send(to, uri, asIs = true)
                    else Commx.notify("pick the file again", true)
                },
                saveFile = { roomId, f ->
                    room = roomId
                    fileNo = f.no
                    fileName = f.name
                    pickDest.launch(f.name)
                },
                keepRunning = {
                    startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                },
                quit = {
                    CommxService.quit(this)
                    finishAndRemoveTask()
                },
            )
        }
    }

    /** Copy without showing a preview/keyboard suggestion (Android 13+ sensitive flag). */
    private fun copySecret(label: String, text: String) {
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
        Copied.label = label
        Copied.text = text
        Copied.until = SystemClock.elapsedRealtime() + CLIPBOARD_MS
        Handler(Looper.getMainLooper()).postDelayed(::wipeCopied, CLIPBOARD_MS)
    }

    /**
     * Clear the clipboard if it's time and it still holds what we put there. Android shows it only
     * to the app in front, so if that isn't us, it waits until we are.
     */
    private fun wipeCopied() {
        val text = Copied.text ?: return
        if (SystemClock.elapsedRealtime() < Copied.until || !hasWindowFocus()) return
        Copied.text = null
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        // The label first: Android tells the user when an app reads what another one copied.
        if (cm.primaryClipDescription?.label?.toString() != Copied.label) return
        if (cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString() != text) return
        if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) wipeCopied()
    }

    private fun pasteText(): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
    }
}
