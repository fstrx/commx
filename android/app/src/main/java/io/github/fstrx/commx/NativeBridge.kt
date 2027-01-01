package io.github.fstrx.commx

import android.content.Context

/**
 * The Rust core (crates/commx-android): the commx daemon and voice engine,
 * running in this process. Requests and events are the same JSON lines the
 * desktop TUI uses. Functions returning String? return null on success and
 * an error message otherwise (nextEvent/audioState return data).
 */
object NativeBridge {
    init {
        System.loadLibrary("commx_android")
    }

    @JvmStatic external fun start(context: Context, dataDir: String, listen: String, noUdp: Boolean): String?

    @JvmStatic external fun send(json: String): String?

    /** Next event JSON, or null after [timeoutMs] with nothing to report. */
    @JvmStatic external fun nextEvent(timeoutMs: Long): String?

    @JvmStatic external fun voiceStart(roomId: String, muted: Boolean): String?

    @JvmStatic external fun voiceStop()

    @JvmStatic external fun voiceMute(muted: Boolean)

    /** `{"active":bool,"level":float,"speaking":[names]}` */
    @JvmStatic external fun audioState(): String?

    /**
     * Share an open file. Takes over [fd] (use `detachFd()`). One that may say where it was made
     * comes back as a `send_anyway` event, unless [asIs].
     */
    @JvmStatic external fun sendFile(roomId: String, fd: Int, name: String, asIs: Boolean): String?

    /** Write a decrypted copy of file [no] to an open file. Takes over [fd]. */
    @JvmStatic external fun saveFile(roomId: String, no: Int, fd: Int, name: String): String?

    /** [text] as a QR code: rows of 0 and 1, or null if it's too long. */
    @JvmStatic external fun qr(text: String): String?

    /** Nukes every room (peers are told) and stops the node. */
    @JvmStatic external fun stop()
}
