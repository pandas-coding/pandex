package com.pandex.app

import android.app.Activity
import android.content.Intent
import java.io.File

/**
 * The host half of backup export (docs/backup.md, slice ③). NSH 0.9.0 has
 * no Android save dialog: the app writes a private 0600 temp file into its
 * cache dir and opens `pandex://host/export-file?path=<file>&name=<name>`;
 * this shows ACTION_CREATE_DOCUMENT with the suggested name and writes the
 * bytes to the user-picked URI, then replies
 * `pandex://app/export-result?token=...&ok=1|0&code=...`.
 *
 * The bytes are read into process-private memory right when the request
 * arrives, BEFORE the dialog opens: showing SAF backgrounds the app, the
 * P7 policy locks it at once, and the app's lock cleanup zeroizes and
 * removes the temp file — so the copy must not depend on the file still
 * existing when the user saves. The buffer is zeroized after the result.
 * The app owns the temp file lifecycle; the host never deletes it.
 *
 * The reply carries the biometric channel's per-launch token (the app
 * checks export-result against it), so a URL injected from outside cannot
 * forge a result. The path is validated against the canonical cache dir:
 * only the app's own export temp files can be read, never an arbitrary file.
 */
class ExportFile(
    private val activity: Activity,
    private val send: (String) -> Unit,
    private val token: String,
) {
    private var pending: ByteArray? = null

    /** MainActivity's OpenUrlHandler: true when this URL is ours. */
    fun handle(url: String): Boolean {
        if (!url.startsWith("pandex://host/export-file")) return false
        val query = url.substringAfter('?', "")
        android.util.Log.d(TAG, "handle export-file")
        val file = validated(param(query, "path"))
        if (file == null) {
            send("pandex://app/export-result?token=$token&ok=0&code=badpath")
            return true
        }
        val name = param(query, "name")
        if (name == null || name.isEmpty() || name.contains('/')) {
            send("pandex://app/export-result?token=$token&ok=0&code=badname")
            return true
        }
        val bytes = try {
            if (file.length() > MAX_EXPORT_BYTES) {
                send("pandex://app/export-result?token=$token&ok=0&code=toobig")
                return true
            }
            file.readBytes()
        } catch (e: Exception) {
            android.util.Log.e(TAG, "export read failed", e)
            send("pandex://app/export-result?token=$token&ok=0&code=io")
            return true
        }
        pending = bytes
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, name)
        }
        try {
            activity.startActivityForResult(intent, REQUEST_CREATE)
        } catch (e: Exception) {
            // No documents provider (some OEMs disable it): report, don't crash.
            android.util.Log.e(TAG, "create document failed", e)
            pending = null
            bytes.fill(0)
            send("pandex://app/export-result?token=$token&ok=0&code=unavailable")
        }
        return true
    }

    /** MainActivity forwards its result here; other request codes pass. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQUEST_CREATE) return
        android.util.Log.d(TAG, "received create-document result")
        val bytes = pending ?: return
        pending = null
        try {
            if (resultCode != Activity.RESULT_OK) {
                send("pandex://app/export-result?token=$token&ok=0&code=canceled")
                return
            }
            val output = data?.data?.let { activity.contentResolver.openOutputStream(it) }
            if (output == null) {
                send("pandex://app/export-result?token=$token&ok=0&code=io")
                return
            }
            output.use { it.write(bytes) }
            send("pandex://app/export-result?token=$token&ok=1")
        } catch (e: Exception) {
            android.util.Log.e(TAG, "export copy failed", e)
            send("pandex://app/export-result?token=$token&ok=0&code=io")
        } finally {
            bytes.fill(0)
        }
    }

    /** The picked path must be a regular file inside the app's cache dir. */
    private fun validated(path: String?): File? {
        if (path == null) return null
        return try {
            val file = File(path).canonicalFile
            val cache = activity.cacheDir.canonicalFile
            if (file.startsWith(cache) && file.isFile) file else null
        } catch (e: Exception) {
            null
        }
    }

    private fun param(query: String, key: String): String? =
        query.split('&')
            .mapNotNull { it.split('=').takeIf { kv -> kv.size == 2 } }
            .firstOrNull { it[0] == key }
            ?.get(1)

    companion object {
        private const val TAG = "PandexExport"
        private const val REQUEST_CREATE = 0x4558 // "EX"
        // Same cap as the import picker's max_size.
        private const val MAX_EXPORT_BYTES = 16L * 1024 * 1024
    }
}
