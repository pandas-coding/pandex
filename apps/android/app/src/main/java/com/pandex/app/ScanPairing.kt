package com.pandex.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager

/**
 * The host half of QR pairing (docs/qr-pairing.md, slice ②), patterned on
 * ExportFile: the app opens `pandex://host/scan-pairing` from the restore
 * form; this checks CAMERA permission (requesting it once if needed) and
 * launches ScanActivity. The scanned raw value is hex-encoded into
 * `pandex://app/sync/pairing?token=...&data=<hex>` — hex keeps newlines and
 * URL characters out of the query, matching the channel's hex-only
 * convention. The reply carries the biometric channel's per-launch token,
 * so an injected URL cannot forge a pairing result. Failures reply a code
 * (permission / canceled / unavailable); the app shows a line, never crashes.
 */
class ScanPairing(
    private val activity: Activity,
    private val send: (String) -> Unit,
    private val token: String,
) {
    /** MainActivity's OpenUrlHandler: true when this URL is ours. */
    fun handle(url: String): Boolean {
        if (!url.startsWith("pandex://host/scan-pairing")) return false
        if (activity.checkSelfPermission(Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            launch()
        } else {
            activity.requestPermissions(
                arrayOf(Manifest.permission.CAMERA),
                REQUEST_PERMISSION,
            )
        }
        return true
    }

    /** MainActivity forwards its permission result here. */
    fun onRequestPermissionsResult(requestCode: Int, grantResults: IntArray) {
        if (requestCode != REQUEST_PERMISSION) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            launch()
        } else {
            send("pandex://app/sync/pairing?token=$token&code=permission")
        }
    }

    private fun launch() {
        try {
            activity.startActivityForResult(
                Intent(activity, ScanActivity::class.java),
                REQUEST_SCAN,
            )
        } catch (e: Exception) {
            android.util.Log.e(TAG, "scan launch failed", e)
            send("pandex://app/sync/pairing?token=$token&code=unavailable")
        }
    }

    /** MainActivity forwards its activity result here; other codes pass. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQUEST_SCAN) return
        if (resultCode != Activity.RESULT_OK) {
            send("pandex://app/sync/pairing?token=$token&code=canceled")
            return
        }
        val raw = data?.getStringExtra(ScanActivity.EXTRA_RAW)
        if (raw.isNullOrEmpty()) {
            send("pandex://app/sync/pairing?token=$token&code=invalid")
            return
        }
        val hex = raw.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }
        send("pandex://app/sync/pairing?token=$token&data=$hex")
    }

    companion object {
        private const val TAG = "PandexScan"
        private const val REQUEST_SCAN = 0x5152 // "QR"
        private const val REQUEST_PERMISSION = 0x5150
    }
}