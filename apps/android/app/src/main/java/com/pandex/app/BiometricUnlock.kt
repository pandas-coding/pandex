package com.pandex.app

import android.app.Activity
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import com.pandex.autofill.BiometricKey
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * P8 platform-key unlock: the host half of the biometric path. The Rust core
 * owns the VEK and all security decisions; this class only wraps a VEK copy
 * under an auth-bound Android Keystore key and hands it back after a
 * successful BiometricPrompt. The Keystore/wrap/reboot mechanics live in the
 * shared [BiometricKey] (also used by the P10 autofill process).
 *
 * Channel: the app opens `pandex://host/...` URLs (caught by MainActivity's
 * OpenUrlHandler); replies go back through NshView.openUrl as
 * `pandex://app/...?token=...`. The token is random per process launch, so a
 * URL injected from outside the process (an ACTION_VIEW intent) cannot drive
 * the unlock path. No `pandex` intent-filter is registered.
 *
 * Reboot policy (docs/threat-model.md): the wrap records the device boot
 * count; after a reboot the app must be unlocked with the master password
 * once (which sends `rearm`) before biometrics are offered again. The
 * Keystore key additionally setUnlockedDeviceRequired(true).
 *
 * Framework BiometricPrompt (API 28+) rather than androidx.biometric: the
 * host is a plain Activity, not a FragmentActivity, and the framework prompt
 * needs no extra dependency. Below API 28 the path reports unavailable.
 */
class BiometricUnlock(
    private val activity: Activity,
    private val send: (String) -> Unit,
) {
    // Read by MainActivity to arm ExportFile's replies: the app checks
    // export-result against this same per-launch token.
    val token: String = randomHex(16)
    private var promptRunning = false

    /** MainActivity's OpenUrlHandler: true when this URL is ours. */
    fun handle(url: String): Boolean {
        if (!url.startsWith("pandex://host/")) return false
        val rest = url.removePrefix("pandex://host/")
        val cmd = rest.substringBefore('?')
        val query = rest.substringAfter('?', "")
        // The query can carry the VEK: log the command only.
        android.util.Log.d(TAG, "handle $cmd")
        when (cmd) {
            "hello" -> send(status("hello"))
            "biometric/enable" -> enroll(param(query, "vek"))
            "biometric/unlock" -> unlock()
            "biometric/disable" -> disable()
            "biometric/rearm" -> rearm()
        }
        return true
    }

    // --- state -------------------------------------------------------------

    private fun capable(): Boolean = BiometricKey.capable(activity)

    private fun enrolled(): Boolean = BiometricKey.enrolled(activity)

    private fun bootLocked(): Boolean = BiometricKey.bootLocked(activity)

    private fun status(cmd: String): String {
        val available = if (capable()) 1 else 0
        val enrolled = if (enrolled()) 1 else 0
        val bootLocked = if (bootLocked()) 1 else 0
        return "pandex://app/$cmd?token=$token" +
            "&available=$available&enrolled=$enrolled&bootlocked=$bootLocked"
    }

    // --- enroll / unlock / disable / rearm ----------------------------------

    private fun enroll(vekHex: String?) {
        if (promptRunning) return
        if (!capable()) return sendError("unavailable")
        val vek = vekHex?.let { hexDecode(it) }
        if (vek == null || vek.size != BiometricKey.VEK_LEN) return sendError("badkey")
        try {
            // Re-enrollment replaces any previous wrap and key.
            BiometricKey.deleteKey()
            // Create the auth-bound VEK key, but do not initialize an operation
            // with it until biometric authentication has succeeded.
            BiometricKey.createKey()
            // The trigger operation lets the biometric framework authorize the
            // real key on devices that cannot initialize an auth-bound Cipher
            // before the prompt is shown.
            val promptCipher = BiometricKey.triggerCipher()
            prompt(
                title = "Enable biometric unlock",
                subtitle = "Confirm it's you to protect your vault key",
                cipher = promptCipher,
                onSuccess = {
                    try {
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.ENCRYPT_MODE, BiometricKey.loadKey())
                        val ct = cipher.doFinal(vek)
                        val iv = cipher.iv
                        BiometricKey.writeWrap(activity, iv, ct)
                        BiometricKey.recordBootCount(activity)
                        send("pandex://app/biometric/enabled?token=$token")
                        send(status("biometric/status"))
                    } catch (e: Exception) {
                        android.util.Log.e(TAG, "enroll crypto failed", e)
                        sendError("storage")
                    } finally {
                        vek.fill(0)
                    }
                },
            )
        } catch (e: Exception) {
            android.util.Log.e(TAG, "enroll failed", e)
            vek.fill(0)
            sendError("unavailable")
        }
    }

    private fun unlock() {
        if (promptRunning) return
        if (!capable() || !enrolled()) return sendError("unavailable")
        if (bootLocked()) return sendError("bootlocked")
        try {
            val wrap = BiometricKey.readWrap(activity) ?: return sendError("unavailable")
            val (iv, ct) = wrap
            val promptCipher = BiometricKey.triggerCipher()
            prompt(
                title = "Unlock Pandex",
                subtitle = "Confirm it's you to unlock your vault",
                cipher = promptCipher,
                onSuccess = {
                    try {
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(
                            Cipher.DECRYPT_MODE,
                            BiometricKey.loadKey(),
                            GCMParameterSpec(128, iv),
                        )
                        val vek = cipher.doFinal(ct)
                        send("pandex://app/biometric/unlocked?token=$token&vek=${hexEncode(vek)}")
                        vek.fill(0)
                    } catch (e: Exception) {
                        sendError("failed")
                    }
                },
            )
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            // Biometrics changed on the device: the wrap is gone for good;
            // the master password re-enrolls.
            BiometricKey.deleteWrapAndKey(activity)
            send("pandex://app/biometric/disabled?token=$token")
            sendError("invalidated")
        } catch (e: Exception) {
            sendError("unavailable")
        }
    }

    private fun disable() {
        BiometricKey.deleteWrapAndKey(activity)
        send("pandex://app/biometric/disabled?token=$token")
        send(status("biometric/status"))
    }

    /** A master-password unlock clears the reboot lock (P8 policy). */
    private fun rearm() {
        BiometricKey.recordBootCount(activity)
        send(status("biometric/status"))
    }

    // --- BiometricPrompt -----------------------------------------------------

    // The wrap key is hardware-backed but not auth-required (OEM Keystore
    // compatibility, see BiometricKey.createKey); the biometric gates the
    // operation through this CryptoObject prompt before onSuccess runs doFinal.
    private fun prompt(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onSuccess: () -> Unit,
    ) {
        if (Build.VERSION.SDK_INT < 28) return sendError("unavailable")
        promptRunning = true
        android.util.Log.d(TAG, "authenticate: $title")
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButton(
                "Use master password",
                activity.mainExecutor,
            ) { _, _ ->
                promptRunning = false
                sendError("canceled")
            }
            .build()
        prompt.authenticate(
            BiometricPrompt.CryptoObject(cipher),
            CancellationSignal(),
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    promptRunning = false
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    promptRunning = false
                    android.util.Log.d(TAG, "auth error $errorCode: $errString")
                    val reason = when (errorCode) {
                        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
                        BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> "canceled"
                        BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE,
                        BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS,
                        BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT -> "unavailable"
                        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
                        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT -> "lockout"
                        else -> "failed"
                    }
                    sendError(reason)
                }

                override fun onAuthenticationFailed() {
                    // A single non-matching finger: the prompt stays up.
                }
            },
        )
    }

    private fun sendError(reason: String) {
        android.util.Log.d(TAG, "sendError $reason")
        send("pandex://app/biometric/error?token=$token&reason=$reason")
    }

    // --- helpers ---------------------------------------------------------------

    private fun param(query: String, key: String): String? =
        query.split('&')
            .mapNotNull { it.split('=').takeIf { kv -> kv.size == 2 } }
            .firstOrNull { it[0] == key }
            ?.get(1)

    private fun randomHex(bytes: Int): String {
        val buf = ByteArray(bytes)
        SecureRandom().nextBytes(buf)
        return hexEncode(buf)
    }

    private fun hexEncode(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun hexDecode(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        return try {
            ByteArray(s.length / 2) {
                s.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }
        } catch (e: NumberFormatException) {
            null
        }
    }

    companion object {
        private const val TAG = "PandexBiometric"
    }
}