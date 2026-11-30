package com.pandex.app

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.provider.Settings
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * P8 platform-key unlock: the host half of the biometric path. The Rust core
 * owns the VEK and all security decisions; this class only wraps a VEK copy
 * under an auth-bound Android Keystore key and hands it back after a
 * successful BiometricPrompt.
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
    private val token: String = randomHex(16)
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

    private fun capable(): Boolean {
        if (Build.VERSION.SDK_INT < 28) return false
        if (Build.VERSION.SDK_INT >= 29) {
            val manager = activity.getSystemService(BiometricManager::class.java) ?: return false
            // BIOMETRIC_STRONG (Class 3) is what the auth-bound Keystore key
            // requires; API 29 only exposes the no-arg (weak) check.
            val authenticators =
                if (Build.VERSION.SDK_INT >= 30) BiometricManager.Authenticators.BIOMETRIC_STRONG
                else BiometricManager.Authenticators.BIOMETRIC_WEAK
            return manager.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
        }
        return activity.packageManager.hasSystemFeature(
            android.content.pm.PackageManager.FEATURE_FINGERPRINT,
        )
    }

    private fun enrolled(): Boolean = wrapFile().exists()

    private fun bootLocked(): Boolean =
        enrolled() && prefs().getInt(KEY_BOOT_COUNT, -1) != currentBootCount()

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
        if (vek == null || vek.size != VEK_LEN) return sendError("badkey")
        try {
            // Re-enrollment replaces any previous wrap and key.
            deleteKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, createKey())
            prompt(
                title = "Enable biometric unlock",
                subtitle = "Confirm it's you to protect your vault key",
                cipher = cipher,
                onSuccess = { c ->
                    try {
                        val ct = c.doFinal(vek)
                        val iv = c.iv
                        writeWrap(iv, ct)
                        prefs().edit().putInt(KEY_BOOT_COUNT, currentBootCount()).apply()
                        send("pandex://app/biometric/enabled?token=$token")
                        send(status("biometric/status"))
                    } catch (e: Exception) {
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
            val wrap = readWrap()
            if (wrap == null) return sendError("unavailable")
            val (iv, ct) = wrap
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, loadKey(), GCMParameterSpec(128, iv))
            prompt(
                title = "Unlock Pandex",
                subtitle = "Confirm it's you to unlock your vault",
                cipher = cipher,
                onSuccess = { c ->
                    try {
                        val vek = c.doFinal(ct)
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
            deleteWrapAndKey()
            send("pandex://app/biometric/disabled?token=$token")
            sendError("invalidated")
        } catch (e: Exception) {
            sendError("unavailable")
        }
    }

    private fun disable() {
        deleteWrapAndKey()
        send("pandex://app/biometric/disabled?token=$token")
        send(status("biometric/status"))
    }

    /** A master-password unlock clears the reboot lock (P8 policy). */
    private fun rearm() {
        if (enrolled()) {
            prefs().edit().putInt(KEY_BOOT_COUNT, currentBootCount()).apply()
        }
        send(status("biometric/status"))
    }

    // --- BiometricPrompt -----------------------------------------------------

    private fun prompt(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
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
                    val c = result.cryptoObject?.cipher
                    if (c == null) sendError("failed") else onSuccess(c)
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

    // --- Keystore / wrap storage ----------------------------------------------

    private fun createKey(): java.security.Key {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUnlockedDeviceRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        if (Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        try {
            generator.init(builder.build())
            return generator.generateKey()
        } catch (e: android.security.keystore.StrongBoxUnavailableException) {
            // StrongBox is preferred but not required (roadmap P8).
            builder.setIsStrongBoxBacked(false)
            generator.init(builder.build())
            return generator.generateKey()
        }
    }

    private fun loadKey(): java.security.Key {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return ks.getKey(KEY_ALIAS, null)
            ?: throw IllegalStateException("biometric key missing")
    }

    private fun deleteKey() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
    }

    private fun wrapFile(): File = File(activity.filesDir, "biometric-vek.wrap")

    /** iv[12] || AES-GCM(VEK)[48]; atomic write, app-private (0600). */
    private fun writeWrap(iv: ByteArray, ct: ByteArray) {
        val file = wrapFile()
        val tmp = File(activity.filesDir, "biometric-vek.wrap.tmp")
        tmp.outputStream().use {
            it.write(iv)
            it.write(ct)
        }
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IllegalStateException("wrap rename failed")
        }
    }

    private fun readWrap(): Pair<ByteArray, ByteArray>? {
        val bytes = try {
            wrapFile().readBytes()
        } catch (e: Exception) {
            return null
        }
        if (bytes.size != IV_LEN + VEK_LEN + TAG_LEN) return null
        return bytes.copyOfRange(0, IV_LEN) to bytes.copyOfRange(IV_LEN, bytes.size)
    }

    private fun deleteWrapAndKey() {
        wrapFile().delete()
        deleteKey()
        prefs().edit().remove(KEY_BOOT_COUNT).apply()
    }

    private fun prefs() =
        activity.getSharedPreferences("pandex_biometric", Activity.MODE_PRIVATE)

    private fun currentBootCount(): Int =
        Settings.Global.getInt(activity.contentResolver, Settings.Global.BOOT_COUNT, 0)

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
        private const val KEY_ALIAS = "pandex-biometric-vek"
        private const val KEY_BOOT_COUNT = "boot_count"
        private const val VEK_LEN = 32
        private const val IV_LEN = 12
        private const val TAG_LEN = 16
    }
}
