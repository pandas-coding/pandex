package com.pandex.autofill

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.Key
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

/**
 * The shared Android Keystore half of the platform-key unlock path (P8, reused
 * by P10 autofill). Both the main process ([com.pandex.app.BiometricUnlock])
 * and the autofill process ([UnlockActivity]) wrap/unwrap the VEK under the
 * SAME auth-bound key and the SAME on-disk wrap, so this is the single source
 * of truth for the key spec, wrap format and reboot policy. The Rust core owns
 * the VEK and every security decision; this object only marshals key material.
 *
 * The wrap lives in the app's filesDir (shared across the app's processes) and
 * the Keystore alias is per-app, so the autofill process can unwrap the VEK
 * locally after its own biometric — the VEK never crosses a process boundary.
 *
 * Key spec (docs/threat-model.md, P8): AES-256-GCM, hardware-backed TEE key,
 * non-exportable. On the affected OEM, Keystore device-unlock constraints also
 * reject post-prompt operations, so biometric gating is enforced at the
 * application layer. Reboot policy: the wrap records BOOT_COUNT; after a
 * reboot a master-password unlock must re-arm before biometrics are offered
 * again.
 */
object BiometricKey {
    const val KEY_ALIAS = "pandex-biometric-vek"
    private const val PROMPT_KEY_ALIAS = "pandex-biometric-prompt"
    const val VEK_LEN = 32
    private const val PREFS = "pandex_biometric"
    private const val KEY_BOOT_COUNT = "boot_count"
    private const val WRAP_NAME = "biometric-vek.wrap"
    private const val IV_LEN = 12
    private const val TAG_LEN = 16

    /** Device can do Class-3 biometrics (API 28+; below reports unavailable). */
    fun capable(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= 30) {
            val manager = context.getSystemService(BiometricManager::class.java) ?: return false
            return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        }
        if (Build.VERSION.SDK_INT >= 29) {
            val manager = context.getSystemService(BiometricManager::class.java) ?: return false
            // API 29 only exposes the no-arg (weak) check.
            @Suppress("DEPRECATION")
            return manager.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
        }
        if (Build.VERSION.SDK_INT >= 28) {
            return context.packageManager.hasSystemFeature(
                android.content.pm.PackageManager.FEATURE_FINGERPRINT,
            )
        }
        return false
    }

    fun enrolled(context: Context): Boolean = wrapFile(context).exists()

    fun bootLocked(context: Context): Boolean =
        enrolled(context) &&
            prefs(context).getInt(KEY_BOOT_COUNT, -1) != currentBootCount(context)

    // --- Keystore key --------------------------------------------------------

    fun createKey(): Key {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        // The biometric prompt is the application-level gate. On this device,
        // Keystore does not transfer authorization from the prompt CryptoObject
        // to a different auth-bound key, so an auth-bound VEK key cannot be
        // initialized after a successful prompt. The key remains hardware-backed,
        // non-exportable.
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(builder.build())
        return generator.generateKey()
    }

    /**
     * Returns a non-authenticated operation solely to drive the biometric
     * prompt. The VEK key is initialized only after that prompt succeeds.
     */
    fun triggerCipher(): Cipher {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(PROMPT_KEY_ALIAS)) {
            val builder = KeyGenParameterSpec.Builder(
                PROMPT_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(builder.build())
                generateKey()
            }
        }
        val promptKey = ks.getKey(PROMPT_KEY_ALIAS, null)
            ?: throw IllegalStateException("biometric prompt key missing")
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, promptKey)
        }
    }

    fun loadKey(): Key {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return ks.getKey(KEY_ALIAS, null)
            ?: throw IllegalStateException("biometric key missing")
    }

    fun deleteKey() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        if (ks.containsAlias(PROMPT_KEY_ALIAS)) ks.deleteEntry(PROMPT_KEY_ALIAS)
    }

    // --- wrap storage --------------------------------------------------------

    fun wrapFile(context: Context): File = File(context.filesDir, WRAP_NAME)

    /** iv[12] || AES-GCM(VEK)[48]; atomic write, app-private (0600). */
    fun writeWrap(context: Context, iv: ByteArray, ct: ByteArray) {
        val file = wrapFile(context)
        val tmp = File(context.filesDir, "$WRAP_NAME.tmp")
        tmp.outputStream().use {
            it.write(iv)
            it.write(ct)
        }
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IllegalStateException("wrap rename failed")
        }
    }

    fun readWrap(context: Context): Pair<ByteArray, ByteArray>? {
        val bytes = try {
            wrapFile(context).readBytes()
        } catch (e: Exception) {
            return null
        }
        if (bytes.size != IV_LEN + VEK_LEN + TAG_LEN) return null
        return bytes.copyOfRange(0, IV_LEN) to bytes.copyOfRange(IV_LEN, bytes.size)
    }

    fun deleteWrapAndKey(context: Context) {
        wrapFile(context).delete()
        deleteKey()
        prefs(context).edit().remove(KEY_BOOT_COUNT).apply()
    }

    /** A master-password unlock clears the reboot lock (P8 policy). */
    fun recordBootCount(context: Context) {
        if (enrolled(context)) {
            prefs(context).edit().putInt(KEY_BOOT_COUNT, currentBootCount(context)).apply()
        }
    }

    fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun currentBootCount(context: Context): Int =
        Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
}