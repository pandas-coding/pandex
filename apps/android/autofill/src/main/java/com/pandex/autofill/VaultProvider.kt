package com.pandex.autofill

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import java.io.File

/**
 * The main-process authorization gate for autofill (P10). Runs in the main
 * process (declared with `android:process="com.pandex.app"`), `exported=false`
 * so only this app's own processes can call it. It hands the autofill process
 * the **encrypted** vault image — never plaintext, never the VEK — and only
 * while the user's autofill authorization is enabled. Revoking the toggle in
 * the main app makes the very next call return `authorized=false`, so the
 * service immediately stops filling.
 *
 * The image is ciphertext (PANDEX v1); without the VEK — which the autofill
 * process unwraps locally from the Keystore after its own biometric — it is
 * useless. The master password / KEK never leave the main process.
 *
 * Call-only provider: `call("image")` returns a Bundle with `authorized`,
 * `path` (the vault file, for the save flow's atomic write) and `image` (the
 * ciphertext bytes, absent when no vault exists yet).
 */
class VaultProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        val context = context ?: return null
        if (method != "image") return null
        val result = Bundle()
        val authorized = prefs(context).getBoolean(KEY_ENABLED, true)
        result.putBoolean("authorized", authorized)
        if (!authorized) return result
        val vault = vaultFile(context)
        result.putString("path", vault.absolutePath)
        if (vault.exists()) {
            result.putByteArray("image", vault.readBytes())
        }
        return result
    }

    /** The NSH app keeps its vault at filesDir/nsh/<app id>/vault.pandex. */
    private fun vaultFile(context: Context): File =
        File(context.filesDir, "nsh/${context.packageName}/vault.pandex")

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // A call-only provider: the CRUD surface is unused.
    override fun query(uri: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, s: String?, a: Array<String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, s: String?, a: Array<String>?): Int = 0

    companion object {
        const val PREFS = "pandex_autofill"
        const val KEY_ENABLED = "enabled"
    }
}