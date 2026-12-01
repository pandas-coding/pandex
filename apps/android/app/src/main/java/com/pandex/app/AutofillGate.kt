package com.pandex.app

import android.content.Context
import com.pandex.autofill.VaultProvider
import java.security.SecureRandom

/**
 * The host half of the autofill authorization toggle (P10). The NSH shell
 * opens `pandex://host/autofill/...` URLs (caught by MainActivity's
 * OpenUrlHandler); this writes the flag the main-process [VaultProvider]
 * reads, and replies through NshView.openUrl as
 * `pandex://app/autofill/status?token=...&enabled=...`.
 *
 * Like the biometric channel, the token is random per process launch so a URL
 * injected from outside (an ACTION_VIEW intent) cannot flip the authorization.
 * Revoking takes effect on the provider's very next call.
 */
class AutofillGate(
    private val context: Context,
    private val send: (String) -> Unit,
) {
    private val token: String = randomHex(16)

    fun handle(url: String): Boolean {
        if (!url.startsWith("pandex://host/autofill/")) return false
        val cmd = url.removePrefix("pandex://host/").substringBefore('?')
        android.util.Log.d(TAG, "handle $cmd")
        when (cmd) {
            "autofill/hello" -> send(status("autofill/hello"))
            "autofill/status" -> send(status("autofill/status"))
            "autofill/enable" -> {
                setEnabled(true)
                send(status("autofill/status"))
            }
            "autofill/disable" -> {
                setEnabled(false)
                send(status("autofill/status"))
            }
        }
        return true
    }

    private fun status(cmd: String): String {
        val enabled = if (isEnabled()) 1 else 0
        return "pandex://app/$cmd?token=$token&enabled=$enabled"
    }

    private fun isEnabled(): Boolean =
        prefs().getBoolean(VaultProvider.KEY_ENABLED, true)

    private fun setEnabled(value: Boolean) {
        prefs().edit().putBoolean(VaultProvider.KEY_ENABLED, value).apply()
    }

    private fun prefs() =
        context.getSharedPreferences(VaultProvider.PREFS, Context.MODE_PRIVATE)

    private fun randomHex(bytes: Int): String {
        val buf = ByteArray(bytes)
        SecureRandom().nextBytes(buf)
        return buf.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val TAG = "PandexAutofillGate"
    }
}