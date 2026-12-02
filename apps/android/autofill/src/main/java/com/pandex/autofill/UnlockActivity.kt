package com.pandex.autofill

import android.app.Activity
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * The autofill process's unlock screen (P10). Launched either by the fill
 * response's authentication IntentSender (the framework re-requests fill once
 * this returns RESULT_OK) or directly by the service for a pending save.
 *
 * It unlocks [VaultSession] in THIS process: a biometric via the shared
 * [BiometricKey] Keystore wrap (the VEK is unwrapped locally and never crosses
 * a process boundary), with a master-password fallback for devices without
 * biometrics or after a reboot. FLAG_SECURE covers the window (M0 gate 2).
 */
class UnlockActivity : Activity() {
    private lateinit var password: EditText
    private lateinit var error: TextView
    private var biometricStarted = false

    // Fill-authentication target (passed by the service); null for a save launch.
    private var usernameId: android.view.autofill.AutofillId? = null
    private var passwordId: android.view.autofill.AutofillId? = null
    private var domain: String = ""
    private var isWeb = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        usernameId = intent.getParcelableExtra(EXTRA_USERNAME_ID)
        passwordId = intent.getParcelableExtra(EXTRA_PASSWORD_ID)
        domain = intent.getStringExtra(EXTRA_DOMAIN).orEmpty()
        isWeb = intent.getBooleanExtra(EXTRA_IS_WEB, false)
        // Already unlocked (e.g. the framework re-launched us after a prior
        // unlock): return the datasets immediately.
        if (VaultSession.isUnlocked()) {
            finishOk()
            return
        }
        // The service may have been unbound (or the process restarted) since
        // the fill response; ensure the session is prepared before unlocking.
        VaultSession.prepareFromProvider(this)
        buildUi()
    }

    override fun onResume() {
        super.onResume()
        if (!biometricStarted &&
            BiometricKey.capable(this) &&
            BiometricKey.enrolled(this) &&
            !BiometricKey.bootLocked(this)
        ) {
            biometricStarted = true
            startBiometric()
        }
    }

    private fun buildUi() {
        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()

        password = EditText(this).apply {
            hint = "Master password"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            setSingleLine()
        }
        error = TextView(this).apply {
            setTextColor(Color.parseColor("#DC3545"))
            textSize = 13f
            visibility = View.GONE
        }
        val unlock = Button(this).apply {
            setText(R.string.pandex_unlock_button)
            setOnClickListener { unlockWithPassword() }
        }
        val cancel = Button(this).apply {
            setText(R.string.pandex_unlock_cancel)
            setOnClickListener { cancel() }
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = GradientDrawable().apply {
                cornerRadius = dp(16).toFloat()
                setColor(Color.parseColor("#232135"))
            }
            addView(TextView(context).apply {
                setText(R.string.pandex_unlock_title)
                textSize = 20f
                setTextColor(Color.WHITE)
            })
            addView(TextView(context).apply {
                setText(R.string.pandex_unlock_subtitle)
                textSize = 13f
                setTextColor(Color.parseColor("#A09CB0"))
            })
            addView(password)
            addView(error)
            addView(unlock)
            addView(cancel)
        }
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#B3000000"))
            addView(card, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER,
            ).apply {
                marginStart = dp(24)
                marginEnd = dp(24)
            })
        }
        setContentView(root)
    }

    private fun startBiometric() {
        if (Build.VERSION.SDK_INT < 28) return
        try {
            val wrap = BiometricKey.readWrap(this) ?: return
            val (iv, ct) = wrap
            val promptCipher = BiometricKey.triggerCipher()
            val prompt = BiometricPrompt.Builder(this)
                .setTitle(getString(R.string.pandex_unlock_title))
                .setSubtitle(getString(R.string.pandex_unlock_subtitle))
                .setNegativeButton("Use master password", mainExecutor) { _, _ ->
                    // Stay on the master-password UI.
                }
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(promptCipher),
                CancellationSignal(),
                mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                            cipher.init(
                                Cipher.DECRYPT_MODE,
                                BiometricKey.loadKey(),
                                GCMParameterSpec(128, iv),
                            )
                            val vek = cipher.doFinal(ct)
                            val ok = VaultSession.unlockWithPlatformKey(vek)
                            vek.fill(0)
                            if (ok) finishOk() else showError("Biometric unlock failed")
                        } catch (e: Exception) {
                            showError("Biometric unlock failed")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                            errorCode == BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                        ) {
                            return // user chose the master-password fallback
                        }
                        showError("Biometric unavailable — use your master password")
                    }
                },
            )
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            BiometricKey.deleteWrapAndKey(this)
            showError("Biometrics changed — use your master password")
        } catch (e: Exception) {
            showError("Biometric unavailable — use your master password")
        }
    }

    private fun unlockWithPassword() {
        val pw = password.text.toString()
        if (pw.isEmpty()) {
            showError("Enter your master password")
            return
        }
        if (VaultSession.unlockWithPassword(pw)) {
            password.text = null
            finishOk()
        } else {
            showError("Wrong password")
        }
    }

    private fun finishOk() {
        // A pending save (if any) is completed here.
        VaultSession.completePendingSave()
        // Fill authentication: return the datasets via EXTRA_AUTHENTICATION_RESULT
        // so the framework applies them directly (the documented flow).
        val reply = android.content.Intent()
        if (usernameId != null || passwordId != null) {
            val response = VaultSession.buildFillResponse(
                usernameId, passwordId, domain, isWeb, packageName,
            )
            if (response != null) {
                reply.putExtra(
                    android.view.autofill.AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                    response,
                )
            }
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun cancel() {
        VaultSession.cancelPendingSave()
        setResult(RESULT_CANCELED)
        finish()
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        cancel()
    }

    private fun showError(message: String) {
        error.text = message
        error.visibility = View.VISIBLE
    }

    companion object {
        const val EXTRA_USERNAME_ID = "pandex.username_id"
        const val EXTRA_PASSWORD_ID = "pandex.password_id"
        const val EXTRA_DOMAIN = "pandex.domain"
        const val EXTRA_IS_WEB = "pandex.is_web"
    }
}