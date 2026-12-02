package com.pandex.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews

/**
 * The real Pandex autofill service (P10), replacing the M0 spike. Runs in the
 * `:autofill` process and loads `libpandex_ffi.so` (never the NSH UI engine).
 *
 * Trust boundary (docs/threat-model.md): the encrypted vault image comes from
 * the main process [VaultProvider] — the revocable authorization gate — and is
 * decrypted here by the Rust core via the UniFFI facade, using a VEK this
 * process unwraps locally from the Keystore after its own biometric. The
 * master password / KEK never leave the main process; the VEK never crosses a
 * process boundary. Only domain-filtered summaries become fill datasets, and
 * a single credential is disclosed on demand per dataset.
 *
 * Matching: web forms use the page's webDomain with eTLD+1 merging
 * (`entriesForDomain`); native apps use their package name with exact match
 * only (`entriesForHost`), so a lookalike package cannot phish credentials.
 */
class PandexAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        signal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (signal.isCanceled) return
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val fields = structure.collectFields()
        if (fields.usernameId == null && fields.passwordId == null) {
            callback.onSuccess(null)
            return
        }
        if (!prepareFromProvider()) {
            callback.onSuccess(null)
            return
        }
        if (signal.isCanceled) return

        if (!VaultSession.isUnlocked()) {
            callback.onSuccess(authResponse(fields))
            return
        }
        VaultSession.touch()
        val facade = VaultSession.facade()
        if (facade == null) {
            callback.onSuccess(null)
            return
        }
        val domain = fields.webDomain ?: fields.packageName.orEmpty()
        val matches =
            if (fields.webDomain != null) facade.entriesForDomain(domain)
            else facade.entriesForHost(domain)

        val response = FillResponse.Builder()
        for (summary in matches) {
            if (signal.isCanceled) return
            val entry = try {
                facade.entry(summary.id)
            } catch (e: Exception) {
                continue
            }
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
            presentation.setTextViewText(
                android.R.id.text1,
                "${entry.title}  ·  ${entry.username}",
            )
            val dataset = Dataset.Builder(presentation)
            fields.usernameId?.let { dataset.setValue(it, AutofillValue.forText(entry.username)) }
            fields.passwordId?.let { dataset.setValue(it, AutofillValue.forText(entry.password)) }
            response.addDataset(dataset.build())
        }
        saveInfo(fields)?.let { response.setSaveInfo(it) }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val fields = structure.collectFields()
        val values = structure.currentValues(fields)
        if (values.password.isEmpty()) {
            callback.onSuccess()
            return
        }
        val domain = fields.webDomain ?: fields.packageName.orEmpty()
        if (domain.isEmpty()) {
            callback.onSuccess()
            return
        }
        val url = if (fields.webDomain != null) "https://$domain" else "android://$domain"

        if (!VaultSession.isUnlocked()) {
            if (!prepareFromProvider()) {
                callback.onFailure("Pandex is locked")
                return
            }
        }
        if (VaultSession.isUnlocked()) {
            if (VaultSession.save(domain, values.username, values.password, url)) {
                callback.onSuccess()
            } else {
                callback.onFailure("Could not save the login")
            }
            return
        }
        // Locked: authenticate, then the activity completes the pending save.
        VaultSession.pendingSave =
            VaultSession.PendingSave(domain, values.username, values.password, url, callback)
        val intent = Intent(this, UnlockActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(intent)
    }

    // The session is a process-wide singleton that must survive service
    // re-binding: the system destroys/recreates the service around the auth
    // round-trip, and the unlocked session has to persist for the re-fill.
    // Its idle auto-lock timer (not the service lifetime) cleans it up.

    /** Fetch the encrypted image through the main-process authorization gate. */
    private fun prepareFromProvider(): Boolean = VaultSession.prepareFromProvider(this)

    private var authRequestCode = 0

    /** Locked: an "Unlock Pandex" authentication presentation. The unlock
     *  activity returns the datasets via `EXTRA_AUTHENTICATION_RESULT` (the
     *  documented flow), so the framework applies them directly on RESULT_OK
     *  without needing a re-fill round-trip. The field ids/domain are passed
     *  to the activity so it can build that response after unlocking. */
    private fun authResponse(fields: FillFields): FillResponse {
        val ids = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
        val domain = fields.webDomain ?: fields.packageName.orEmpty()
        val intent = Intent(this, UnlockActivity::class.java).apply {
            putExtra(UnlockActivity.EXTRA_USERNAME_ID, fields.usernameId)
            putExtra(UnlockActivity.EXTRA_PASSWORD_ID, fields.passwordId)
            putExtra(UnlockActivity.EXTRA_DOMAIN, domain)
            putExtra(UnlockActivity.EXTRA_IS_WEB, fields.webDomain != null)
        }
        val pending = PendingIntent.getActivity(
            this, authRequestCode++, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
        presentation.setTextViewText(android.R.id.text1, "Unlock Pandex…")
        return FillResponse.Builder()
            .setAuthentication(ids, pending.intentSender, presentation)
            .build()
    }

    private fun saveInfo(fields: FillFields): SaveInfo? {
        val ids = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
        if (ids.isEmpty()) return null
        return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, ids).build()
    }

    // --- AssistStructure parsing -------------------------------------------

    private class FillFields(
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val webDomain: String?,
        val packageName: String?,
    )

    private class Values(val username: String, val password: String)

    private fun AssistStructure.collectFields(): FillFields {
        var username: AutofillId? = null
        var password: AutofillId? = null
        var webDomain: String? = null
        fun walk(node: AssistStructure.ViewNode) {
            if (webDomain == null && !node.webDomain.isNullOrEmpty()) {
                webDomain = node.webDomain
            }
            if (node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints
                val variation = node.inputType and InputType.TYPE_MASK_VARIATION
                val isPassword = hints?.contains(View.AUTOFILL_HINT_PASSWORD) == true ||
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                val isUsername = hints?.contains(View.AUTOFILL_HINT_USERNAME) == true ||
                    hints?.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS) == true
                if (password == null && isPassword) {
                    password = node.autofillId
                } else if (username == null && isUsername) {
                    username = node.autofillId
                }
            }
            for (i in 0 until node.childCount) walk(node.getChildAt(i))
        }
        for (i in 0 until windowNodeCount) walk(getWindowNodeAt(i).rootViewNode)
        return FillFields(username, password, webDomain, activityComponent?.packageName)
    }

    private fun AssistStructure.currentValues(fields: FillFields): Values {
        var username = ""
        var password = ""
        fun walk(node: AssistStructure.ViewNode) {
            val value = node.autofillValue
            if (value != null && value.isText) {
                when (node.autofillId) {
                    fields.usernameId -> username = value.textValue.toString()
                    fields.passwordId -> password = value.textValue.toString()
                }
            }
            for (i in 0 until node.childCount) walk(node.getChildAt(i))
        }
        for (i in 0 until windowNodeCount) walk(getWindowNodeAt(i).rootViewNode)
        return Values(username, password)
    }
}