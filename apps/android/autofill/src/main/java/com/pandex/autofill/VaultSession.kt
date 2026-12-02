package com.pandex.autofill

import android.os.Handler
import android.os.Looper
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.pandex.ffi.EntryDraftRecord
import com.pandex.ffi.PandexException
import com.pandex.ffi.PandexVault

/**
 * The autofill process's short-lived unlocked session (P10). Both
 * [PandexAutofillService] and [UnlockActivity] run in `:autofill`, so this
 * singleton carries the facade across the authentication round-trip: the
 * service returns an "unlock" fill response, the activity authenticates and
 * unlocks the session, the framework re-requests fill and the service now
 * finds an unlocked session.
 *
 * The facade is built from the encrypted image the main process
 * ContentProvider handed over ([PandexVault.fromImage]) — this process never
 * reads the vault file on its own. The VEK is unwrapped locally from the
 * Keystore after a biometric and lives only inside the Rust core; it is
 * zeroized on [lock]. An idle timer locks the session after [AUTO_LOCK_MS] so
 * the VEK does not linger in the autofill process.
 */
object VaultSession {
    private const val AUTO_LOCK_MS = 30_000L

    private var vault: PandexVault? = null
    private val handler = Handler(Looper.getMainLooper())
    private val autoLock = Runnable { lock() }

    /** A save waiting for the user to authenticate (set by the service). */
    var pendingSave: PendingSave? = null
        @Synchronized get
        @Synchronized set

    class PendingSave(
        val title: String,
        val username: String,
        val password: String,
        val url: String,
        val callback: SaveCallback,
    )


    /** Build (or rebuild) the locked facade from the provider's image. A live
     *  unlocked session is kept as-is so the auth round-trip is not lost. */
    @Synchronized
    fun prepare(vaultPath: String, image: ByteArray) {
        if (isUnlocked()) return
        vault?.close()
        vault = PandexVault.fromImage(vaultPath, image)
    }

    /** Fetch the encrypted image through the main-process authorization gate
     *  and prepare the session. Shared by the service and the unlock activity
     *  so the session survives service re-binding and process restarts. */
    @Synchronized
    fun prepareFromProvider(context: android.content.Context): Boolean {
        val gate = try {
            context.contentResolver.call(
                android.net.Uri.parse("content://${context.packageName}.vault"),
                "image", null, null,
            )
        } catch (e: Exception) {
            null
        } ?: return false
        if (!gate.getBoolean("authorized")) {
            lock()
            return false
        }
        val path = gate.getString("path") ?: return false
        val image = gate.getByteArray("image") ?: return false
        prepare(path, image)
        return true
    }

    @Synchronized
    fun isUnlocked(): Boolean = vault?.snapshot()?.isLocked == false

    @Synchronized
    fun facade(): PandexVault? = vault

    /** Build the fill datasets from the unlocked session. The unlock activity
     *  returns this via `EXTRA_AUTHENTICATION_RESULT` so the framework applies
     *  it directly (the documented authentication flow — no re-fill needed). */
    @Synchronized
    fun buildFillResponse(
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        domain: String,
        isWeb: Boolean,
        packageName: String,
    ): FillResponse? {
        val v = vault ?: return null
        if (!isUnlocked()) return null
        val matches =
            if (isWeb) v.entriesForDomain(domain) else v.entriesForHost(domain)
        val response = FillResponse.Builder()
        for (summary in matches) {
            val entry = try {
                v.entry(summary.id)
            } catch (e: PandexException) {
                continue
            }
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
            presentation.setTextViewText(
                android.R.id.text1,
                "${entry.title}  ·  ${entry.username}",
            )
            val dataset = Dataset.Builder(presentation)
            usernameId?.let { dataset.setValue(it, AutofillValue.forText(entry.username)) }
            passwordId?.let { dataset.setValue(it, AutofillValue.forText(entry.password)) }
            response.addDataset(dataset.build())
        }
        val ids = listOfNotNull(usernameId, passwordId).toTypedArray()
        if (ids.isNotEmpty()) {
            response.setSaveInfo(SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, ids).build())
        }
        touch()
        return response.build()
    }

    @Synchronized
    fun unlockWithPlatformKey(vek: ByteArray): Boolean {
        val v = vault ?: return false
        return try {
            v.unlockWithPlatformKey(vek)
            touch()
            true
        } catch (e: PandexException) {
            false
        }
    }

    @Synchronized
    fun unlockWithPassword(password: String): Boolean {
        val v = vault ?: return false
        return try {
            v.unlock(password)
            touch()
            true
        } catch (e: PandexException) {
            // Log the error type only, never the password or key material.
            android.util.Log.e("PandexSession", "unlock failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /** Persist a new credential straight to the vault file (the save flow). */
    @Synchronized
    fun save(title: String, username: String, password: String, url: String): Boolean {
        val v = vault ?: return false
        return try {
            v.addEntry(
                EntryDraftRecord(
                    title = title,
                    username = username,
                    password = password,
                    urls = listOf(url),
                    notes = "",
                ),
            )
            touch()
            true
        } catch (e: PandexException) {
            false
        }
    }

    /** Finish a save that was waiting for authentication. */
    @Synchronized
    fun completePendingSave() {
        val save = pendingSave ?: return
        pendingSave = null
        if (save(save.title, save.username, save.password, save.url)) {
            save.callback.onSuccess()
        } else {
            save.callback.onFailure("Could not save the login")
        }
    }

    @Synchronized
    fun cancelPendingSave() {
        val save = pendingSave ?: return
        pendingSave = null
        save.callback.onFailure("Canceled")
    }

    /** Reset the idle auto-lock timer (called on every unlock/use). */
    @Synchronized
    fun touch() {
        handler.removeCallbacks(autoLock)
        handler.postDelayed(autoLock, AUTO_LOCK_MS)
    }

    @Synchronized
    fun lock() {
        handler.removeCallbacks(autoLock)
        vault?.lock()
    }

    @Synchronized
    fun close() {
        lock()
        vault?.close()
        vault = null
    }
}