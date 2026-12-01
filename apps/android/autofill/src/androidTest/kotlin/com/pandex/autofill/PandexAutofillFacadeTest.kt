package com.pandex.autofill

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.pandex.ffi.EntryDraftRecord
import com.pandex.ffi.PandexException
import com.pandex.ffi.PandexVault
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * P10 instrumented trust-boundary + matching test. Exercises the autofill
 * read path: the encrypted image is injected via [PandexVault.fromImage] (as
 * the ContentProvider would hand it over), and while locked nothing is
 * disclosed. Web domains merge by eTLD+1; native package names match exactly
 * so a lookalike package cannot phish credentials. The save flow writes back
 * to the vault file. (The platform-key unlock itself is covered by the Rust
 * facade tests and the on-device biometric E2E.)
 */
@RunWith(AndroidJUnit4::class)
class PandexAutofillFacadeTest {
    @Test
    fun fromImageTrustBoundaryMatchingAndSave() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val vaultFile = File(context.filesDir, "p10-facade-vault.pandex")
        vaultFile.delete()

        // Seed a vault with a web login and a native-app login.
        PandexVault(vaultFile.absolutePath).use { seed ->
            seed.createVault("correct horse")
            seed.addEntry(
                EntryDraftRecord(
                    title = "Example", username = "web-user", password = "web-pw",
                    urls = listOf("https://login.example.com"), notes = "",
                ),
            )
            seed.addEntry(
                EntryDraftRecord(
                    title = "Bank", username = "app-user", password = "app-pw",
                    urls = listOf("android://com.bank.app"), notes = "",
                ),
            )
        }
        val image = vaultFile.readBytes()

        // The autofill process injects the provider's image (no file read).
        PandexVault.fromImage(vaultFile.absolutePath, image).use { vault ->
            // Locked: nothing is disclosed (trust boundary).
            assertTrue(vault.snapshot().isLocked)
            assertTrue(vault.entriesForDomain("example.com").isEmpty())
            assertTrue(vault.entriesForHost("com.bank.app").isEmpty())

            vault.unlock("correct horse")

            // Web: eTLD+1 merging across subdomains.
            val web = vault.entriesForDomain("www.example.com")
            assertEquals(1, web.size)
            assertEquals("web-user", web[0].username)
            assertEquals("web-pw", vault.entry(web[0].id).password)
            // A different registrable domain never matches.
            assertTrue(vault.entriesForDomain("example.com.evil.net").isEmpty())
            assertTrue(vault.entriesForDomain("evil-example.com").isEmpty())

            // Native: exact package match; a lookalike package is rejected.
            val app = vault.entriesForHost("com.bank.app")
            assertEquals(1, app.size)
            assertEquals("app-pw", vault.entry(app[0].id).password)
            assertTrue(vault.entriesForHost("com.evil.bank.app").isEmpty())

            // Save flow: a new credential persists to the vault file.
            vault.addEntry(
                EntryDraftRecord(
                    title = "example.com", username = "new-user", password = "new-pw",
                    urls = listOf("https://example.com"), notes = "",
                ),
            )
            vault.lock()
            assertTrue(vault.entriesForDomain("example.com").isEmpty())
        }

        // The main process sees the saved entry on its next unlock.
        PandexVault(vaultFile.absolutePath).use { reopened ->
            reopened.unlock("correct horse")
            assertEquals(3uL, reopened.snapshot().itemCount)
            assertTrue(reopened.entriesForDomain("example.com").any { it.username == "new-user" })
        }

        // On-disk image is ciphertext only.
        val bytes = vaultFile.readBytes()
        assertEquals("PANDEX", String(bytes, 0, 6, Charsets.US_ASCII))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("new-pw"))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("web-pw"))
        vaultFile.delete()
    }

    @Test
    fun lockedDisclosureIsRejected() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val vaultFile = File(context.filesDir, "p10-locked-vault.pandex")
        vaultFile.delete()
        val image = PandexVault(vaultFile.absolutePath).use { seed ->
            seed.createVault("correct horse")
            seed.addEntry(
                EntryDraftRecord(
                    title = "Example", username = "u", password = "p",
                    urls = listOf("https://example.com"), notes = "",
                ),
            )
            vaultFile.readBytes()
        }
        PandexVault.fromImage(vaultFile.absolutePath, image).use { vault ->
            try {
                vault.entry("any-id")
                throw AssertionError("entry() must fail while locked")
            } catch (expected: PandexException.Locked) {
                // expected
            }
            assertTrue(vault.entriesForDomain("example.com").isEmpty())
        }
        vaultFile.delete()
    }
}