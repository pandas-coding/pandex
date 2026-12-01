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
 * P9 instrumented smoke: load libpandex_ffi.so in this (autofill-side)
 * process and drive the UniFFI facade end to end. The facade is a pure
 * marshaling layer over pandex-core; all security decisions stay in Rust.
 */
@RunWith(AndroidJUnit4::class)
class PandexFfiSmokeTest {
    @Test
    fun facadeRoundTrip() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val vaultFile = File(context.filesDir, "ffi-smoke-vault.pandex")
        vaultFile.delete()

        PandexVault(vaultFile.absolutePath).use { vault ->
            // First run: no vault yet, locked.
            val first = vault.snapshot()
            assertFalse(first.hasVault)
            assertTrue(first.isLocked)

            vault.createVault("correct horse")
            assertTrue(vault.snapshot().hasVault)
            assertFalse(vault.snapshot().isLocked)

            val id = vault.addEntry(
                EntryDraftRecord(
                    title = "GitHub",
                    username = "octocat@example.com",
                    password = "s3cret",
                    urls = listOf("https://github.com/login"),
                    notes = "",
                ),
            )
            assertEquals(1uL, vault.snapshot().itemCount)

            // Domain-filtered summaries never carry the password.
            val matches = vault.entriesForDomain("github.com")
            assertEquals(1, matches.size)
            assertEquals(id, matches[0].id)
            assertEquals("GitHub", matches[0].title)
            assertTrue(vault.entriesForDomain("evil.example.com").isEmpty())

            // On-demand disclosure is a separate command.
            assertEquals("s3cret", vault.entry(id).password)

            // Lock zeroizes; wrong password rejected; unlock restores.
            vault.lock()
            assertTrue(vault.snapshot().isLocked)
            assertTrue(vault.entriesForDomain("github.com").isEmpty())
            try {
                vault.entry(id)
                throw AssertionError("entry() must fail while locked")
            } catch (expected: PandexException.Locked) {
                // expected
            }
            try {
                vault.unlock("wrong-password")
                throw AssertionError("wrong password must be rejected")
            } catch (expected: PandexException.InvalidPassword) {
                // expected
            }
            vault.unlock("correct horse")
            assertEquals(1uL, vault.snapshot().itemCount)
            assertEquals("s3cret", vault.entry(id).password)
        }

        // The on-disk image is ciphertext only.
        val bytes = vaultFile.readBytes()
        assertTrue(bytes.size > 6)
        assertEquals("PANDEX", String(bytes, 0, 6, Charsets.US_ASCII))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("s3cret"))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("octocat"))
        vaultFile.delete()
    }
}