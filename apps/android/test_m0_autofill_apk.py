import os
from pathlib import Path
import subprocess
import unittest
from zipfile import ZipFile


ANDROID = Path(__file__).resolve().parent
APK_DIR = ANDROID / "app/build/outputs/apk"
# P10: the real autofill service ships in BOTH variants (the M0 spike service
# is gone). The debug-only test login fixture remains for on-device E2E.
REAL_CLASSES = ("PandexAutofillService", "UnlockActivity", "VaultProvider")
SPIKE_CLASSES = ("SpikeLoginActivity",)


class AutofillApkTest(unittest.TestCase):
    def check_variant(self, variant, filename, includes_spike):
        aapt2 = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0/aapt2"
        apk = APK_DIR / variant / filename
        manifest = subprocess.check_output(
            [aapt2, "dump", "xmltree", apk, "--file", "AndroidManifest.xml"], text=True
        )
        self.assertIn("com.pandex.app", manifest)
        self.assertIn(".MainActivity", manifest)
        self.assertNotIn("android.permission.DETECT_SCREEN_RECORDING", manifest)
        # The real service, its unlock screen and the main-process provider
        # are present in every variant.
        for marker in (
            *REAL_CLASSES,
            "android.permission.BIND_AUTOFILL_SERVICE",
            "android.service.autofill.AutofillService",
            "android.autofill",
            '":autofill"',
            "com.pandex.app.vault",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, manifest)
        # The debug test login fixture is debug-only.
        for marker in SPIKE_CLASSES:
            with self.subTest(marker=marker):
                self.assertEqual(marker in manifest, includes_spike)

        with ZipFile(apk) as archive:
            entries = archive.namelist()
            self.assertIn("lib/arm64-v8a/libnsh.so", entries)
            # P10: the UniFFI facade + JNA runtime ship in release too.
            self.assertIn("lib/arm64-v8a/libpandex_ffi.so", entries)
            self.assertIn("lib/arm64-v8a/libjnidispatch.so", entries)
            self.assertTrue(any(name.startswith("assets/nsh/") for name in entries))
            dex_files = [archive.read(name) for name in entries
                         if name.startswith("classes") and name.endswith(".dex")]
            self.assertTrue(dex_files)
            for name in REAL_CLASSES:
                descriptor = f"Lcom/pandex/autofill/{name};".encode()
                with self.subTest(dex_class=name):
                    self.assertTrue(any(descriptor in dex for dex in dex_files))
            for name in SPIKE_CLASSES:
                descriptor = f"Lcom/pandex/autofill/{name};".encode()
                with self.subTest(dex_class=name):
                    self.assertEqual(any(descriptor in dex for dex in dex_files), includes_spike)

    def test_debug_has_real_service_and_test_login(self):
        self.check_variant("debug", "app-debug.apk", True)

    def test_release_has_real_service_without_spike(self):
        # With keystore.properties present the release APK is signed.
        signed = APK_DIR / "release" / "app-release.apk"
        filename = signed.name if signed.exists() else "app-release-unsigned.apk"
        self.check_variant("release", filename, False)


if __name__ == "__main__":
    unittest.main()