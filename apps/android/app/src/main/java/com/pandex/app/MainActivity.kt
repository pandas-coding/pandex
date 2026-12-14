package com.pandex.app

import android.annotation.TargetApi
import android.app.Activity
import android.content.Intent
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.Looper
import android.view.Choreographer
import android.view.Display
import android.view.SurfaceControl
import android.view.SurfaceControlInputReceiver
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowInsetsController
import android.view.WindowManager
import android.view.WindowMetrics
import android.window.InputTransferToken
import android.window.TrustedPresentationThresholds
import com.longbridge.nsh.NshView
import java.util.concurrent.Executor
import java.util.function.Consumer
import java.util.function.IntConsumer

/**
 * M0 spike host (docs/m0-spike.md gates 2-3): the window is FLAG_SECURE and
 * the Rust app runs in an embedded NshView. Mirrors nsh's AppActivity using
 * only public embedding APIs; the edge-to-edge and system-bar helpers are
 * nsh DevActivity's, which are package-private there.
 */
class MainActivity : Activity() {
    private var view: NshView? = null
    private var secureWindowManager: SecureWindowManager? = null
    private var export: ExportFile? = null
    private var scan: ScanPairing? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        // Gate 2: no screenshots, screen recordings or recents thumbnails.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        edgeToEdge(this)
        val v = NshView(this)
        view = v
        setContentView(v)
        // P8: the app's pandex://host/... URLs drive the Keystore/biometric
        // path; replies go back through openUrl (pandex://app/...?token=...).
        val biometric = BiometricUnlock(this) { url -> v.openUrl(url) }
        val autofill = AutofillGate(this) { url -> v.openUrl(url) }
        // Backup export (slice ③): replies carry the biometric launch token.
        // Must run before biometric.handle, which claims every host/ URL.
        val exportFile = ExportFile(this, { url -> v.openUrl(url) }, biometric.token)
        export = exportFile
        // QR pairing (docs/qr-pairing.md): same token-gated reply channel.
        val scanPairing = ScanPairing(this, { url -> v.openUrl(url) }, biometric.token)
        scan = scanPairing
        v.setOpenUrlHandler { url ->
            autofill.handle(url) || exportFile.handle(url) || scanPairing.handle(url) ||
                biometric.handle(url)
        }
        v.handleNotificationIntent(intent)
        if (state == null) v.handleUrlSchemeIntent(intent)
        v.runRustApp("nsh")
    }

    override fun onConfigurationChanged(config: Configuration) {
        super.onConfigurationChanged(config)
        systemBars(this)
    }

    // Lifecycle diagnostics: OEMs can emit transitions out of order around
    // system dialogs (SAF); the P7 lock policy interacts with them.
    override fun onStart() {
        super.onStart()
        android.util.Log.d("PandexLifecycle", "onStart")
    }

    override fun onResume() {
        super.onResume()
        android.util.Log.d("PandexLifecycle", "onResume")
    }

    override fun onPause() {
        super.onPause()
        android.util.Log.d("PandexLifecycle", "onPause")
    }

    override fun onStop() {
        super.onStop()
        android.util.Log.d("PandexLifecycle", "onStop")
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        android.util.Log.d("PandexLifecycle", "focus=$hasFocus")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        view?.let {
            it.handleNotificationIntent(intent)
            it.handleUrlSchemeIntent(intent)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        export?.onActivityResult(requestCode, resultCode, data)
        scan?.onActivityResult(requestCode, resultCode, data)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        scan?.onRequestPermissionsResult(requestCode, grantResults)
    }

    /** Android 12 and older: the app gets the back button first. */
    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        val v = view
        if (v == null || !v.handleBack()) super.onBackPressed()
    }

    override fun onDestroy() {
        view?.destroy()
        super.onDestroy()
    }

    /**
     * NSH dialogs and popups are separate windows added through this
     * Activity's WindowManager (Dialog/PopupWindow take it from
     * getSystemService); the activity's own FLAG_SECURE does not reach
     * them. Force it on every window added here (gate 2 leak fix).
     */
    override fun getSystemService(name: String): Any? {
        if (WINDOW_SERVICE == name) {
            if (secureWindowManager == null) {
                secureWindowManager =
                    SecureWindowManager(super.getSystemService(name) as WindowManager)
            }
            return secureWindowManager
        }
        return super.getSystemService(name)
    }

    private class SecureWindowManager(private val delegate: WindowManager) : WindowManager {

        private fun secure(params: ViewGroup.LayoutParams): ViewGroup.LayoutParams {
            if (params is WindowManager.LayoutParams) {
                params.flags = params.flags or WindowManager.LayoutParams.FLAG_SECURE
            }
            return params
        }

        override fun addView(view: View, params: ViewGroup.LayoutParams) {
            delegate.addView(view, secure(params))
        }

        override fun updateViewLayout(view: View, params: ViewGroup.LayoutParams) {
            delegate.updateViewLayout(view, secure(params))
        }

        override fun removeView(view: View) {
            delegate.removeView(view)
        }

        override fun removeViewImmediate(view: View) {
            delegate.removeViewImmediate(view)
        }

        @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
        override fun getDefaultDisplay(): Display {
            return delegate.defaultDisplay
        }

        // Dialog/PopupWindow can call WindowManager default methods, some of
        // which throw unless delegated. The hidden createLocalWindowManager
        // hook has public signature types, so it can be implemented here.

        // Hidden in the SDK stub (and reflection is hidden-API blocked).
        // The local manager binds sub-windows to their parent; a dialog's
        // own decor carries its token already, so a fresh wrapper over the
        // same delegate keeps FLAG_SECURE on everything added through it.
        fun createLocalWindowManager(parentWindow: Window): WindowManager {
            return SecureWindowManager(delegate)
        }

        fun createPresentationWindowManager(display: Display): WindowManager {
            return SecureWindowManager(delegate)
        }

        // These overrides are entry points of the corresponding platform
        // interface versions; the delegate has the same API requirements.
        @TargetApi(30)
        override fun getCurrentWindowMetrics(): WindowMetrics {
            return delegate.currentWindowMetrics
        }

        @TargetApi(30)
        override fun getMaximumWindowMetrics(): WindowMetrics {
            return delegate.maximumWindowMetrics
        }

        @TargetApi(31)
        override fun isCrossWindowBlurEnabled(): Boolean {
            return delegate.isCrossWindowBlurEnabled
        }

        @TargetApi(31)
        override fun addCrossWindowBlurEnabledListener(listener: Consumer<Boolean>) {
            delegate.addCrossWindowBlurEnabledListener(listener)
        }

        @TargetApi(31)
        override fun addCrossWindowBlurEnabledListener(
            executor: Executor,
            listener: Consumer<Boolean>
        ) {
            delegate.addCrossWindowBlurEnabledListener(executor, listener)
        }

        @TargetApi(31)
        override fun removeCrossWindowBlurEnabledListener(listener: Consumer<Boolean>) {
            delegate.removeCrossWindowBlurEnabledListener(listener)
        }

        @TargetApi(34)
        override fun addProposedRotationListener(executor: Executor, listener: IntConsumer) {
            delegate.addProposedRotationListener(executor, listener)
        }

        @TargetApi(34)
        override fun removeProposedRotationListener(listener: IntConsumer) {
            delegate.removeProposedRotationListener(listener)
        }

        @TargetApi(35)
        override fun registerTrustedPresentationListener(
            window: IBinder,
            thresholds: TrustedPresentationThresholds,
            executor: Executor,
            listener: Consumer<Boolean>
        ) {
            delegate.registerTrustedPresentationListener(window, thresholds, executor, listener)
        }

        @TargetApi(35)
        override fun unregisterTrustedPresentationListener(listener: Consumer<Boolean>) {
            delegate.unregisterTrustedPresentationListener(listener)
        }

        @TargetApi(35)
        override fun registerBatchedSurfaceControlInputReceiver(
            inputTransferToken: InputTransferToken,
            surfaceControl: SurfaceControl,
            choreographer: Choreographer,
            receiver: SurfaceControlInputReceiver
        ): InputTransferToken {
            return delegate.registerBatchedSurfaceControlInputReceiver(
                inputTransferToken, surfaceControl, choreographer, receiver
            )
        }

        @TargetApi(35)
        override fun registerUnbatchedSurfaceControlInputReceiver(
            inputTransferToken: InputTransferToken,
            surfaceControl: SurfaceControl,
            looper: Looper,
            receiver: SurfaceControlInputReceiver
        ): InputTransferToken {
            return delegate.registerUnbatchedSurfaceControlInputReceiver(
                inputTransferToken, surfaceControl, looper, receiver
            )
        }

        @TargetApi(35)
        override fun unregisterSurfaceControlInputReceiver(surfaceControl: SurfaceControl) {
            delegate.unregisterSurfaceControlInputReceiver(surfaceControl)
        }

        @TargetApi(35)
        override fun transferTouchGesture(from: InputTransferToken, to: InputTransferToken): Boolean {
            return delegate.transferTouchGesture(from, to)
        }

        // FLAG_SECURE blocks capture without registering recording callbacks
        // or requesting DETECT_SCREEN_RECORDING.
    }

    companion object {
        /** Draw behind the system bars: the app gets them as `safeArea()`. */
        @Suppress("DEPRECATION")
        private fun edgeToEdge(activity: Activity) {
            val window = activity.window
            if (Build.VERSION.SDK_INT >= 30) {
                window.setDecorFitsSystemWindows(false)
            } else {
                window.decorView.systemUiVisibility =
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                        View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                        View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
            }
            window.statusBarColor = 0
            window.navigationBarColor = 0
            systemBars(activity)
        }

        /** Light system bar icons over dark content, dark ones over light. */
        @Suppress("DEPRECATION")
        private fun systemBars(activity: Activity) {
            val night = activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
            val dark = night == Configuration.UI_MODE_NIGHT_YES
            val window = activity.window
            window.decorView
            if (Build.VERSION.SDK_INT >= 30) {
                val c = window.insetsController ?: return
                val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                c.setSystemBarsAppearance(if (dark) 0 else light, light)
            } else {
                val decor = window.decorView
                val flags = decor.systemUiVisibility
                val light = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or
                    View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                decor.systemUiVisibility = if (dark) flags and light.inv() else flags or light
            }
        }
    }
}