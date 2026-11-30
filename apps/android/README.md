# Pandex Android 宿主（M0 spike）

门槛 2/3 的最小 Gradle 宿主（见 [../../docs/m0-spike.md](../../docs/m0-spike.md)）：
`MainActivity` 设 `FLAG_SECURE` 后以 `NshView` 承载 Rust 应用；debug APK 同时包含
门槛 3 的 Kotlin Autofill 服务与测试登录页。NSH 0.6.1 无 FLAG_SECURE API 且 `AppActivity`
为 final，故宿主自建（architecture.md 规划的 `apps/android/` 形态）。

## 模块

- `:nsh` — NSH Android runtime 的 Java 侧，编译自 crate 源码（见下）。
- `:app` — Kotlin 宿主 Activity + Rust 应用产物（`jniLibs/`、`assets/nsh/`）。
- `:autofill` — 仅由 `:app` 的 debug 变体引入；Kotlin 测试服务在 `:autofill` 独立进程运行。
  只为 `Pandex M0 Test Login` 返回虚构凭据，不提供保存、不连接密码库。

## Provenance（版本锁定 0.6.1，升级单独评审）

- `nsh/src/main/java/{com,org}`： vendored 自
  `nsh-platform-android-0.6.1` crate 的 `java/`（Apache-2.0，Longbridge）。
  NSH 官方 runtime dex 即由这些源码编译（javac + d8，无 Gradle）；dev/release
  差异在 native 侧（release `libnsh.so` 不含 dev support），Java 源码两变体通用。
- `app/src/main/jniLibs/arm64-v8a/libnsh.so` 与 `app/src/main/assets/nsh/`：
  取自 `nsh package --target android --abi arm64-v8a` 产物 APK（`.nsh/out/Pandex.apk`）
  的解包（Rust 应用 cdylib 改名 `libnsh.so`，静态链接引擎；`Native` 以
  `System.loadLibrary("nsh")` 加载）。**两者不入库**（gitignore）：锁定工具链下
  可由仓库源码完全复现，故按构建产物管理；新克隆后先执行下节刷新再构建。

## 刷新产物（Rust UI 变更后；新克隆后同样需要）

```sh
nsh package --target android --abi arm64-v8a          # 仓库根目录
unzip -o .nsh/out/Pandex.apk -d /tmp/pandex-apk
cp -r /tmp/pandex-apk/lib/arm64-v8a apps/android/app/src/main/jniLibs/
cp -r /tmp/pandex-apk/assets/nsh    apps/android/app/src/main/assets/
```

注意产物 APK 在 `.nsh/out/`（`nsh package` 输出）；`.nsh/rust/android/` 是
`nsh run` 的 dev 构建，勿混用（曾因此复制到过期产物）。

NSH 升级时同步重新 vendored `java/` 源码（crate 版本与 nsh CLI 一致）。

## 构建 / 安装

```sh
# 前置：已执行上节「刷新产物」（产物不入库）；环境见 ~/.bashrc.d/android.sh
cd apps/android && gradle :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk   # 真机需点允许；荣耀首次常自动拒绝，重试一次
adb shell am force-stop com.pandex.app                    # 否则 am start 只送达旧进程
adb shell am start -n com.pandex.app/.MainActivity
```

## FLAG_SECURE 全覆盖（门槛 2 修复）

Activity 自身的 `FLAG_SECURE` 不继承到 NSH 弹窗/PopupWindow 的独立窗口。
`MainActivity.getSystemService(WINDOW_SERVICE)` 返回 `SecureWindowManager`
包装层：经其 `addView`/`updateViewLayout` 的窗口一律加 `FLAG_SECURE`。
注意 `WindowManager` 接口 default 方法默认抛异常，须全委托；
`createLocalWindowManager` 等为 hidden API（反射也被拦），以纯 public API
实现（返回同 delegate 的新包装层）。真机验证：主窗口与弹窗窗口 `fl=` 均含
`SECURE`，最近任务缩略图空白。

## 生物识别解锁（P8）

`BiometricUnlock.kt`（`:app`）是生物识别的宿主半区：core 持有 VEK 与全部安全
决策，宿主只负责 Keystore 包裹与 `BiometricPrompt`。

- **通道**：纯 Rust 薄壳没有 `host.call/on`（NSH 0.6.1 仅 JS 面），走公开 URL
  通道——app `open_url("pandex://host/…")` 由 `MainActivity` 的
  `setOpenUrlHandler` 拦截；回复经 `NshView.openUrl("pandex://app/…?token=…")`
  回到 app 的 `next_url_scheme_open()`。token 每进程随机，防外部注入；
  不注册 `pandex` intent-filter。
- **Keystore**：AES-256-GCM，StrongBox 优先（不可用回退 TEE），
  auth-per-use（`AUTH_BIOMETRIC_STRONG`）+ `setUnlockedDeviceRequired`；
  包裹落盘 `filesDir/biometric-vek.wrap`（iv[12]+密文[48]，0600，原子写）。
- **framework BiometricPrompt**（API 28+）而非 androidx.biometric：宿主是
  plain Activity，零新增依赖；API < 28 报告不可用。荣耀的系统级验证弹窗
  uiautomator 不可见，调试看 `logcat -s PandexBiometric`（只记命令名/错误码）。
- **重启策略**：wrap 记录 `BOOT_COUNT`，重启后强制主密码；主密码解锁后
  app 发 `rearm` 恢复生物识别。生物识别录入变化 → 密钥永久失效 → 自动撤销。
- 策略定稿见 [../../docs/threat-model.md](../../docs/threat-model.md)
  「平台硬件密钥与生物识别」。

## 与官方 AppActivity 的已知差异（spike 取舍）

- 不调 `useStandaloneLimits()`（package-private）：只影响 JS VM 限额，纯 Rust
  应用无 QuickJS，无实际影响。
- 不调 `ownSystemBars()`（package-private）：系统栏图标归宿主，本宿主已按
  昼夜模式自设（`systemBars`），spike 足够。
- `onConfigurationChanged` 只重设系统栏图标，不调 `mounter().applySystemBars()`
  （package-private）；spike 根组件未设 statusBar 样式。
