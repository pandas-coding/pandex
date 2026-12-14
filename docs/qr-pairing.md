# QR 配对（P12 后续体验项）

2026-12-14 立项。用户拍板两项决策：**应用内相机扫码**（CameraX + ML Kit，
接受引入 androidx 运行时依赖，推翻 P9「:app 运行时零 androidx」约束）、
**恢复侧加「粘贴配对串」自动解析框**。QR 内容沿用现有三行配对串
（URL + vault_id + token），不改格式。

## 目标与非目标

**目标**：首设备启用/轮换同步后屏上显示配对 QR；第二设备（空本地库）
应用内扫码或粘贴配对串，自动填入恢复表单，走既有 `pair_sync` 流程。

**非目标**：不改配对协议与 core 同步语义；不做 QR 分享图片导出；
不做扫描历史；Windows 扫码不投入（粘贴解析框全平台可用）。

## 架构

- **QR 生成/显示（app 层，纯 Rust）**：`qrcode` crate
  （default-features=false，仅 svg feature，不引 image crate）生成
  SVG markup，经 `element::svg(ImageSrc::svg_markup(...))` 渲染
  （NSH Android 默认启用 svg feature，矢量任意尺寸清晰）。
  配对卡（启用/轮换后）文本 + Copy pairing 下方显示，
  test_id `sync-pairing-qr`。黑白固定配色保证可扫性，不随主题反色。
  QR 属展示层，不进 pandex-core（core 不做渲染决策）。
- **粘贴解析（app 层，全平台）**：恢复表单增 `sync-paste` 输入 +
  「Fill from pairing string」按钮；解析为三个空白分隔 token
  （URL/vault_id/token）填三框——复制的配对串是三行，但单行输入框
  会把粘贴的换行转成空格，两种形态都接受（headless 实测钉住）。
  格式错误给错误行。不自动执行恢复。
- **应用内扫码（Android 宿主）**：
  - 恢复表单「Scan QR code」按钮（仅 `os() == Android`）→
    `open_url("pandex://host/scan-pairing")`。
  - `ScanPairing.kt`（:app，模式同 ExportFile：biometric 启动 token
    门禁）→ 检查 CAMERA 权限（Activity 内建 requestPermissions，
    拒绝回 `permission-denied`）→ startActivityForResult 拉起
    `ScanActivity`。
  - `ScanActivity`（plain Activity，FLAG_SECURE）：CameraX
    PreviewView + ImageAnalysis，ML Kit BarcodeScanning
    （FORMAT_QR_CODE，bundled 模型，纯本地无网络）。扫到 →
    setResult(RESULT_OK, rawValue) → finish；返回键取消。
  - MainActivity.onActivityResult 转发 → `v.openUrl(
    "pandex://app/sync/pairing?token=<t>&data=<urlencoded raw>")`。
  - app 侧验 token → URL 解码 → 三行解析 → 填恢复三框（与粘贴
    同一解析器）；**不自动执行 pair_sync**，用户按既有恢复按钮确认。
  - 扫码入口只在恢复表单（本地无库、锁定态），不涉及 P7 后台宽限
    （SAF 坑不适用）；pair_sync 仍拒绝已有本地库。

## 依赖与约束变更

- `androidx.camera:camera-camera2 / camera-lifecycle / camera-view`
  1.4.2（compileSdk 35 满足）；`com.google.mlkit:barcode-scanning`
  17.3.0（bundled 模型，无 Play services 依赖）。minSdk 26 满足。
- **:app 运行时零 androidx 约束自本项起解除**（用户 2026-12-14 决策）；
  :autofill 的 JNA/UniFFI 边界不变，VEK 仍永不出主进程。
- Manifest 增 `android.permission.CAMERA`（运行时授权，可撤销）。
- app crate 增 `qrcode`（纯 Rust，锁内新增，小型依赖）。

## 安全

- QR 内容 = 现有配对串文本，能力暴露面不变（令牌只换取密文，
  见 threat-model P12）；FLAG_SECURE 覆盖主窗与 ScanActivity。
- 扫码结果经每进程随机 token 门禁的 URL 通道回传（同 autofill/backup）。
- ML Kit bundled 模型纯本地推理，扫码不产生网络请求。
- 扫得/粘贴的字符串先做三行格式校验再填框；恢复仍走 core
  `pair_sync`（结构校验 + 空库门槛 + 保持锁定）。
- 相机权限拒绝/撤销 → 明确错误行，不崩溃。

## 切片

1. **QR 显示 + 粘贴解析（app）**：qrcode 依赖、配对卡 QR、
   sync-paste 解析框、nsh headless 测试（QR 存在、解析成功/失败、
   锁库清空）。
2. **Android 扫码宿主**：ScanActivity + ScanPairing + Manifest +
   MainActivity 接线 + app 扫码按钮/回传处理 + 测试。
3. **验收**：桌面 Linux 显示 QR → 真机应用内扫码 → 配对 → 同步往返；
   真机显示 QR → 系统相机扫出内容比对；构建链 + 双 lint。
4. **收尾**：p12-sync/threat-model/architecture/roadmap 回写，CI 全绿。

验证纪律沿用：先本地（fmt/clippy -D warnings/test --workspace/nsh test +
构建链 + 真机）再推送 CI；提交/推送每次征得用户同意。

## 真机验收记录（2026-12-14）

荣耀 BVL-AN16 + 桌面 Linux（WSLg）双端：

- **QR 显示**：手机与桌面启用同步后配对卡均渲染 QR（桌面经宿主机
  截屏核验；`Sync: Error — network` 为假地址预期，不影响 QR）。
- **应用内扫码**：手机首跑屏 Scan QR code → 相机权限授权 → 扫桌面
  屏幕 QR → 恢复三框自动填入，与桌面配对串逐字一致（用户确认）。
- **过程修复**：① nsh.json 缺 `capabilities.windows` 授权致桌面不出窗
  （补 `"windows": true`）；② 首跑创建屏固定布局无滚动，新增控件把
  恢复区挤出手机视口（改 `scroll().flex_1()` 包裹）。
- 本地：fmt/clippy -D warnings、Rust 187 项、nsh test 66/66、
  arm64 打包 + assembleDebug/Release + 双 lint 全绿。