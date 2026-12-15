# Pandex 实施路线图（M1 之后）

前置状态：M0 门槛 1–3、5 通过（门槛 4 跳过）；M1 第 1–4 阶段完成
（状态下沉 `pandex-core` + NSH 薄壳 + Android/Windows 构建链回归，见 [m1.md](m1.md)）。
本文把 M1 遗留的候选任务清单展开为可执行阶段 **P5–P12**，供新会话按序接续。

架构约束（全程有效，见 [architecture.md](architecture.md) / [tech-selection.md](tech-selection.md)）：

- 全部安全逻辑（加解密、密钥、锁定、超时、清零）在 `pandex-core`；NSH app 只做快照渲染与事件转发。
- core 公共 API 按 FFI 可描述粒度设计：plain struct、owned 数据、无生命周期泄漏。
- 进程边界即信任边界：autofill / 浏览器扩展只拿按域名过滤、可撤销的条目快照，永不交出主密钥。
- NSH 锁定 0.9.0（2026-12-09 自 0.6.1 升级，评审见维护事项）；NSH 应用保留仓库根目录；不重排 M0 门槛 4。
- 每阶段结束跑构建链回归（步骤见 [m1.md](m1.md) 第 4 阶段与 [apps/android/README.md](../apps/android/README.md)），结论回写本文档对应小节。

## 候选任务 → 阶段映射

| 候选任务 | 阶段 |
| --- | --- |
| 主密码密钥派生、真正加解密、密钥管理（软件层） | P5 |
| 持久化（含数据模型与首次运行流程） | P6 |
| 超时自动锁定 | P7 |
| 生物识别、密钥管理（平台硬件层） | P8 |
| UniFFI | P9 |
| Android Autofill 接入 | P10 |
| 浏览器扩展接入 | P11 |
| 同步 | P12 |

依赖关系：P5 → P6 → P7；P8 依赖 P5；P9 依赖 P5/P6 的 API 形态；P10 依赖 P8+P9；
P11 依赖 P6（+P7）；P12 依赖 P6 与威胁模型定稿。里程碑分组：**M2 = P5–P7**（可用的本地密码库）、
**M3 = P8–P10**（Android 真实自动填充）、**M4 = P11**（桌面浏览器填充）、**M5 = P12**（同步）。

---

## P5 加密基础：密钥派生 + 加解密 + 软件层密钥管理

**范围**：仅 `pandex-core`（纯 Rust，headless 可测），不动 UI 行为以外的平台代码。
开始前先写 `docs/threat-model.md` 定稿：威胁模型、KDF 参数、密钥层级、锁定与清零策略
（architecture.md 待定事项中威胁模型/密钥相关条目在此关闭；库文件格式见 P6，同步范围见 P12）。

**技术方案**：

- 密钥层级：主密码 →(Argon2id)→ KEK；随机 256-bit VEK（库密钥）被 KEK 包裹存储。
  改主密码只重包裹 VEK，不重加密全库。
- crate：`argon2`（RustCrypto，Argon2id）、`chacha20poly1305`（XChaCha20-Poly1305，
  nonce misuse 抵抗、无硬件依赖、纯 Rust 全平台一致）、`rand`/`getrandom`、`zeroize`。
- KDF 参数取 OWASP 低内存档（m=19456 KiB, t=2, p=1）起步，中端 Android 冷启动友好；
  参数与 salt 随包裹头存储，便于日后调参。
- `Core::unlock` 不再比较明文：派生 KEK → 解包裹 VEK，AEAD tag 校验失败即 `InvalidPassword`。
  解锁态 core 持有 VEK；`lock()` 用 `zeroize` 清零 VEK 与中间密钥。
- **API 改造（FFI 前置）**：`Snapshot`/`EntrySummary` 的 `&'static str` 全部改 owned `String`；
  演示常量与 `DEMO_PASSWORD` 移除或仅留 `#[cfg(test)]` 测试夹具。
- 本阶段库内容仍可为内存演示条目（持久化在 P6），但解锁必须走真实 KDF+AEAD。

**验收**：

1. `cargo test --workspace`：新增 KDF/AEAD 单元测试（正确密码解锁、错误密码拒绝、
   lock 后密钥清零、known-answer 向量）；原 6 测试适配后全绿。
2. `nsh test` 2 用例适配新演示密码流程后通过；UI 行为不变（Unlock/Lock/掩码）。
3. `cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --check` 干净。
4. 构建链回归通过；结论回写本节。

**风险**：Argon2id 在低端机的耗时需实测（P5 只做参数记录，中端机测量可结合 M0 门槛 4 补测）。

### P5 验收记录（2026-11-26）

威胁模型定稿见 [threat-model.md](threat-model.md)（architecture.md 对应待定项已关闭）。

实现：`pandex-core` 新增 `crypto.rs`（Argon2id KEK 派生 + XChaCha20-Poly1305 VEK
包裹/解包裹，域分隔 AAD `pandex-vek-wrap-v1`）；`Core::create_vault` 生成随机 VEK 并
包裹，`unlock` 走真实 KDF+AEAD（tag 失败 → `InvalidPassword`），`lock` 用 `zeroize`
清零 VEK 与中间密钥。`Snapshot`/`EntrySummary` 改 owned `String`，新增 `KdfParams`/
`WrappedVek` plain struct（FFI 前置）；core 移除演示密码。依赖：argon2 0.6、
chacha20poly1305 0.11、zeroize 1.9、getrandom 0.4。P5 库内容仍为内存演示条目，
演示库由 app 薄壳以临时夹具密码启动时创建（P6 首次运行流程替换）。

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 16 passed，含
  KDF/AEAD known-answer 向量、错误密码拒绝、篡改检测、lock 清零）；`nsh test` ✓
  （2 用例，解锁已走真实 KDF+AEAD，UI 行为不变）。
- Android 构建链（WSL 本地）：`nsh package --target android --abi arm64-v8a` ✓
  （libnsh.so 交叉编译 1m35s）→ 刷新 jniLibs/assets ✓ → `gradle :app:assembleDebug
  :app:assembleRelease :autofill:lintDebug` ✓（`Unable to strip libnsh.so` 为 M0 已知
  现象）→ `test_m0_autofill_apk.py` ✓ 2/2。产物 sanity：libnsh.so 含
  `pandex-vek-wrap-v1`/argon2/`Crypto` 错误变体，旧 `correct-password` 已消失。
  未做真机验收（无 adb 设备）。
- Windows 构建链（GitHub Actions）：提交 `ddfcfcb` 推送触发 run
  [45661630331](https://github.com/pandas-coding/pandex/actions/runs/45661630331)：
  `check` ✓ 3m48s（fmt/clippy/test）；`windows-package` ✓ 21m29s，exe 冒烟通过，
  artifact `pandex-windows` 35,045,574 bytes（ID 15046402805）。Cargo.lock 新增
  加密依赖使缓存 key 变化、crate 重编译，故耗时高于缓存命中基线。唯一 annotation
  为 actions Node.js 20 弃用警告（后续维护事项）。

**结论**：P5 验收 1–4 全部通过。解锁已走真实 Argon2id + XChaCha20-Poly1305，
锁定清零密钥；API owned 化（FFI 前置）；threat-model 定稿。下一步 = P6。

## P6 数据模型 + 持久化 + 首次运行

**范围**：core 数据模型与存储、app 层首次运行/条目 UI 最小扩展、平台存储路径注入。

**技术方案**：

- 条目模型：`Entry { id, title, username, password, urls, notes, created_at, updated_at }`，
  全部 owned、可 serde；`password` 字段在快照 API 中默认不暴露（列表只给 summary，
  取明文走单独命令，为 P10/P11 的按需披露打基础）。
- 库文件格式（版本化）：magic + version + KDF 参数/salt + 包裹的 VEK + nonce +
  XChaCha20-Poly1305 密文（内层 serde_json 序列化的条目集）。单文件、本地优先。
- 原子写：临时文件 + rename；core 定义存储接口（路径由调用方注入），不依赖平台 SDK。
  Android 路径由 Gradle 宿主 `filesDir` 提供，Windows 由 app 层取 `%APPDATA%`。
- 首次运行：创建库（设置主密码 → 生成 VEK → 落盘）替代演示解锁；
  UI 增加「创建密码库」分支与最小条目增/改/删。
- 锁定态永不读写明文；磁盘上只有密文。

**验收**：

1. core 测试：roundtrip、篡改检测（改密文任一字节 → 解锁失败）、原子写、
   首次运行/重开库流程、锁定态不落明文。
2. `nsh test` 覆盖创建库 → 解锁 → 列表 → 锁定往返；真机/桌面手测重启后数据仍在。
3. 构建链回归 + Android 真机安装冒烟（创建库、杀进程重开、解锁）。

### P6 验收记录（2026-11-26）

实现：

- core 新增 `model.rs`（`Entry`/`EntrySummary`/`EntryDraft`，owned + serde，`Entry`
  derive `Zeroize`）、`storage.rs`（`VaultStore` 接口 + `FileStore` 原子写 +
  `MemoryStore`）、`format.rs`（版本化库文件 `PANDEX` v1，头部绑定为内容 AAD）；
  `crypto.rs` 增内容加解密。`Core` 改为注入存储：`new(store)` 加载密文头、
  `create_vault` 首跑落盘并解锁、`unlock` 解包裹 VEK + 解密内容、`lock` 清零 VEK 与
  条目、`entries` 只给 summary、`entry(id)` 按需披露、`add/update/delete_entry`
  每次重加密原子落盘。`UnlockError` 统一为 `Error`（增 Storage/Corrupt/VaultExists/
  NoVault/Locked/NotFound）。依赖增 serde/serde_json、zeroize derive 特性。
- app 薄壳移除演示密码夹具：`data_dir()` 注入 `FileStore`（无数据目录回退
  `MemoryStore`，headless 测试隔离），三分支 UI（创建库 / 解锁 / 库列表）+ 最小条目
  增改删表单。**额外（用户要求，超出 P6 最小 UI 范围）**：参考 Proton Pass 的视觉
  刷新——`nsh.json` `"theme"` Proton 紫双主题（light/dark 跟随系统），`App()` 内
  `set_tokens` 统一各入口；卡片式条目 + 字母头像 + 品牌徽章 + 圆角输入 + 全宽主按钮。
  修复刘海安全区 bug：`p_safe_area()` 的 env padding 曾被固定 `px/py` 覆盖，改为
  嵌套两层 view 使安全区与内容 padding 相加。

验证：

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 37 passed：
  roundtrip、内容/头部篡改检测、原子写、首跑/重开、锁定态不落明文、CRUD、按需披露、
  KAT 向量保留）；`nsh test` ✓ 5 用例（创建→添加→锁定/解锁往返、回车提交、确认不符
  拒绝、错误密码拒绝、编辑+删除）。
- Android 构建链（WSL 本地）：`nsh package --target android --abi arm64-v8a` ✓ →
  刷新 jniLibs/assets ✓ → `gradle :app:assembleDebug :app:assembleRelease
  :autofill:lintDebug` ✓（`Unable to strip libnsh.so` 为 M0 已知现象）→
  `test_m0_autofill_apk.py` ✓ 2/2。产物 sanity：libnsh.so 含
  `pandex-vault-content-v1`/`pandex-vek-wrap-v1`/`Entry` 字段与 Proton 主题 cssVars，
  演示密码 `correct horse` 已消失。
- Android 真机（BVL-AN16，WiFi adb）：安装 → `pm clear` 首跑 → 创建库
  （`vault.pandex` 158B、权限 0600）→ 添加条目（333B，磁盘无 GitHub/octocat/明文
  密码泄漏）→ `am force-stop` 冷重开进解锁屏 → 解锁后条目恢复。安全区实测：Vault
  头部 top=279px、Add/Lock top=295px，均避开 141px 刘海（修复前 Add/Lock 在 112px
  压刘海）。Proton 配色 headless 实测：light 卡片 #FFFFFF、dark 卡片 #232135。
- Windows 构建链（GitHub Actions）：run
  [45841459112](https://github.com/pandas-coding/pandex/actions/runs/45841459112)
  （提交 `22a73bc`）：`check` ✓ 1m24s（fmt/clippy/test）；`windows-package` ✓ 15m52s，
  exe 冒烟通过，artifact `pandex-windows` 33,292,214 bytes（ID 15130555128）。
  期间发现 install.ps1 默认装 latest 已升到 nsh 0.7.1、拒绝 0.6.1 依赖致
  windows-package 失败（P6 首推 run 45839781558 的 `check` ✓ 但 windows-package ✗）；
  修复把 CI 的 NSH CLI 钉到 `v0.6.1`（`$env:NSH_VERSION`），重跑装得 nsh 0.6.1
  (2f51d86) 与本地一致后转绿。NSH 仍锁定 0.6.1，未升级。

**结论**：P6 验收 1–3 全部通过。库内容真实加密持久化（PANDEX v1，头部绑定 AAD）、
首跑创建库替换演示夹具、锁定清零、按需披露；Proton 风格 UI 与刘海安全区修复真机
验证通过；构建链回归（Android 本地 + 真机、Windows CI）全绿。下一步 = P7。

## P7 超时自动锁定 + 会话加固

**范围**：core 超时状态机 + UI/宿主事件转发。

**技术方案**：

- core 维护 `last_activity` 与可配置超时；**时间由调用方显式传入**（FFI 可描述，
  不依赖 core 内系统时钟），UI 定时器/平台生命周期事件驱动 `tick(now)` 与 `record_activity(now)`。
- Android 宿主把 `onPause/onResume` 转发为事件（后台立即锁或短超时，策略写入 threat-model）；
  Windows 侧会话锁/最小化事件同理（NSH 窗口事件能力若不足，记录缺口再定方案）。
- 锁定路径复用 P5 的清零逻辑；UI 锁定后清空输入框（已有行为保持）。

**验收**：core 测试用注入时间戳覆盖超时/活动重置/后台策略；`nsh test` 模拟 tick；
真机验证退后台超时回锁。构建链回归。

### P7 验收记录（2026-11-26）

实现：

- core：`LockPolicy { idle_timeout_secs, background_grace_secs }`（默认 300/0；
  idle 0 表示关闭空闲超时）。`record_activity(now)` / `tick(now) -> bool` /
  `on_background(now)` / `on_foreground(now)`，unix 秒一律调用方注入；解锁/创建后
  首个 tick 播种活动时间线（久置时钟不会立即锁掉刚解锁的库）；`on_foreground`
  复查后台宽限（挂起期间定时器可能不运行）；自动锁定复用 `lock()` 清零路径，
  `lock()` 同时清活动/后台时间戳。
- app 薄壳：`set_interval(1s)` 驱动 tick；`effect` 订阅 `lifecycle()`
  （Background → `on_background`、Active → `on_foreground`、Inactive 不另设策略）；
  用户事件（按钮、表单键入）`record_activity`；锁定后 `clear_secrets` 清空主密码
  与条目表单全部明文信号（手动与自动同路径）。
- **宿主零改动**：NSH 0.6.1 的 NshView 内部注册 `ActivityLifecycleCallbacks`
  （onStop → Background）；Windows presence 层把会话锁（Win+L）、息屏、会话断开、
  虚拟桌面 cloak、最小化/隐藏映射为 Background——roadmap 预设的「NSH 窗口事件
  能力缺口」不存在，该项关闭。
- threat-model.md 增「超时与后台锁定策略（P7 定稿）」并关闭对应待定项。
- 顺带（用户要求）：Proton Pass 风格应用图标定稿——off-white 底 + 紫→暖橙渐变
  P-key（竖笔钥匙杆、圆头钥匙头镂空钥匙孔），光学居中下移 16px；`assets/icon/`
  主 SVG + 纯标准库双风格渲染器 + 512/ICO/预览；Android mipmap legacy 五档 +
  自适应双层 + anydpi-v26 XML + Manifest icon/roundIcon，真机桌面验证。缺口记录：
  NSH 0.6.1 打包不支持嵌入 exe 图标，`pandex.ico` 暂存供安装器/后续 NSH 支持。

验证：

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 49 passed：
  新增 12 个注入时间戳状态机测试——超时边界/活动重置/首 tick 播种/可配置策略/
  后台宽限/回前台复查/锁定态 no-op）；`nsh test` ✓ 8 用例（新增 3：空闲自动锁
  清空表单、活动重置计时、后台立即锁且回前台保持锁定；手动时钟
  `open(".", { clock: {} })` + `clock.fastForward` / `setLifecycle`）。
- Android 构建链（WSL 本地）：`nsh package --target android --abi arm64-v8a` ✓ →
  刷新 jniLibs/assets ✓ → `gradle :app:assembleDebug :app:assembleRelease
  :autofill:lintDebug` ✓ → `test_m0_autofill_apk.py` ✓ 2/2。
- Android 真机（BVL-AN16，WiFi adb）：首跑创建 → 添加条目 → `am force-stop`
  冷重开解锁恢复 ✓；Home 退后台 3s 回前台**立即回锁**（列表清空）✓；310s 无交互
  自动回锁 ✓（空闲 tick 与息屏后台策略共同作用，空闲 tick 单独由 headless 注入
  时钟证明）；磁盘 `vault.pandex` 338B、权限 0600、`PANDEX` magic、无
  GitHub/octocat/明文密码/主密码泄漏 ✓。空闲测量期间息屏超时临时调 600s，
  测毕恢复 300000。
- Windows 构建链（GitHub Actions）：run
  [45858167728](https://github.com/pandas-coding/pandex/actions/runs/45858167728)
  （提交 `20b2c23`）：`check` ✓ 2m29s（fmt/clippy/test）；`windows-package` ✓ 3m21s
  （缓存命中），exe 冒烟通过，artifact `pandex-windows` 33,311,375 bytes
  （ID 15135954793）。唯一 annotation 为已知的 actions Node.js 20 弃用警告
  （维护事项）。

**结论**：P7 验收 1–4 全部通过（core 注入时间戳、nsh 模拟 tick、真机退后台回锁、
构建链回归 Android 本地 + 真机 + Windows CI）。下一步 = P8。

## P8 生物识别 + 平台密钥管理

**范围**：Android Keystore/BiometricPrompt（Kotlin 宿主模块）、Windows Hello（Rust `windows` crate）；
core 增加「平台包裹的 VEK」接口（core 不直接调平台 SDK，密钥材料经宿主注入）。

**技术方案**：

- Android：Keystore（StrongBox 优先）生成 AES-GCM 密钥，`setUserAuthenticationRequired(true)`；
  `BiometricPrompt` 成功后解包裹 VEK 副本供解锁。生物识别只是解锁便捷路径，
  主密码仍是最终恢复手段；重启后首次解锁必须主密码（Keystore 认证绑定策略按此设计）。
- Windows：Windows Hello（`UserConsentVerifier`/`KeyCredentialManager`）验证后取 DPAPI
  保护的 VEK；无 Hello 设备回退纯主密码。
- core 侧：`unlock_with_platform_key(wrapped_vek)` 类命令 + 能力查询快照字段；
  UI 增加「生物识别解锁」按钮（能力可用时显示）。

**验收**：core 测试（平台密钥路径的状态机与清零）；Android 真机指纹/面部解锁往返、
重启后强制主密码；Windows Hello 在 CI 不可测，记录为手测项。构建链回归。

### P8 Android 验收记录（2026-12-01）

范围说明：本记录覆盖 P8 的 **Android 部分**（用户指定优先）；Windows Hello
（Rust `windows` crate）为 P8 剩余待办，未开工。

实现：

- core：`export_vek()`（解锁态、仅供同进程宿主平台包裹）、
  `unlock_with_platform_key(vek)`（内容 AEAD tag 仍为门槛；错误 VEK →
  `InvalidPassword`、畸形 → 新错误变体 `InvalidPlatformKey`）、
  `Snapshot.platform_unlock_available` + `set_platform_unlock_available`
  （宿主注入能力报告，core 不探测硬件）。平台解锁复用 `enter_unlocked`/`lock`
  清零与 P7 活动时间线。
- 宿主通道：NSH 0.6.1 的 `host.call/on` 仅 JS 面可用，纯 Rust 薄壳改走公开
  URL 通道——app→宿主 `open_url("pandex://host/…")`（`OpenUrlHandler` 拦截）、
  宿主→app `NshView.openUrl("pandex://app/…")`（`next_url_scheme_open()`）。
  `nsh.json` 增 `schemes: ["pandex"]` 与 `capabilities.openUrl.schemes`。
  每进程随机 token 防外部 ACTION_VIEW 注入；不注册 pandex intent-filter。
- 薄壳：`hello` 能力握手、启用/禁用/生物识别解锁按钮（能力可用时显示）、
  主密码解锁后 `rearm`、错误横幅补到 vault 页；VEK hex 用后 zeroize。
- Kotlin 宿主：新增 `BiometricUnlock.kt`——Keystore AES-256-GCM 硬件后端密钥（不可导出）与独立非认证触发 Cipher；受 Honor BVL-AN16 Keystore 不跨密钥传递认证、且 `setUnlockedDeviceRequired` 会在认证回调后拒绝真实 Cipher 初始化的限制，最终由 `BiometricPrompt` 成功回调执行应用层门禁。framework `BiometricPrompt`（API 28+，零新增依赖，宿主保持 plain Activity）、`biometric-vek.wrap`（60B/0600 原子写）、BOOT_COUNT 重启锁、录入变化密钥失效自动撤销均保留。`MainActivity` 仅接线 `setOpenUrlHandler`；Manifest 增 `USE_BIOMETRIC`。threat-model 增「平台硬件密钥与生物识别（P8 Android 定稿）」。
- 顺带修复：`test_m0_autofill_apk.py` 写死 `app-release-unsigned.apk`，
  release 签名落地后本机产物为 `app-release.apk`，改为按实际产物选择。

验证：

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 57 passed：
  新增 8 个平台密钥测试——roundtrip、错误/畸形 VEK 拒绝、锁定态 export 拒绝、
  篡改检测、跨重开、活动时间线与自动锁清零、能力快照）；`nsh test` ✓ 12 用例
  （新增 4：宿主通道启用→解锁往返（从 `openedUrls` 取回 VEK 再注入）、重启
  boot-lock 与 rearm、错误 token 注入被忽略、错误 VEK 拒绝与错误报告）。
- Android 构建链（WSL 本地）：`nsh package --target android --abi arm64-v8a` ✓ →
  刷新 jniLibs/assets ✓ → `gradle :app:assembleDebug :app:assembleRelease
  :autofill:lintDebug` ✓（Kotlin 零警告）→ `test_m0_autofill_apk.py` ✓ 2/2。
  产物 sanity：libnsh.so 含 `pandex://host/biometric/unlock` 等新通道字符串。
- Android 真机（BVL-AN16，WiFi adb，debug 包）：创建库 → 启用生物识别
  （系统人脸/指纹验证一次）→ `biometric-vek.wrap` 60B/0600 ✓；添加条目 →
  锁定 → 生物识别解锁 → 条目恢复、列表无明文密码 ✓；Home 退后台 3s 回前台
  立即回锁（P7 回归）✓；Disable → wrap 与 Keystore 密钥删除、按钮还原 ✓；
  **`adb reboot` 重启** → 启动后无生物识别按钮（强制主密码）✓ → 主密码解锁
  （rearm）→ 再锁定后生物识别按钮恢复 ✓ → 重启后生物识别实际解锁成功、
  条目恢复 ✓。`vault.pandex` 338B/0600/`PANDEX` magic、无 GitHub/octocat/
  明文密码泄漏 ✓。荣耀系统级生物识别弹窗 uiautomator 不可见（系统窗口），
  以 logcat + 用户配合验证。
- Windows 构建链（GitHub Actions）：run
  [46459381033](https://github.com/pandas-coding/pandex/actions/runs/46459381033)
  （提交 `0da6527`）：`check` ✓ 6m08s（fmt/clippy/test）；`windows-package`
  ✓ 17m35s，exe 冒烟通过，artifact `pandex-windows` 33,400,195 bytes
  （ID 15398847058）。根包新增 zeroize 依赖使 Cargo.lock 变化、缓存 key 变化、
  crate 重编译，故耗时高于缓存命中基线。

- 2026-12-02 Honor BVL-AN16 兼容性复测：共八轮定位确认该设备的 Keystore 不会把触发 Cipher 的认证授权传递给另一把 VEK 密钥，且 `setUnlockedDeviceRequired(true)` 也会使认证回调后的 Cipher 初始化抛 `UserNotAuthenticatedException`。最终采用硬件后端、不可导出的非认证 VEK 密钥，配合独立触发 Cipher 与成功回调应用层门禁；启用、人脸解锁、Autofill 解锁、重启后主密码 rearm 均通过真机验证。该兼容路径不使用 Keystore 的认证绑定/设备解锁约束，风险与边界已同步 threat-model。

**结论**：P8 Android 验收通过（core 状态机/清零、nsh 宿主通道模拟、真机
启用/解锁/撤销/重启策略全闭环、Honor 兼容性复测、构建链回归 Android 本地 + 真机 + Windows CI）。
P8 剩余 = Windows Hello（手测项）。

### P8 Windows Hello 实现记录（2026-12-07，待手测）

实现（core 零改动，复用 P8 Android 的 core 接口与薄壳信号/UI）：

- `src/biometric.rs`（`#[cfg(any(windows, test))]`，仿 ipc_dispatch 模式）：
  Windows 宿主侧进程内模块。NSH 0.6.1 Windows 无 URL 拦截钩子（`open_url`
  直接 `ShellExecuteW`），不走 Android 的 pandex URL 通道。
  `UserConsentVerifier` Hello 验证 + DPAPI（用户作用域、
  `CRYPTPROTECT_UI_FORBIDDEN`）包裹 VEK；wrap = `boot_id(u64 LE) ||
  len(u32 LE) || blob`，原子写 `data_dir/biometric-vek.wrap`；重启门
  boot id = now − `GetTickCount64`/1000（5s 容差），主密码解锁 rearm；
  后台线程 + `pollster::block_on` + std mpsc 事件（薄壳 50ms 轮询），
  busy 标志单弹窗；错误 reason 对齐 Android。安全细节：Event 无 Debug、
  DPAPI 解密缓冲清零后 LocalFree、VEK 全程 Zeroizing。
- 薄壳接线：URL 通道与 `app_message/param/hex_*` helpers 收归
  `cfg(not(windows))`；Windows 直调模块（enable/unlock/disable/rearm），
  事件→信号映射与 Android URL 回复逐条一致。顺带消除打包版
  `pandex://host/hello` scheme 自拉起；Autofill 开关行改平台门控 helper
  （Windows 隐藏，P10 Android-only）。
- 依赖：windows target 加 `windows 0.62`（Security_Credentials_UI /
  Win32_Security_Cryptography / Win32_System_SystemInformation 等）与
  `pollster 0.4`，均已在 Cargo.lock（nsh 引入），无新增包。
- threat-model 增「Windows Hello 与 DPAPI（P8 Windows 实现定稿，待手测）」：
  DPAPI 静态保护 + Hello 应用层门禁（同 Honor 取舍）、无录入失效自动撤销。

验证：

- Linux 本地：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（app 16 =
  biometric 纯逻辑新增 8 + ipc_dispatch 8；core 68 / ffi 8 / protocol 6）；
  `nsh test` ✓ 30/30（Android 宿主通道模拟、重启 rearm、token 防注入、
  autofill 开关用例全部不受影响）。
- Windows 门控代码交叉 type-check：biometric.rs 经 scratch crate（仅
  windows/pollster/zeroize 依赖，绕开 onig_sys 阻塞）`cargo check --target
  x86_64-pc-windows-msvc --all-targets` ✓。
- Windows CI（run 47838363768，`db4165e`，2026-12-07）：check 1m57s +
  browser-extension + windows-package 34m49s **三 job 全绿**——接线的首次
  Windows 编译、打包、注册/IPC 冒烟通过。本地 WSL 宿主机互操作异常
  （除 tasklist 外 Windows 进程启动挂起），经用户确认以 CI 代首次
  Windows 编译验证；完整交叉构建仍受 onig_sys 阻塞。
- **待办**：真 Hello 手测（启用/解锁/禁用/重启 rearm，对齐 Android 验收），
  待 WSL interop 恢复后走宿主机原生构建。

## P9 UniFFI C-ABI 门面

**范围**：新 crate `crates/pandex-ffi`（门面独立成 crate，core 保持 `#![forbid(unsafe_code)]`），
Kotlin 绑定生成与 Android 构建链接入。

**技术方案**：

- `uniffi` crate：以 P5/P6 定型后的 core API 为蓝本定义门面（plain struct、owned String、
  无生命周期）；生成 Kotlin 绑定，编入 `:autofill` 模块可用的独立 `libpandex_ffi.so`
  （与 NSH 的 `libnsh.so` 分离，autofill 进程不加载 UI 引擎）。
- 构建链：cargo ndk 目标产物 → Gradle `jniLibs`（沿用 M0 产物刷新模式，产物不入库）；
  绑定生成步骤写入 `apps/android/README.md`。
- 门面首批 API：解锁/锁定、按域名查询条目快照、取单条凭据（按需披露）、能力查询。

**验收**：Kotlin 侧 instrumented 冒烟（`:autofill` 进程内加载 .so、调用门面、返回演示数据）；
`cargo test` 门面与 core 行为一致性测试；构建链回归（双 .so 共存、包体记录）。

### P9 验收记录（2026-12-01）

实现（提交 `7f0c355`）：

- 新 crate `crates/pandex-ffi`：uniffi **0.33.0** proc-macro 门面，`PandexVault`
  Object 持 `Mutex<Core>`（FileStore 路径由调用方注入）。首批 API：创建/解锁/
  锁定、能力快照、按域名查询 summary、单条凭据按需披露，另含 `add_entry`
  （冒烟演示数据 + P10 保存流程复用）。**不暴露 `export_vek`**（VEK 永不跨
  进程边界）；错误 flat enum 与 core `Error` 一一映射；密码参数 `Zeroizing`
  包裹。core 保持 `#![forbid(unsafe_code)]`，scaffolding 全在门面 crate。
- core 增 `entries_for_domain(domain)`：精确 host 匹配（大小写不敏感，
  去 scheme/userinfo/端口），锁定态/空域名返回空；eTLD+1 归并留 P10。
- Kotlin 绑定：library 模式 bindgen（`--features bindgen` 特性门控，
  Android 交叉构建不背 bindgen 机器），包名 `com.pandex.ffi`（uniffi.toml）。
  **minSdk 26 兼容**：`android=true`（JNA cleaner，不用 API 33
  `java.lang.ref.Cleaner`）+ `java_8_compatible=true`（volatile 替代
  API 28 `reachabilityFence`），lint 干净。绑定源码入库；
  `libpandex_ffi.so` 不入库（M0 产物刷新模式），步骤写入
  [apps/android/README.md](../apps/android/README.md)「UniFFI 门面」。
- `:autofill`：JNA 5.17.0@aar（绑定运行时）+ androidx.test（仅 androidTest）；
  `android.useAndroidX=true` 仅为测试配置，`:app` 运行时保持零 androidx。
  instrumented 冒烟 `PandexFfiSmokeTest`：创建→添加→域名查询→披露→锁定/
  错误密码拒绝/解锁恢复 + 磁盘密文检查（PANDEX magic、无明文泄漏）。
  注意 uniffi 把 u64 映射为 `kotlin.ULong`（断言用 `1uL`）。
- 工具链：cargo-ndk 4.1.2 安装（mise cargo bin）；
  `cargo ndk -t arm64-v8a -o apps/android/autofill/src/main/jniLibs build
  --release -p pandex-ffi`。

验证：

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 60 passed：
  新增 3 个域名查询/url_host 测试；ffi 5 passed：错误映射、门面↔core 行为
  一致性、跨重开持久化、锁定态命令拒绝）；`nsh test` ✓ 12 用例（UI 无改动）。
- Android 构建链（WSL 本地）：`nsh package --target android --abi arm64-v8a` ✓
  （libnsh.so 1m53s）→ 刷新 jniLibs/assets ✓ → `gradle :app:assembleDebug
  :app:assembleRelease :autofill:lintDebug :autofill:assembleDebugAndroidTest`
  ✓ → `test_m0_autofill_apk.py` ✓ 2/2。**双 .so 共存包体**：debug APK
  84,828,658 B（libnsh.so 41,814,112 + libpandex_ffi.so 936,384 +
  libjnidispatch.so 176,520）；release APK 42,748,903 B 仅 libnsh
  （`:autofill` 仅 debug 引入，符合信任边界设计）。
- Android 真机（BVL-AN16，WiFi adb，新地址 192.168.3.23:34167）：
  `:autofill:connectedDebugAndroidTest` ✓ 1/1——测试进程内加载
  libpandex_ffi.so 全往返通过；主应用 debug 重装启动 ✓（首跑分支正常渲染、
  进程存活、无崩溃日志），core 改动无 UI 回归。
- Windows 构建链（GitHub Actions）：run
  [46654947191](https://github.com/pandas-coding/pandex/actions/runs/46654947191)
  （提交 `7f0c355`）：`check` ✓ 6m03s（fmt/clippy/test）；`windows-package`
  ✓ 10m29s，exe 冒烟通过，artifact `pandex-windows` 33,399,497 bytes
  （ID 15491213979）。唯一 annotation 为已知的 actions Node.js 20 弃用警告
  （维护事项）。

**结论**：P9 验收全部通过（instrumented 冒烟、门面一致性测试、构建链回归
双 .so 共存 + 包体记录）。下一步 = P10（P8 剩余 Windows Hello 可并行补）。

## P10 Android Autofill 真实接入（替换 spike）

**范围**：`:autofill` 模块从固定虚构凭据升级为真实服务；主进程 ContentProvider；
release 签名（顺带关闭 M1 遗留的 keystore 事项）。

**技术方案**（对齐 architecture.md 既定设计）：

- 主进程 ContentProvider 只暴露**加密的、按域名过滤的**条目快照，授权可撤销；
  autofill 进程经 UniFFI 调 core 解密（VEK 来自 P8 的 Keystore 生物识别路径），
  主密钥永不出主进程。
- `AutofillService` 真实实现：域名匹配（含 eTLD+1 归并）、填充数据集、保存流程
  （新凭据回写主进程库）；M0 的 `SpikeLoginActivity`/测试服务移除或仅留 debug 变体。
- 信任边界测试：未解锁/未授权时 autofill 拿不到明文；撤销授权立即失效。

**验收**：真机端到端（第三方 App/浏览器表单填充、保存新凭据、独立进程 PID 核对）；
`test_m0_autofill_apk.py` 升级为真实服务的 APK 结构测试；release 签名包构建；构建链回归。

### P10 验收记录（2026-12-01）

实现：

- core：`entries_for_domain` 升级为精确 host ∨ 同 eTLD+1（`psl` 2.1 完整 Public
  Suffix List，编译期生成、`#![forbid(unsafe_code)]`）；新增 `entries_for_host`
  （原生包名**仅精确匹配**，防 lookalike 包名借 eTLD+1 归并钓鱼）；`Core::from_image`
  （注入密文镜像、不读文件，供 autofill 经 provider 取像）；解锁路径 `refresh_image`
  重读存储（主进程下次解锁见 autofill 直写的新条目）。
- 门面：`from_image`/`unlock_with_platform_key`/`entries_for_host`（`export_vek`
  仍不暴露）；Kotlin 绑定重生成。
- Android：真实 `PandexAutofillService`（解析 AssistStructure webDomain/包名 → 门面查询 → 数据集 + SaveInfo；锁定态 `setAuthentication` → `UnlockActivity`；认证成功通过 `EXTRA_AUTHENTICATION_RESULT` 直接返回填充响应，避免重复请求/填充风暴）；主进程 `VaultProvider`（`exported=false`、authority `${applicationId}.vault`、授权开关门控，撤销即失效）；`VaultSession` 进程级单例（独立于服务实例、30s 自动锁、`prepareFromProvider` 供服务与 Activity 共用）；`UnlockActivity`（`FLAG_SECURE`、生物识别/主密码兜底、已解锁即返回 OK）；共享 `BiometricKey`（P8 兼容方案复用）；`:app` 薄壳 Autofill 授权开关（`AutofillGate` 宿主通道）+ 条目 URL 字段。spike 服务移除，`SpikeLoginActivity` 仅留 debug；`:autofill` 改 `implementation`（release 携带真实服务 + 双 .so）。
- threat-model 增「Android Autofill 信任边界（P10 定稿）」。

验证：

- 本地基线（WSL）：`cargo fmt --check` ✓、`cargo clippy --workspace --all-targets
  --locked -D warnings` ✓、`cargo test --workspace --locked` ✓（core 68：新增
  eTLD+1 归并/多级后缀/lookalike 拒绝/原生精确/from_image/跨进程重读 8 向量；
  ffi 8：from_image+平台解锁+保存、坏 VEK 拒绝、包名精确）；`nsh test` ✓ 14 用例
  （新增 autofill 开关宿主通道往返 + token 防注入；URL 字段编辑回填）。
- Android 构建链（WSL 本地）：`nsh package` ✓ → 刷新 jniLibs/assets ✓ →
  `cargo ndk` libpandex_ffi.so ✓ → `gradle :app:assembleDebug :app:assembleRelease
  :autofill:lintDebug :autofill:assembleDebugAndroidTest` ✓（lint 零错误，2 条既有
  androidx.test 版本提示）→ `test_m0_autofill_apk.py` ✓ 2/2（真实服务+UnlockActivity+
  VaultProvider 双变体、双 .so、spike 仅 debug）。release 签名包 45,168,386 B
  （libnsh 41.8MB + libpandex_ffi 2.08MB〔含 PSL，P9 为 936KB〕+ libjnidispatch 176KB）。
- instrumented（真机 BVL-AN16）：`PandexFfiSmokeTest` + `PandexAutofillFacadeTest`
  ✓ 3/3——fromImage 锁定态信任边界、web eTLD+1 归并、原生包名精确（lookalike 拒绝）、
  保存直写 + 主进程重开见新条目、磁盘仅密文。
- 真机 live 服务流程（debug，adb）：设 Pandex 为系统 autofill 服务（用户授权）→
  spike 登录页聚焦字段 → 服务返回锁定态认证项「Unlock Pandex…」✓ → `UnlockActivity`
  主密码解锁 `unlock OK` ✓ → **独立进程核对**：主进程 `com.pandex.app` 与
  `com.pandex.app:autofill` PID 分离 ✓ → 30s 空闲会话自动锁 ✓ → provider 路径
  `filesDir/nsh/com.pandex.app/vault.pandex` 与镜像字节一致 ✓。

- 2026-12-02 真机手测（BVL-AN16）：按官方 `EXTRA_AUTHENTICATION_RESULT` 流程修复认证解锁后的直接填充，真实凭据已成功填入字段；Honor IME 智能填写中介下验证通过，撤销 Autofill 授权后不再给出填充建议，重新授权后恢复。生物识别启用、Autofill 生物识别解锁、重启后主密码 rearm 均通过；Honor Keystore 兼容方案详见 P8 验收记录。

**结论**：P10 代码、自动化测试、构建链回归、真机服务流程与可视化填充/保存手测全部通过；P10 验收完成。下一步 = P11（P8 剩余 Windows Hello 可并行补）。

## P11 浏览器扩展 + Native Messaging（Windows 优先）

**范围**：`extensions/browser/`（WebExtension，TS/React，首发 Chromium + Firefox）；
NSH Windows app 内 Native Messaging 宿主。

**技术方案**：

- 扩展不含密钥：经 Native Messaging 向主应用请求按域名过滤的快照与单条凭据，
  主应用解锁态 + 用户确认才披露；会话可撤销（对齐 P10 信任边界）。
- Native Messaging 宿主注册（Windows 注册表 manifest）由打包/安装步骤处理；
  宿主逻辑在 app 层转发 core 命令，安全决策仍在 core。
- 扩展 UI 最小化： popup 列表 + 填充按钮 + 锁定态提示。

**验收**：Chromium/Firefox 手测填充与保存；未解锁时扩展只读锁定态；
Windows CI 打包链含宿主注册产物；构建链回归。

**进展（2026-12-06 验收完成）**：

- 切片 1/2（协议 v1 + 扩展骨架、Windows 宿主 + 管道 IPC）已合入 main
  （`7008561`、冒烟修复 `4e4eebd`，CI run 47135405874 全绿）。
- 切片 3 注册与安装集成：`crates/pandex-native-host/windows/` manifest 模板 +
  `register-host.ps1`（HKCU 每用户 Chrome/Chromium/Edge/Firefox，含卸载，免管理员）；
  扩展 ID 钉住（Chrome manifest `key` → `nfheclachpbfejcdaojpomfcdedhdbkn`；
  Firefox gecko `pandex-browser@pandex.app`）；CI `windows-package` 产物含
  `.nsh/out/browser/` 注册套件并冒烟注册/卸载，`browser-extension` job 校验 ID 一致性。
- 切片 4 确认流程：get/save 挂起待审批（Allow/Deny 卡；55s 自动拒早于管道/宿主
  60s 超时；锁定/撤销/浏览器挂断自动拒；同时只挂一条）；「Browser filling: On/Off」
  撤销开关（`disabled` 错误码）；save 批准按域名+用户名更新或新建条目；宿主改纯转发
  （不再拦截 Entry/Saved）；扩展补表单提交捕获与 popup 匹配列表填充；构建改
  tsc 类型检查 + esbuild 打包（MV3 SW 为 ESM、MV2/content 为经典脚本），MV3 审批等待保活。
- 验证：Linux fmt/clippy -D warnings/test --workspace（core 68 + dispatch 8 + ffi 8 +
  protocol 6）+ nsh test 22/22；Windows 本机构建 + 四处注册 + 打包 IPC 冒烟
  （hello/status/锁定拒 get）；Android arm64 产物刷新 + assembleDebug + autofill lint；
  Chrome 158 手测四步（保存审批/填充审批/拒绝/撤销+popup）全过；Firefox 115 ESR
  手测填充/保存/锁定态过（传统版 `C:\Browsers\firefox\firefox_files`，临时附加件；
  商店 MSIX 包不可用）。
- 已接受限制见 threat-model「P11 浏览器扩展实现边界」：origin 自报不证明活动标签页；
  管道不认证会话内单个进程；跨浏览器并发在单实例管道上串行。

**结论**：P11 代码、自动化测试、构建链回归、双浏览器手测填充/保存/撤销全部通过；
P11 验收完成，M4 达成。下一步 = P12（P8 剩余 Windows Hello 可并行补）。

## P12 同步（本地优先，端到端加密）

**范围**：core 同步状态机 + 自托管服务端 + 冲突展示态。

**技术方案（2026-12-07 立项定稿，细化全文见 [p12-sync.md](p12-sync.md)）**：

- 同步单位：**整库加密 blob + 客户端条目级合并**。服务器只存不透明密文 +
  版本号（CAS），零条目元数据；WrappedVek 随 blob 走，第二设备只需主密码。
- 冲突策略：条目级 last-write-wins + tombstone；内容格式升级 **PANDEX v2**
  （entries + tombstones，v1 读兼容、单向迁移）；合并与冲突展示态在 core，
  UI 只渲染。
- 账号/认证：**能力式 vault_id + 随机同步令牌**，服务器只存令牌哈希，
  零知识、无邮箱/密码；配对 = URL + vault_id + 令牌 + 主密码；撤销 = 轮换
  令牌。威胁模型评审见 threat-model「P12 同步信任边界」。
- 服务端：新 crate `pandex-sync-server`（axum 最小 blob API：GET/PUT +
  If-Match CAS + bearer 认证 + 大小/限流）；先 WSL 本机/LAN 手测，部署文档
  覆盖 VPS + TLS。
- 同步状态（进度/错误/冲突）全部进 `Snapshot`；core 注入 `SyncTransport`
  （同 VaultStore 模式）与调用方时间（同 P7 模式），headless 可测；
  锁定态不同步、不发网络请求。
- 双设备手测组合：BVL-AN16 + 第二台 Android（真机/模拟器）。

**切片**：① 格式 v2 + tombstone + 合并纯逻辑 → ② 同步状态机 + mock
transport 测试 → ③ 服务端 crate + 部署文档 + 集成测试 → ④ app 接线 +
双 Android 端到端手测。

**验收**：core 同步状态机测试（离线/冲突/重试/回滚/篡改/迁移）；双设备
端到端手测（双向增改删、离线补传、冲突展示、令牌轮换、改主密码传播）；
服务端部署文档可复现；构建链回归。

**进展（2026-12-07）**：切片① 完成——PANDEX v2（内容 = entries +
tombstones，v1 读兼容、首写单向迁移，AAD 域按版本选择 v1/v2）、
`delete_entry` 写 tombstone（锁定即清）、`sync.rs` merge 纯逻辑（LWW +
冲突报告，双向收敛、幂等、按 id 规范化排序）。平局裁决细化：远端 blob
无记录级写入者身份，同秒平局由 device_id 改为**记录字段固定全序比较**，
条目对 tombstone 同秒删除胜出（p12-sync.md / threat-model 已同步）。
验证：`cargo fmt --check` ✓、`clippy --workspace --all-targets --locked
-D warnings` ✓、`test --workspace --locked` ✓（core 86 = 68 + 18 新增 /
ffi 8 / app 16 / protocol 6）、`nsh test` ✓ 30/30。提交 `939c80b` 经用户
同意推送 github/main（连同立项文档 `eacfd7a`，远程哈希核对一致）；CI run
[47859062030](https://github.com/pandas-coding/pandex/actions/runs/47859062030)
三 job 全绿（check 3m25s / browser-extension 22s / windows-package 5m24s，
无新增依赖、缓存命中）；回写提交 `edd04a1` 的 CI run 47860646641 亦三 job
全绿。**切片② 完成（2026-12-07）**：同步状态机 + **动作/结果运输接缝**
（立项稿 SyncTransport trait 注入的实现细化：core 发 `SyncAction`，app
后台线程执行 HTTP 后喂回结果，P8 生物识别线程同款；core 零网络代码）。
SyncConfig（sync.json 经第二注入存储）、enable/pair/disable、
sync_tick/sync_fetched/sync_pushed、pull-merge-push-CAS bounded 3 次重试、
回滚 pin、远端 VEK 不符拒绝、WrappedVek 采纳、干净 pull 原样采纳远端
blob（无冗余 push）、SHA-256 待推送判定（sha2 已在锁内，+1 依赖边）、
指数退避 30s×2 上限 300s、周期 60s、锁定态不发网络（例外：配对恢复
fetch）、`Snapshot.sync` + `sync_conflicts()`。验证：fmt ✓、clippy
--workspace --all-targets --locked -D warnings ✓、test ✓（core 106 =
86 + 20 新增 / ffi 8 / app 16 / protocol 6）、nsh test 30/30 ✓。
首推 CI（run 47864677809）check 暴露采纳分支顺序依赖 flake：merge 按 id
排序而远端 blob 保持插入序，Vec 相等比较依赖随机 id 顺序 → 改顺序无关
`same_content` 比较 + 回归测试，原用例连跑 20 次全过；该 run 的
windows-package IPC 冒烟步骤异常挂起超 24h，已取消。修复提交 `50795fd`
的 CI run **47866780507 三 job 全绿**，切片②闭环。

**切片③ 完成（2026-12-08）**：新 crate `pandex-sync-server`（axum 0.8，
workspace 成员；Cargo.lock 新增 axum/hyper/tower 等包）。线协议细化：
裸二进制 body + ETag/If-Match CAS（替代立项 JSON sketch）；单文件 JSON
存储（version/token_hash/base64 blob，原子 rename 提交）；创建绑定令牌
哈希；SHA-256 常数时间比较、401 无 oracle；每库令牌桶（突发 30、2/s）；
16 MiB 上限；最小日志；rotate-token / DELETE（破坏性重置须重配对）。
12 个真实 HTTP 回环测试（创建/GET、CAS 冲突与版本单调、401、404/409、
轮换、删库重建、413、400、429、重启持久化、ct_eq/校验）。部署文档
[sync-server.md](sync-server.md)（WSL LAN portproxy/mirrored 两方案 +
VPS systemd/Caddy TLS + curl 冒烟）。验证：fmt ✓、clippy --workspace
--all-targets --locked -D warnings ✓、test ✓（core 106 / ffi 8 / app 16 /
protocol 6 / sync-server 12）、nsh test 30/30 ✓。提交 `0fe568a` 推送后
CI run **48077700242 三 job 全绿**。

**切片④ 代码完成（2026-12-08，双机手测延后）**：core 增 rotate-token
动作/结果（`SyncPhase::Rotate`、`rotate_token`/`sync_rotated`/
`sync_config_view`，5 新测试）；app 新增 `src/sync_transport.rs`
（ureq 3.5.2 阻塞 HTTP + rustls/ring，后台线程 + mpsc，P8 同款；
`http_status_as_error(false)` 保 409 body 可读）、sync.json 注入、200ms
轮询驱动动作/结果环、同步设置区（状态行/启用/轮换/禁用/立即同步/配对串
显示 + `set_clipboard` 复制/http 警示）、首屏恢复分支（三字段 + 校验）、
锁定清除配对串。nsh test 5 新用例（配对显示/禁用/锁定清除/轮换刷新/恢复
校验）。验证：fmt ✓、clippy -D warnings ✓、test ✓（core 111 / ffi 8 /
app 16 / protocol 6 / sync-server 12）、nsh test 35/35 ✓；Android 链：
nsh package arm64 ✓（ureq/ring 交叉编译验证）、cargo ndk ffi .so ✓、
gradle assembleDebug/assembleRelease/autofill lint ✓、APK 结构 2/2 ✓。
提交 `119ba0c` 推送后 CI run **48082970095 三 job 全绿**（check 4m11s /
browser-extension 12s / windows-package 22m45s，ureq 依赖边缓存未命中）。
**手测进展（2026-12-08）**：宿主机原有 SDK（C:\Programming\Android\
android_sdks）完整，Pixel_7_Pro_API_34 模拟器经 WHPX 加速启动（Win10
19045，零新安装）；arm64 APK 经 API 34 镜像 ARM 翻译层运行正常。
**模拟器侧验收全过**（adb 自动化 + 服务器日志核对）：启用同步上传 v1
（CAS 创建 + 令牌绑定）/ 添加条目推送 v2 / pm clear 模拟新设备 + 配对串
恢复 + 主密码解锁条目重现 / 令牌轮换（POST rotate-token 200，新令牌
后续认证通过）/ 删除 tombstone 推送 v3 / http 警示与状态行渲染。
**验收记录（2026-12-09，双 Android 端到端手测全过）**：组合 = BVL-AN16
真机（WiFi adb）+ 宿主机 Pixel_7_Pro_API_34 模拟器（WHPX，arm64 APK 经
ARM 翻译层）；服务器 WSL 172.22.67.142:8080。真机组网走 **adb reverse
tcp:8080**（免管理员 portproxy；portproxy 方案仍留部署文档供真实 LAN），
模拟器直连 WSL IP。手测经 adb 自动化 + 服务器日志/版本文件核对：

1. **配对恢复**：真机空库经配对串恢复（GET 200）→ 主密码解锁，Sync Idle。
2. **双向实时同步**：真机加 PhoneSite→v4→模拟器出现；模拟器加
   EmuSite→v5→真机出现（干净拉取原样采纳，无冗余 push）。
3. **离线补传**：模拟器飞行模式加 OfflineSite→`Error — network ·
   changes pending`→恢复网络补传 v6→真机到达。
4. **并发冲突 LWW 展示**：真机改 PhoneSite 密码（v7）vs 模拟器离线改
   同条目→合并 v8 后写胜出，双端显示 `1 conflict(s) auto-resolved`，
   真机收敛到赢家值。
5. **双向删除**：真机删 EmuSite→v9 tombstone→模拟器条目消失。
6. **令牌轮换撤销**：真机 rotate 200；旧令牌 401/新令牌 200；模拟器
   Auth 错误不自动重试；清空后经新配对串恢复重配对，条目完整。
7. **改主密码传播**（功能同日实现补齐）：`Core::change_master_password`
   （验证当前密码 + 重包裹同一 VEK）+ 库页折叠表单；真机改密→v10 直推
   （version == pin 分支，不走采纳）→模拟器采纳新 wrap：旧密码拒绝、
   新密码解锁、条目完整；真机改密后生物识别解锁仍可用（VEK 不变）。
8. **重启互不干扰**：真机 reboot 后强制主密码（无生物识别按钮）→
   解锁 rearm→同步配置存活→网络恢复后 Sync Idle。

已知限制（记录在案）：撤销后重配对须清空本地 + 恢复（`pair_sync` 拒绝
已有库）；改密未推送前远端出现更高版本会覆盖本地改密（blob 级 LWW
既定语义，p12-sync.md/threat-model 已注明）。

验证：fmt ✓、clippy --workspace --all-targets --locked -D warnings ✓、
test ✓（core 116 = 111 + 5 改密 / ffi 8 / app 16 / protocol 6 /
sync-server 12）、nsh test 40/40 ✓（5 新改密用例）；Android 链：
nsh package arm64 ✓ → jniLibs/assets 刷新 ✓ → cargo ndk ffi ✓ →
gradle assembleDebug/assembleRelease/autofill lint ✓ → APK 结构 2/2 ✓。
提交 `96a635f`（改密功能 + 本验收记录）经用户同意推送 github/main
（af3b11a..96a635f，远程哈希核对一致），CI run
[48319654914](https://github.com/pandas-coding/pandex/actions/runs/48319654914)
**三 job 全绿**（check 1m55s / browser-extension 8s / windows-package
13m40s，仅已知 Node.js 20 弃用警告）。

**结论**：P12 验收 1–4 全部通过（core 状态机测试、双设备端到端手测、
部署文档、构建链回归 Android 本地 + Windows CI），进度打勾，
**M5 达成**。P8 剩余 Windows Hello 真机手测按用户决定继续搁置。

---

## 新会话执行指引

1. 读本文档 + [m1.md](m1.md) + 项目记忆，确认当前所处阶段（各阶段验收后在本文打勾并记录证据）。
2. 从当前阶段的「范围」开工，不提前实现后续阶段内容；跨阶段依赖未就绪时先补依赖。
3. 每阶段固定收尾：`cargo fmt/clippy -D warnings/test --workspace` + `nsh test` +
   构建链回归（Android 本地、Windows 走 CI）+ 结论回写本文档 + 更新项目记忆。
4. 提交/推送前征得用户同意；纯文档改动也会触发 CI，属预期。

## 进度

- [x] P5 加密基础（含 threat-model 定稿）
- [x] P6 数据模型 + 持久化（含 Proton 风格 UI 刷新与刘海安全区修复）
- [x] P7 超时自动锁定（含会话加固与 Proton Pass 风格应用图标）
- [ ] P8 生物识别 + 平台密钥管理（Android ✓ 2026-12-01/02；Windows Hello 已实现 2026-12-07，待手测）
- [x] P9 UniFFI 门面（2026-12-01）
- [x] P10 Android Autofill 真实接入（代码/自动化/构建链/真机服务流程/可视化填充与保存 ✓ 2026-12-01/02）
- [x] P11 浏览器扩展 + Native Messaging（代码/自动化/构建链/Chrome+Firefox 手测 ✓ 2026-12-06）
- [x] P12 同步（代码/自动化/构建链/双 Android 端到端手测 ✓ 2026-12-09，M5 达成）

**备份与导出/导入**（[设计与验收记录](backup.md)）：core、UI 与 Android SAF
全部合入；2026-12-13 SAF 误锁修复通过荣耀 BVL-AN16 真机复测（`f06dbf4`，
CI [49129000020](https://github.com/pandas-coding/pandex/actions/runs/49129000020)
三 job 全绿）；2026-12-14 合并导入真机验收通过（夹具逐字段核验：本地条目保留、
冲突取较新、备份条目加入、当前主密码仍有效、sync 配置保留），并补齐条目密码
Show/Hide 显示开关（本地全绿 + 真机确认）。显示开关与文档收尾随 `901736e`
于 2026-12-14 推送，CI
[49310371942](https://github.com/pandas-coding/pandex/actions/runs/49310371942)
三 job 全绿，**备份功能闭环**。

**QR 配对**（[设计与验收记录](qr-pairing.md)）：2026-12-14 完成——
配对卡 QR 显示（纯 Rust qrcode + NSH svg）、恢复侧粘贴解析框、
Android 应用内扫码（CameraX + ML Kit，用户决策解除 :app 零 androidx
约束）；荣耀 BVL-AN16 + 桌面 Linux 双端真机验收通过（扫码三框自动
填入逐字一致）。顺带修复桌面 `capabilities.windows` 授权缺失与首跑屏
无滚动两处缺口。随 `424d47d` 于 2026-12-14 推送，CI
[49326067328](https://github.com/pandas-coding/pandex/actions/runs/49326067328)
三 job 全绿，**QR 配对闭环**。

**Android 预发布版本**（均 prerelease，同一发布证书，签名密钥与流程见
apps/android/README.md）：
- alpha.1（2026-11-30，`e8bb857`）；alpha.2（2026-11-30，`5ee0812`，
  versionCode 2，release 真机冒烟闭环）；alpha.3（2026-12-01，
  `d694b75`，versionCode 3）。
- **alpha.4（2026-12-15，`d86c6dc`，versionCode 4）**：
  [v1.0.0-alpha.4](https://github.com/pandas-coding/pandex/releases/tag/v1.0.0-alpha.4)，
  产物 `Pandex-1.0.0-alpha.4-arm64-v8a.apk`（30,593,498 B，CameraX/ML Kit
  增量）+ `.sha256`，远端/本地/发布摘要三方一致（`3314e189…`）。
  内容：多设备同步（P12）、改主密码、备份导出/导入、QR 配对、
  Show/Hide、NSH 0.9.0 与各项修复。**补做 alpha.3 欠的真机覆盖升级
  冒烟**：alpha.3 官方包建库 → alpha.4 同签名覆盖 → 原密码可解、
  条目保留（荣耀 BVL-AN16，用户确认）。构建链 + 双 lintRelease +
  apksigner 验签（证书 `95e7be3a…`）全过；CI
  [49335663679](https://github.com/pandas-coding/pandex/actions/runs/49335663679)
  三 job 全绿。**alpha.4 发版闭环**。

维护事项（可随任意阶段顺带）：release 签名 keystore（P10 前必须）。
已处理：NSH 0.6.1 → 0.9.0 升级（2026-12-10，评审通过后用户批准实施）。
评审结论（对照 0.9.0 源码逐项实测）：Windows open_url 拦截钩子仍缺失、
Android FLAG_SECURE 仍无——两个 workaround 保留；`set_clipboard` 改名
`set_clipboard_text`；when/AutoFill/Theme/set_tokens/Lifecycle/
next_url_scheme_open 全保留；0.7 新增 Rust host_call/host_post/on_host_event
可替代 URL 通道，属独立重构不在本次范围。实施改动：
- **window model v2（0.7 breaking，实测确认）**：桌面宿主窗口永不自动显示，
  App 根改为 `element::desktop::window().id("main").content(body)`（仅桌面三
  平台 cfg；Android/移动保持纯根）；UI 树包进 Fn 闭包，中间层补齐 sync_*/pw_*
  八个 Rc 克隆（否则 E0525）。
- Android `:nsh` java/ 自 nsh-platform-android-0.9.0 重 vendored（65→90 文件；
  Switch/DateTimePicker/Share/AuthSession 移出至 nshm，Pandex 未使用）；
  NshView 构造/openUrl/ActivityLifecycleCallbacks 兼容，宿主零改动。
- 根 tsconfig 加 exclude（extensions 等）——0.9 `nsh check` 全仓 type-check
  会误吞浏览器扩展源码；App.test.tsx 适配 0.9 测试类型（App 显式类型、
  clock!/find! 非空）。
- CI 钉扎 `NSH_VERSION=v0.9.0`；本地 mise CLI 同步 0.9.0。
验证（2026-12-10 本地全绿）：fmt/clippy -D warnings/test --workspace
（app 16 / core 116 / ffi 8 / protocol 6 / sync-server 12）；nsh check ✓ +
nsh test 40/40；Linux 桌面窗口目视确认；nsh package android arm64 +
ffi .so 重建 + assembleDebug + lintDebug（0 error）；真机 BVL-AN16 冒烟：
首跑建库/增条目/锁定解锁往返/退后台立即锁/autofill 认证+填充/生物识别
启用+解锁全过。提交 `c60c0ed` 经用户同意推送，CI run
[48565300900](https://github.com/pandas-coding/pandex/actions/runs/48565300900)
三 job 全绿（check 6m55s / browser-extension 9s / windows-package 23m33s，
0.9.0 首次 Windows 打包无缓存），annotation 为 0。**NSH 0.9.0 升级闭环**。
已处理：CI actions 升级消除 Node.js 20 弃用警告（2026-12-09，`27550c9`）——
checkout v4→v7、cache v4→v6、upload-artifact v4→v7、setup-node v4→v7；
breaking changes 逐项核对不影响本工作流（push/pull_request 触发、现有输入全兼容）。
CI run [48333639772](https://github.com/pandas-coding/pandex/actions/runs/48333639772)
三 job 全绿（check 1m58s / browser-extension 15s / windows-package 14m36s），
**annotation 为 0**，弃用警告消除。
已处理：Windows CI 的 NSH CLI 安装钉扎（`$env:NSH_VERSION`）——install.ps1
默认装 latest，漂移版会拒绝项目锁定依赖导致 windows-package 失败（P6 期间发现，
初钉 v0.6.1；2026-12-10 随升级改钉 v0.9.0）。
