# 威胁模型与密钥策略（P5 定稿，P7 超时/后台锁定，P8 平台硬件密钥，P10 Autofill 信任边界，P12 同步立项）

本文定稿威胁模型、KDF 参数、密钥层级、锁定与敏感内存清零策略，关闭
[architecture.md](architecture.md) 待定事项中的威胁模型/密钥相关条目。
库文件格式见 P6，超时与后台锁定策略见下（P7），平台硬件密钥见 P8，
同步范围与信任边界见下（P12 立项定稿）与 [p12-sync.md](p12-sync.md)。

## 资产与攻击者模型

受保护资产：密码库条目（凭据）、主密码、库密钥 VEK。

防御的攻击者：

- **离线攻击者**拿到库文件 / 包裹的 VEK（P6 落盘后）：只见密文与 KDF 参数/salt，
  无法低成本离线暴力破解主密码（Argon2id 内存硬化）。
- **本地恶意应用 / 填充服务 / 浏览器扩展**：进程边界即信任边界，只拿按域名过滤、
  可撤销的条目快照，永不交出主密码或 VEK。
- **内存窥探 / 冷启动**：敏感密钥 material 置于 `Zeroizing` 缓冲，锁定即清零。
- **屏幕窥探 / 截屏**：窗口 `FLAG_SECURE` 全覆盖（M0 门槛 2）。

非目标（本阶段不防御）：运行时已被完全控制的设备（root / 调试器附加）、侧信道、
恶意 OS 内核。主密码强度由用户负责。

## 密钥层级

- 主密码 →(Argon2id)→ **KEK**（32 字节，仅存内存，`Zeroizing`）。
- **VEK**：随机 256-bit 库密钥，被 KEK 经 XChaCha20-Poly1305 包裹为 `WrappedVek`
  （KDF 参数 + salt + nonce + 密文）。
- 改主密码只重包裹 VEK，不重加密全库（P6 内容加密后受益）。
- 主密码与 KEK 永不落盘；磁盘上只有 `WrappedVek` 与密文内容（P6）。

## KDF 参数

- **Argon2id**（RFC 9106），OWASP 低内存档：`m = 19456 KiB (19 MiB)`、`t = 2`、`p = 1`，
  输出 32 字节。
- 参数与 salt 随 `WrappedVek` 存储，便于日后调参而不破坏旧库。
- 选型理由：纯 Rust、无硬件依赖、全平台一致；中端 Android 冷启动友好。
- 实测：本机（WSL，debug）单次派生约 0.3s 量级；低端机耗时待真机补测
  （结合 M0 门槛 4）。

## AEAD

- **XChaCha20-Poly1305**：24 字节随机 nonce（nonce-misuse 抵抗）、16 字节 tag、
  无硬件依赖、纯 Rust 全平台一致。
- VEK 包裹绑定域分隔 AAD `pandex-vek-wrap-v1`，防止跨上下文重放。
- tag 校验失败 → `InvalidPassword`（错误密码或篡改）。

## 库文件格式（P6 定稿）

单文件、本地优先、版本化。磁盘上只有密文与 KDF 参数/salt，主密码与 KEK 永不落盘。
布局（小端）：

```text
magic[6] = "PANDEX"
version u16 = 1
kdf m_cost u32 | t_cost u32 | p_cost u32
salt[16]
wrap_nonce[24]
wrap_ct_len u32 | wrap_ct[48]        (VEK 经 KEK 包裹，32 + 16 tag)
content_nonce[24]
content_ct_len u32 | content_ct[...]  (条目集 serde_json 经 VEK 加密)
```

- 内容密文 = XChaCha20-Poly1305(VEK, serde_json(`Vec<Entry>`))，**头部整体绑定为
  AAD**（域分隔 `pandex-vault-content-v1` || 头部字节）：改头部或密文任一字节都使
  tag 校验失败 → `InvalidPassword`。结构损坏（magic/version/长度不一致）→ `Corrupt`。
- **P12 起（切片① 已实现）**：写入恒为 v2——内容明文 = `{ entries, tombstones }`，
  AAD 域 `pandex-vault-content-v2`；v1 读兼容（tombstones 视为空），首次写入
  单向迁移到 v2（旧版读 v2 → `Corrupt`）。见 [p12-sync.md](p12-sync.md)。
- 条目模型 `Entry { id, title, username, password, urls, notes, created_at,
  updated_at }`，全部 owned、可 serde。列表 API 只给 `EntrySummary`（id/title/
  username），取单条明文走单独命令 `Core::entry(id)`（解锁态、按需披露，为
  P10/P11 打基础）。
- 原子写：同目录临时文件 + `rename`（`FileStore`）；core 定义 `VaultStore` 接口，
  路径由调用方注入，不依赖平台 SDK。Android 路径来自宿主 `filesDir`（NSH
  `data_dir()` = `filesDir/nsh/<id>`），Windows `%APPDATA%/<id>`，Linux
  `~/.local/share/<id>`；headless 测试无数据目录时用内存存储隔离。
- 每次增/改/删重新加密内容并原子落盘；包裹的 VEK 不变（改主密码只重包裹 VEK）。
- 锁定态 `lock()` 清零 VEK 与全部解密条目（`Entry` derive `Zeroize`）；解密所得
  JSON 明文缓冲为 `Zeroizing`，离开作用域即清零。

## 锁定与清零

- 解锁态 core 持有 VEK（`Zeroizing<[u8; 32]>`）；`lock()` 显式 `zeroize` VEK 并丢弃
  解密内容。
- KEK 与解包裹中间明文均为 `Zeroizing`，离开作用域即清零。
- 锁定态快照 / 条目接口不暴露任何敏感数据。
- UI 锁定后清空密码输入框与条目表单（含明文密码信号），手动与自动锁定同路径。

## 超时与后台锁定策略（P7 定稿）

core 维护 `last_activity` 与 `LockPolicy { idle_timeout_secs, background_grace_secs }`
（plain struct，FFI 可描述）。**时间一律由调用方显式注入**（unix 秒）：
`record_activity(now)`、`tick(now) -> bool`、`on_background(now)`、`on_foreground(now)`；
core 不为安全决策读系统时钟（条目元数据时间戳除外），headless 可注入任意时间测试。

- **默认策略**：前台空闲 300 秒（5 分钟）自动锁定；后台宽限 0 秒——收到后台事件
  立即锁定。`idle_timeout_secs = 0` 表示关闭空闲超时（可配置，默认不开）。
- **前台（Active）**：UI 每秒 `tick(now)`；用户事件（按键、按钮、表单输入）
  `record_activity(now)` 重置计时。解锁/创建库重置活动时间线，首个 tick 播种，
  避免久置时钟立即锁掉刚解锁的库。
- **后台（Background）→ 立即锁定**（默认宽限 0）。宽限 > 0 时由 tick 执行；
  挂起期间定时器可能不运行，故 `on_foreground(now)` 先复查宽限是否已过期
  （过期即锁），未过期则回前台本身计为活动。
- **Inactive（可见但无焦点）不另设策略**：窗口仍可见且 `FLAG_SECURE` 全覆盖，
  空闲计时照常。
- 自动锁定复用 `lock()` 的清零路径（VEK + 全部解密条目 zeroize）。

平台事件来源（NSH 0.9.0 的能力，薄壳只读 `lifecycle()`，无需宿主改代码）：

- **Android**：NshView 内部注册 `ActivityLifecycleCallbacks`，`onStop` →
  Background、`onPause` → Inactive、`onResume` → Active。退后台（Home/切换应用）
  即锁。
- **Windows**：NSH presence 层把会话锁（Win+L、睡眠/超时后的锁屏）、显示器关闭、
  会话断开/切换用户、虚拟桌面 cloak、窗口最小化/隐藏全部映射为 Background；
  失焦为 Inactive。睡眠唤醒经 `wakeCount()`/lifecycle 复查。**无能力缺口**。
- 锁定后 UI 清空主密码与条目表单的全部明文信号（薄壳 `clear_secrets`）。

## 平台硬件密钥与生物识别（P8 Android 定稿）

生物识别只是解锁便捷路径，**主密码仍是最终恢复手段**。core 不直接调平台 SDK：
密钥材料经宿主注入（`export_vek` / `unlock_with_platform_key`，FFI 可描述）。

密钥层级扩展：

- 解锁态 core 经 `export_vek()` 把 VEK 副本交给**同进程**宿主；宿主用 Android
  Keystore 的 AES-256-GCM 密钥包裹后落盘 `filesDir/biometric-vek.wrap`
  （`iv[12] || GCM(VEK)[48]`，60 字节，0600）。主密码包裹的 `WrappedVek` 不变。
- **Honor BVL-AN16 兼容路径（2026-12-02 真机验证）**：该设备的 Keystore 不会把
  `BiometricPrompt` 触发 Cipher 的认证授权传递给另一把 VEK 密钥，且
  `setUnlockedDeviceRequired(true)` 会使认证回调后的 VEK Cipher 初始化抛
  `UserNotAuthenticatedException`。因此当前实现使用硬件后端、不可导出的 AES-256-GCM
  VEK 密钥，不设置 Keystore 用户认证/设备解锁约束；独立非认证触发 Cipher 仅用于承载
  系统生物识别弹窗，认证成功回调是应用层门禁，之后才执行 VEK 包裹/解包裹。重启锁定、
  主密码 rearm、内容 AEAD 校验仍保留。该方案降低了 Keystore 对单次操作的约束，换取
  此 OEM 上可用的生物识别兼容性；威胁边界是应用层认证回调与进程完整性，不宣称
  Keystore 直接绑定每次 VEK 操作。
- **标准 Android 路径（其他设备待兼容性验证）**：认证绑定密钥仍是目标方案；若设备能
  在认证前/后正确处理 auth-bound Cipher，可使用 `AUTH_BIOMETRIC_STRONG`、设备解锁
  约束与 StrongBox/TEE 回退。
- 解锁：宿主 `BiometricPrompt` 成功后解包裹 VEK 注入 core；**内容 AEAD tag
  仍是门槛**——错误/篡改的 VEK → `InvalidPassword`，畸形参数 →
  `InvalidPlatformKey`。平台解锁与主密码解锁共用 `enter_unlocked`/`lock`
  清零路径与 P7 活动时间线。
- **重启策略**：包裹时记录 `Settings.Global.BOOT_COUNT`；重启后计数不符即
  隐藏生物识别、强制主密码。主密码解锁后薄壳发 `rearm`，宿主更新计数恢复
  生物识别。
- **可撤销**：Disable 删除 wrap 与 Keystore 密钥；生物识别录入变化 →
  `KeyPermanentlyInvalidatedException` → 自动删除 wrap 并提示以主密码重新启用。
- 能力查询：`Snapshot.platform_unlock_available` 由宿主报告注入
  （设备能力 ∧ 已启用 ∧ 未重启锁定），core 不做硬件探测。

宿主通道（NSH 公开 API；0.6.1 时纯 Rust 组件无 `host.call/on`，0.7 起 Rust 面
已有 `host_call/host_post/on_host_event`，迁移属独立重构，现保留 URL 通道）：

- app→宿主：`open_url("pandex://host/…")`，宿主 `OpenUrlHandler` 拦截；
  宿主→app：`NshView.openUrl("pandex://app/…")` → `next_url_scheme_open()`。
  `nsh.json` 声明 `schemes: ["pandex"]` 与 `capabilities.openUrl.schemes`。
- **防注入**：宿主每进程启动生成随机 token（`hello` 确立），宿主→app 消息
  必须携带正确 token，否则丢弃；不注册 `pandex` intent-filter，外部
  ACTION_VIEW 注入的 URL 过不了 token 校验。
- 已接受的限制：VEK 以 hex 字符串跨 Rust↔Kotlin（仅主进程内，信任边界不变）；
  JVM 字符串不可变、无法清零，`ByteArray` 用后立即填零，日志只记命令名与
  错误码、永不记密钥材料。系统生物识别弹窗为系统窗口、不显示库内容；
  应用窗口 FLAG_SECURE 全覆盖不变（M0 门槛 2）。
- 宿主选用 framework `BiometricPrompt`（API 28+）而非 androidx.biometric：
  宿主是 plain Activity（非 FragmentActivity），零新增依赖；API < 28 报告
  不可用，回退纯主密码。

## Windows Hello 与 DPAPI（P8 Windows 实现定稿，待手测）

生物识别只是解锁便捷路径，主密码仍是最终恢复手段。core 接口与 Android 完全
复用（`export_vek` / `unlock_with_platform_key` / 能力快照），零 core 改动。

**同进程宿主**：NSH Windows 后端无 URL 拦截钩子（0.9.0 源码复核仍是
`open_url` 直接 `ShellExecuteW`），Android 式 `pandex://host/…` 通道不可用。Windows 宿主功能
做成 app crate 内 `src/biometric.rs`（`#[cfg(windows)]`），薄壳直调，信任边界
不变（同进程，无外部注入面，无需 token）。

**密钥层级**：解锁态 core `export_vek()` → 宿主经 `UserConsentVerifier`
（Windows Hello）验证后，DPAPI `CryptProtectData`（用户作用域，
`CRYPTPROTECT_UI_FORBIDDEN`）包裹 VEK，原子写 `data_dir/biometric-vek.wrap`
（`boot_id(u64 LE) || blob_len(u32 LE) || DPAPI blob`）。主密码包裹的
`WrappedVek` 不变。

**安全基线（取舍）**：DPAPI 用户作用域 = 静态保护（防其他用户/离线窃取）；
Hello 验证是**应用层门禁**——同用户进程理论上可直接 `CryptUnprotectData`，
与 Honor 兼容路径同级取舍，不宣称 Hello 绑定每次 VEK 操作。后续硬化方向：
`KeyCredentialManager`（Hello 绑定 NGC 密钥）。

**解锁**：`RequestVerificationAsync` → `Verified` → `CryptUnprotectData` →
VEK 注入 core；内容 AEAD tag 仍是门槛。解密缓冲先 `write_bytes` 清零再
`LocalFree`；VEK 全程 `Zeroizing`；`Event` 不实现 `Debug`（防密钥进日志）。

**重启策略**：boot id = unix now − `GetTickCount64()/1000`（5s 容差吸收漂移）；
不符即隐藏生物识别、强制主密码；主密码解锁后 `rearm` 重写 boot id。DPAPI
本身跨重启可用，此为策略门而非硬件约束。

**可撤销**：Disable 删除 wrap；无录入变化自动撤销（DPAPI 不随生物识别录入
变化失效，不同于 Android Keystore）；Hello 移除时 `CheckAvailabilityAsync`
报不可用、按钮隐藏。

**能力查询**：`CheckAvailabilityAsync == Available` ∧ wrap 存在 ∧ 未重启锁定
→ `set_platform_unlock_available`；无 Hello 设备回退纯主密码。

**线程模型**：验证 + DPAPI 在后台线程（`pollster::block_on` 阻塞 WinRT
`IAsyncOperation`），事件经 std mpsc 由薄壳 50ms 轮询，UI/P7 tick 不阻塞；
`busy` 原子标志保证单弹窗。

**与 Android 通道的配套差异**：Windows 打包版不再发 `pandex://host/hello`
（消除 scheme 自拉起）；Autofill 开关行 Windows 隐藏（P10 Android-only）。

CI 不可测（无 Hello 硬件/会话），列为手测项。

## Android Autofill 信任边界（P10 定稿）

真实 `AutofillService`（`:autofill` 独立进程，加载 `libpandex_ffi.so`，不加载 NSH
UI 引擎）替换 M0 spike。进程边界即信任边界，主密码 / KEK 永不出主进程。

**读路径（授权门控）**：主进程 `VaultProvider`（`exported=false`，authority
`<applicationId>.vault`，运行于主进程）只在用户授权开关开启时交出**加密的**库镜像
（PANDEX v1 密文）与库文件路径；撤销授权后下一次 `call` 即返回 `authorized=false`，
服务立即停止填充。autofill 进程经 `PandexVault.fromImage(path, image)` 注入密文镜像
（**不自行直读库文件**），读路径完全受主进程门控。密文无 VEK 无用。

**VEK 获取（不跨进程）**：autofill 进程在本进程内用 P8 的共享 `BiometricKey`
（同一 Keystore 别名 `pandex-biometric-vek`、同一 `filesDir/biometric-vek.wrap`、
同一 BOOT_COUNT 重启策略）经 `BiometricPrompt` 解包裹 VEK，注入
`unlock_with_platform_key`；无生物识别/重启后回退主密码（`UnlockActivity`，
`FLAG_SECURE`）。VEK 由本进程独立从 Keystore 取得，**不经 IPC 跨进程**；门面仍不
暴露 `export_vek`。

**域名匹配（core 决策）**：web 表单用页面 `webDomain` 走 `entries_for_domain`
（精确 host ∨ 同 eTLD+1，`psl` 完整 Public Suffix List）；原生 App 用包名走
`entries_for_host`（**仅精确匹配**）——包名不是 web 域名，若也做 eTLD+1 归并，
lookalike 包名（`com.evil.bank.app`）会与真实包名（`com.bank.app`）归并到同一
注册域而骗取凭据，故原生匹配刻意不归并。锁定态/空查询返回空；列表只给 summary，
单条凭据按需 `entry(id)` 披露后才进填充数据集。

**保存路径（直写 + 重读）**：`onSaveRequest` 经会话门面 `add_entry` 原子直写库文件
（autofill 进程已持有 VEK，单次认证）；主进程 core 在每次解锁前 `refresh_image`
从存储重读密文镜像，下次解锁即见新条目。已知限制：分屏等主进程保持解锁态时若与
autofill 直写并发，文件级 last-write-wins 可能覆盖（概率极低，记录在案）。

**会话生命周期**：`VaultSession` 是 autofill 进程级单例，独立于 `AutofillService`
实例（系统在认证往返间会解绑/重建服务，甚至回收进程；`UnlockActivity` 启动时自行
经 provider 准备会话）。解锁后 30s 空闲自动 `lock()`（清零 VEK 与条目），不依赖
服务生命周期。认证响应只解锁、不带 SaveInfo（避免未披露即误弹保存）。

**已接受的限制**：VEK 以 `ByteArray` 在 Kotlin↔Rust 间传递（仅本进程内），用后
core 清零；JVM 侧 `ByteArray` 用后填零。系统 autofill 弹窗/IME 中介层不显示库内容；
`UnlockActivity` 窗口 `FLAG_SECURE`。授权开关与生物识别通道各自每进程随机 token
防外部 ACTION_VIEW 注入。

## P11 浏览器扩展实现边界（Windows）

**链路**：扩展（Chromium MV3 / Firefox MV2）↔ Native Messaging 宿主
（`pandex-native-host`，纯转发 stdio ↔ 命名管道）↔ 主应用（`src/ipc.rs` +
`src/ipc_dispatch.rs`）。扩展不存库镜像/密钥/密码/notes；宿主不做任何安全决策，
锁定态、浏览器开关、逐条审批全部在主应用。

**管道**：`\\.\pipe\pandex-app-browser-v1-{logon_sid}`，SDDL 限当前登录 SID、
拒远程客户端、单实例、1MB 帧上限。普通请求 3s 超时；get/save 审批请求 60s。

**披露与写入**：
- `query` 仅解锁态且「Browser filling」开关 On；只收 canonical http(s) origin，
  只回域名匹配的 id/title/username。
- `get`/`save` 进入待审批队列，vault 界面弹 Allow/Deny 确认卡；55s 未决自动拒
  （早于管道/宿主 60s 超时，浏览器看到的是决定而非超时）。锁定、关闭开关、
  浏览器挂断均自动拒；同一时刻只挂一条，后续请求直接拒。
- Allow 的 `get` 只披露 username+password（notes 清零不外发）；Allow 的 `save`
  按域名+用户名更新既有口令或新建条目。Deny 的 `save` 回 `saved{accepted:false}`，
  不落盘。开关 Off 时一切数据请求回 `disabled`（会话可撤销，对齐 P10 授权门控）。

**注册**：HKCU 每用户 manifest（Chrome/Chromium/Edge 用 `allowed_origins`，
Firefox 用 `allowed_extensions`）；扩展 ID 固定——Chrome manifest `key` 钉住
unpacked ID，Firefox `browser_specific_settings.gecko.id`。安装/卸载走
`register-host.ps1`，无需管理员。

**已接受的限制**：origin 由扩展自报，不证明请求来自活动标签页；管道不认证同一
登录会话内的单个进程（与 P10 autofill 信任边界一致）；跨浏览器并发请求在单实例
管道上串行，审批挂起期间另一浏览器的请求会超时回 `host_unavailable`。

## P12 同步信任边界（2026-12-07 立项定稿；2026-12-09 实现验收通过）

设计全文见 [p12-sync.md](p12-sync.md)。同步单位 = 整库加密 blob + 客户端
条目级合并；认证 = 能力式 vault_id + 随机同步令牌；服务端 = 自托管 axum
最小存储 API。服务器按 **honest-but-curious 且可能恶意** 的攻击者建模。

- **服务器可见**：密文 blob、大小、版本号、访问时间、IP、vault_id。
  **永不见**：条目数量/结构/内容、主密码、KEK、VEK、令牌明文（只存
  SHA-256 哈希，常数时间比较；令牌为 256-bit 高熵随机值，无需内存硬化）。
- **篡改 / 重放 / 回滚**：内容 AEAD + 头部 AAD（v2 域分隔
  `pandex-vault-content-v2`）拒绝任何修改；服务端 CAS 版本单调递增 +
  客户端 pin `last_synced_version` 拒绝回滚；远端 VEK 不符（错库/伪造）→
  AEAD 失败，拒绝合并、不覆盖本地。
- **能力令牌**：泄露影响 = 读/写密文（DoS / 回滚尝试），无法解密；
  撤销 = 轮换（旧令牌立即失效，其余设备重新配对）。无服务端账号、
  无密码验证器，服务器不持有可离线暴破的材料。
- **传输**：公网必须 TLS；`http://` 仅限 LAN 手测且 UI 警示。已接受限制：
  明文传输下令牌可被嗅探 → 攻击者获得密文访问（仍不能解密），内容机密性
  不变。
- **本地**：`sync.json` 0600 明文令牌（与库文件同保护级别，令牌只换取
  密文）；锁定态且有库时不发网络请求；唯一例外：已配对但本地无库的设备
  可下载密文恢复（保持锁定，不涉及 VEK）。同步合并只在解锁态、主进程内
  运行，VEK 永不出主进程（autofill 不参与同步，P10 边界不变）。
- **冲突与时钟**：条目级 LWW + tombstone，wall-clock 比较；同秒平局按记录
  字段固定全序确定性裁决（双向收敛，不依赖写入者身份元数据），条目对
  tombstone 同秒删除胜出。设备时钟偏移可能误判新旧——已接受限制，不引入
  HLC。改主密码（2026-12-09 实现）须验证当前密码（wrap AEAD tag 门槛），
  重包裹**同一 VEK** 后经 blob 版本 LWW 传播 WrappedVek；VEK 不变，数据
  不丢，生物识别 wrap 不受影响。已接受限制：改密未推送前远端出现更高版本
  时合并采纳远端 wrap（本地改密被覆盖）——建议改密单设备操作后立即同步。
- **非目标不变**：已被完全控制的设备、侧信道、恶意 OS 内核；服务器 DoS
  不防（可用性不在机密性目标内）。

## 备份与导出/导入（2026-12-14 定稿）

设计与验收证据见 [backup.md](backup.md)。

- **加密备份**：与库文件同保护级别（主密码 + Argon2id +
  XChaCha20-Poly1305）；备份是持久化镜像的逐字节副本，不含 sync 凭据；
  文件离开设备后的保护取决于用户存放位置（UI 提示）。
- **明文导出（CSV/JSON）**：用户显式授权的降级——两步确认、临时文件
  零化删除、不落日志、FLAG_SECURE 覆盖导出界面。
- **导入**：备份文件视为不可信输入——先解析校验，再用**备份自己的**主密码
  隔离解锁，任何失败不触碰当前库。替换须显式确认破坏性，成功后重锁并
  清除 sync 配对（防旧配对串库）；合并要求当前会话已解锁，条目级
  LWW/tombstone（P12 语义），保留 sync 配置并安排一次同步。
- **Android SAF 对话框**：对话框在途临时放宽为有界宽限（idle 300s /
  后台 60s），仅回到前台才恢复默认锁定策略；宿主在打开 SAF 前先把导出
  字节读入进程内存（16MB 上限），写出后零化。
- **密码显示开关（2026-12-14）**：条目编辑屏密码框默认遮蔽，Show/Hide
  显式切换；表单打开/关闭与锁库一律复位为遮蔽，明文不留暴露态。

## QR 配对（2026-12-14 定稿）

设计与验收见 [qr-pairing.md](qr-pairing.md)。

- QR 内容 = 现有三行配对串，能力暴露面与文本显示等同（令牌只换取
  密文）；主窗与扫码窗均 FLAG_SECURE。
- 扫码为纯本地推理（ML Kit bundled 模型），不产生网络请求；CAMERA
  运行时授权、可撤销，拒绝给错误行不崩溃。
- 扫码结果经每进程随机 token 门禁的 URL 通道回传（hex 编码），
  app 侧格式校验后仅填恢复表单，恢复仍走 core `pair_sync`
  （空库门槛 + 结构校验 + 保持锁定）。
- :app 运行时引入 CameraX/ML Kit（androidx），用户 2026-12-14 决策
  解除原零 androidx 约束；:autofill 的 VEK 边界不变。

## 信任边界

主进程持有 VEK；autofill 经 UniFFI（P9）、浏览器扩展经 Native Messaging 命名
管道 IPC（P11）只拿按域名过滤、可撤销的条目快照，按需披露单条凭据（浏览器侧
逐条用户确认）；同步服务器（P12）只拿整库密文 blob 与能力令牌哈希，永不见
明文与密钥；主密钥永不出主进程。

## P5/P6 实现边界

- 解锁走真实 KDF + AEAD（VEK 包裹/解包裹）；P6 起库内容用 VEK 加密并持久化
  （格式见上），首次运行创建库替换了 P5 的内存演示条目与临时夹具密码。
- core 公共 API 为 owned `String` / plain struct（FFI 前置）；core 不含演示密码。
- 存储接口 `VaultStore` 由调用方注入路径；锁定态磁盘只有密文，明文条目仅存内存
  且锁定即清零。

## 后续阶段关闭的待定项

- ~~库文件格式 / 存储~~：已于 P6 定稿（见上）；备份与导出/导入已于
  2026-12-14 定稿（见上）。
- ~~后台 / 超时锁定策略细节~~：已于 P7 定稿（见上）。
- ~~平台硬件密钥（Android Keystore）与生物识别~~：已于 P8 Android 定稿（见上）；
  Windows Hello 已实现（见上），待手测验收。
- ~~同步范围与冲突策略~~：已于 P12 立项定稿（2026-12-07）并于 2026-12-09
  实现验收通过（双 Android 端到端手测全过，证据见 roadmap P12 验收记录与
  [p12-sync.md](p12-sync.md)）。
