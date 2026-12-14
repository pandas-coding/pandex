# 备份与导出/导入（立项设计，待用户确认后切片实现）

2026-12-10 立项。关闭 architecture.md「待定事项」最后一项（备份与迁移机制）。
用户已拍板三项决策：**加密 + 明文导出**、**替换 + 合并导入**、
**Android 导出走宿主 SAF 保存**。

## 目标与非目标

目标：

- 离线/灾难恢复：同步服务器不可用、误删、换机无网时，用户可用备份文件恢复库。
- 迁移自由：明文导出（CSV/JSON）让用户能把凭据带去其他密码管理器。
- 备份不扩大攻击面：加密备份 = 现有库文件副本（主密码保护）；明文导出须
  显式风险确认，且不在磁盘留明文残余。

非目标（本期不做）：

- 明文**导入**（从其他管理器迁移进来）——另立项。
- 自动/定时备份、云上传、备份密码独立于主密码。
- 同步凭据（sync.json）备份——凭据不出设备；恢复后重新配对。

## 导出

### 加密备份（默认）

- 内容 = 当前库文件的**逐字节副本**（PANDEX v2：主密码包裹 VEK + 加密内容
  含 tombstone）。经 `VaultStore.load()` 读取，保证是最新已持久化状态。
- 仅在解锁态可导出（列表屏入口）。
- 建议文件名 `pandex-backup-<YYYYMMDD-HHMM>.pandex`（调用方注入时间）。
- 恢复 = 用备份的主密码解锁（见导入）。不含 sync.json。

### 明文导出（CSV / JSON，用户二选一）

- core 序列化当前条目：title / username / password / urls / notes /
  created_at。**不含 tombstone**（已删除条目不复活）。
- CSV 按 RFC 4180（引号转义、CRLF）；JSON 为对象数组，UTF-8。
- UI 两步：格式选择 → **风险警告确认卡**（明文可被任何拿到文件的人读取，
  建议导入目标后删除文件）。
- 落盘路径安全：
  - Android：app 薄壳写临时文件到 cache 目录（创建即 0600），宿主 SAF 拷贝
    到用户选定位置后，app 侧**零化 + 删除**临时文件（无论成败；锁定时同样
    清理）。
  - 桌面：`pick_save_path` 直接写目标，无临时文件。
- 明文缓冲用后零化（沿用 core Zeroize 纪律）；不写日志。

## 导入

入口：列表屏「Import backup」→ NSH `pick_files`（Android SAF
`ACTION_OPEN_DOCUMENT`；桌面打开对话框）。**实现精化**：`pick_files` 直接
回传文件字节（Android 后端同为已实现的 SAF 打开），免导入临时文件，且
headless 测试可经 `app.onPick` 驱动（`pick_open_path`/`pick_paths` 无测试
钩子）。需 nsh.json capabilities 增 `"picker": true`。

1. **解析**：`VaultImage::parse` 接受 v1|v2（与现有读兼容一致）；非法文件
   报错不触碰当前库。
2. **解锁备份**：弹密码卡输入**备份的主密码**，在隔离 Core 实例中解锁
   （不触碰当前会话）；错误密码可重试。
3. **语义二选一**：
   - **替换**（整库恢复）：破坏性确认卡 → 导入镜像字节经 `VaultStore.save`
     原子覆盖 → 会话重置为锁定态（用备份的主密码重新解锁）→
     **清除 sync.json**（配对属于旧库上下文，须重新配对；防跨库串同步）。
   - **合并**：当前库须已解锁；复用 P12 `sync::merge`（LWW + tombstone，
     记录字段全序平局裁决）把备份条目/tombstone 并入当前库，原子落盘，
     冲突按 P12 ConflictNote 模式报告。保留当前 sync 配置。
4. 结果卡：成功/失败 + 合并时的冲突摘要。

## 平台通道

| 操作 | 桌面（Linux/Windows/macOS） | Android |
|---|---|---|
| 导出（加密/明文） | `pick_save_path` + 写字节 | 宿主 SAF（见下） |
| 导入 | `pick_files`（打开对话框，回字节） | NSH `pick_files`（SAF 已实现 ✓，回字节） |

**Android 导出宿主通道**（NSH 0.9.0 无 SaveDialog 实现，源码实测；沿用
生物识别/autofill 的宿主模式）：

- app 写临时文件 → `open_url("pandex://host/export-file?path=<cache路径>&name=<建议文件名>")`。
- MainActivity 拦截 → **立即读入字节到进程私有内存**（SAF 对话框使 app 退
  后台，P7 立即锁会零化删除临时文件，故不能等保存后再读）→
  `ACTION_CREATE_DOCUMENT`（EXTRA_TITLE=建议名）→ 从内存写出到用户选定
  URI → 零化缓冲 → 回 `pandex://app/export-result?ok=1|0&code=<错误码>`。
- app 侧临时文件在结果/锁定/新导出时零化删除（宿主不删）；宿主缓冲用后零化。
- 消息只带路径与文件名，**不带内容**（URL 尺寸无关）。
- 宿主 Kotlin 实现，`pandex://host/` 前缀 + 每进程 launch token 校验沿用。

**文件对话框期间的锁定策略（真机实测后增补）**：SAF 对话框使 app 退后台，
P7 默认宽限 0 会立即锁定并清掉导入/导出流。故对话框在途期间临时改用
**有界 60s 后台宽限**（复用 LockPolicy，不全局放宽）。如果结果先于前台事件
到达，先按原宽限检查这次后台停留，再恢复默认立即锁；前台事件本身不会结束仍
在等待结果的对话框。超过宽限仍会锁定，清理纪律不变。验收目标：在宽限内
完成导入选文件或导出保存后，回到原已解锁的列表屏。

## UI

列表屏新增「Backup & restore」区（与 Autofill/Biometric/Sync 开关并列）：

- Export encrypted backup
- Export plaintext…（格式选择 + 风险确认）
- Import backup（文件选择 → 密码卡 → 替换/合并选择 → 确认 → 结果）

全部走现有 Proton 主题 tokens；导入密码卡与改密表单同风格；
明文导出确认卡用危险色。

## 威胁模型增补（实现时回写 threat-model.md）

- 加密备份与库文件同保护级别（主密码 + Argon2id + XChaCha20-Poly1305）；
  备份文件离开设备后的保护取决于用户存放位置（UI 提示）。
- 明文导出是**用户显式授权的降级**：两步确认、临时文件零化删除、
  不落日志、FLAG_SECURE 覆盖导出界面。
- 导入文件视为不可信输入：先解析校验再解锁，失败不触碰当前库；
  替换的破坏性须显式确认。
- 替换清除 sync 凭据，防止旧配对串库。

## 切片

1. **core API + 测试**：导出字节/明文序列化（CSV/JSON）、导入解析 +
   隔离解锁、替换/合并命令（复用 merge）、零化纪律；纯函数 + MemoryStore
   测试全覆盖。
2. **app UI + 桌面通道 + nsh test**：Backup 区、各确认卡、pick_save_path/
   pick_open_path 接线；headless 测试（含明文导出确认流、替换/合并往返）。
3. **Android 宿主 SAF + 真机验收**：MainActivity export-file 处理、
   临时文件生命周期；BVL-AN16 真机：加密导出→替换恢复→合并、明文导出
   两种格式、临时文件无残余。
4. **收尾**：threat-model/roadmap/architecture 回写，CI 全绿。

## Android 验收记录（2026-12-13）

荣耀 BVL-AN16 真机日志确认保存结果先于 `onResume`。修复前，结果处理提前
恢复零宽限，后台计时器或前台复查会据此立即锁库。新增回归用例先复现失败，
再验证修复后仍会在下一次正常退后台时锁库。

- 加密导出保存后显示 `Backup saved.`，停留在已解锁的密码库。
- 导入选档后显示备份密码卡；取消不执行导入，再按 Home 仍立即锁库。
- 本地：Rust fmt/Clippy/183 项测试、`nsh check`、`nsh test` 57/57，
  Android ARM64 打包、debug/release 构建、app/autofill lint 均通过。
- 本轮未在真机执行合并导入；替换及合并仍有自动化回归覆盖。

## 合并导入真机验收（2026-12-14）

程序化夹具（core 生成，两把不同主密码）：本地库含 Local only 与
Shared entry（旧值）并已启用 sync；备份含同 id 的 Shared entry（较新
`updated_at`）与 Backup only。荣耀 BVL-AN16 真机走完整 UI 流程
（Import backup → SAF 选档 → 备份密码 → Merge into this vault），
随后 `run-as` 拉库逐字段核验：

- 本地独有条目原样保留；备份独有条目成功加入（共 3 条）。
- 冲突条目取较新值（LWW），`updated_at` 为备份侧时间戳。
- 合并后用**本地**主密码仍可解锁（当前 VEK/主密码不变）。
- `sync.json` 合并前后 SHA-256 一致（sync 配置保留）。
- logcat 无崩溃。

同日补齐条目密码 **Show/Hide 显示开关**（Proton 风格，默认遮蔽，
表单开/关与锁库复位），本地全绿（Rust 183 项、nsh test 58/58）并
真机确认显示/隐藏/重开复位正常。

验证纪律沿用：先本地（fmt/clippy -D warnings/test --workspace/nsh test +
构建链 + 真机）再推送 CI；提交/推送每次征得用户同意。