# P12 同步立项细化（本地优先，端到端加密）

状态：**2026-12-07 立项定稿**（四项决策经用户确认）；**切片①②③④ 代码
完成**（格式 v2 + tombstone + merge；同步状态机 + 动作/结果运输接缝；
axum 服务端 + 部署文档；app 接线 + ureq transport + rotate）。
**2026-12-09 双 Android 端到端验收通过**（BVL-AN16 真机 + 宿主机
Pixel_7_Pro_API_34 模拟器，WSL 服务器；双向增改删/离线补传/冲突 LWW/
轮换撤销/改密传播/重启 rearm 全过），改主密码功能同日实现补齐。
证据见 [roadmap.md](roadmap.md) P12 验收记录。
边界来源：[roadmap.md](roadmap.md) P12 小节；威胁模型评审见
[threat-model.md](threat-model.md)「P12 同步信任边界」。

## 决策摘要

| 决策点 | 结论 |
| --- | --- |
| 同步单位 | **整库加密 blob + 客户端条目级合并**（服务器零条目元数据） |
| 账号/认证 | **能力式 vault_id + 随机同步令牌**（服务器零知识，只存令牌哈希） |
| 服务端 | **自托管 axum 最小存储 API**（新 crate `pandex-sync-server`） |
| 双设备手测 | **BVL-AN16 + 第二台 Android（真机/模拟器）** |
| 冲突策略 | 条目级 last-write-wins + tombstone（roadmap 既定起步） |
| 状态归属 | 同步状态（进度/错误/冲突）全部进 `Snapshot`，app 薄壳只渲染 |

## 目标与非目标

**目标**：同一密码库的多设备同步（Android 优先）；本地优先——离线可用，
变更永远先本地落盘，同步是机会性的；服务器只见密文；主密码仍是唯一解密
根源与最终恢复手段。

**非目标（本阶段不做）**：实时推送/长连接；多用户共享；附件同步；
生物识别 wrap 同步（设备本地，P8 边界不变）；两个独立库的合并（配对只允许
空本地库）；历史版本/回滚 UI；tombstone GC（先全量保留，KB 级）；
Windows 专项投入（保持不破坏即可）。

## 数据格式：PANDEX v2

- v1 内容明文 = `Vec<Entry>`；**v2 内容明文 = `{ entries, tombstones }`**
  （serde_json）。头部布局不变，`version = 2`；内容 AAD 域分隔升级为
  `pandex-vault-content-v2`（头部整体绑定为 AAD 的语义不变）。
- `Tombstone { id, deleted_at }`：`id` 为被删条目 id，`deleted_at` unix 秒。
  `delete_entry` 改为写 tombstone（条目本体照旧 zeroize）。
- **迁移**：读 v1 兼容（解锁解析 v1 → tombstones 为空）；首次 persist 写 v2。
  单向升级：旧版 app 读 v2 → `Corrupt`（记录在案，与既有版本语义一致）。
- **LWW 依据**：`Entry.updated_at`（已有）；tombstone 与条目冲突按
  `deleted_at` vs `updated_at` 比时间，新者胜（删后改 → 复活；改后删 → 删除）。
- **时钟与平局**（切片①实现细化）：wall-clock LWW；同秒平局按**记录字段的
  固定全序比较**确定性裁决（title/username/password/urls/notes/created_at
  逐项比较，双向收敛）。不用 device_id：远端 blob 不携带记录级写入者身份，
  信封级 id 会使两设备对同一平局裁决不一致。条目对 tombstone 同秒时
  **删除胜出**。设备间时钟偏移是已接受限制，不引入 HLC；记录于 threat-model。
- 条目 id 已是随机 128-bit hex（core 生成），跨设备无碰撞问题。

## 同步配置与本地持久化

- **`sync.json`**（与库文件同目录，0600，原子写）：
  `{ server_url, vault_id, token, last_synced_version, last_pushed_hash }`。
  由 core 经**第二个注入存储**读写（复用 `VaultStore` 接口，指向 sync.json；
  core 不命名平台路径，沿用 P6 模式）。
- 锁定态可读配置（UI 显示「已配置同步」与上次结果）；**锁定态且有库时
  不发任何网络请求**——同步合并只在解锁态运行（需要 VEK）。唯一例外：
  已配对但本地无库的设备可 Fetch 下载密文恢复（保持锁定，恢复后主密码解锁）。
- token 明文落盘 0600 是已接受限制：它只是能力凭证，换取的仍是密文；
  本地恶意应用拿到也只能取/传密文，AEAD + 版本单调防篡改/回滚（见
  threat-model）。备选「token 用 VEK 包裹入库内」被否：锁定态不可读、
  配对流程复杂化。
- **待推送判定**：当前库镜像哈希 ≠ `last_pushed_hash` 即有待推送变更
  （崩溃安全，不依赖内存 dirty 标志）。
- autofill 进程**不参与同步**（P10 信任边界不变：经 provider 取镜像）；
  其直写的新条目由主进程下次解锁/同步时经最新镜像自然纳入合并。

## core 同步状态机（headless 可测，切片② 已实现）

沿用既有架构模式：**调用方驱动**与**调用方注入时间**（同 P7），core 不含
网络代码、不读系统时钟做决策。

- **运输接缝 = 动作/结果命令环**（对立项稿「SyncTransport trait 注入」的
  实现细化）：VaultStore 式直调成立的前提是本地 I/O 快；网络慢且 core 由
  UI 薄壳单线程持有，trait 直调会阻塞 UI 或迫使 `Mutex<Core>` 重构。改为
  P8 生物识别后台线程同款模式：core 发出 `SyncAction`（`Fetch`/`Push`，
  自带 server_url/vault_id/token/if_match/blob），app 后台线程执行 HTTP 后
  把 `SyncFetchResult`/`SyncPushResult` 喂回 core 推进状态机。全部 plain
  enum，FFI 可描述；mock transport = 直接注入结果，headless 可测。
  rotate-token 动作随切片③/④ 服务端落地时补。
- 状态（plain struct，进 `Snapshot.sync`）：`SyncSnapshot { configured,
  state: Idle | Syncing | Error, phase: Pull | Push, pending, last_synced_at,
  last_error, conflicts }`。冲突明细经 `sync_conflicts()` 披露
  （`ConflictNote { entry_id, kind: EditEdit | EditDelete, winner, at }`），
  UI 只渲染「N 处冲突已按 LWW 自动解决」+ 可选明细。
- 错误 kind：`Network / Auth（令牌失效→提示重新配对）/ Server / Rollback /
  RemoteInvalid（远端结构损坏或 AEAD 失败/VEK 不符→拒绝合并、不覆盖本地）/
  Conflict（CAS 重试耗尽）/ NotFound（已配对但服务器无库且本地为空）/
  Storage（本地写失败）`。Network/Server/Conflict/Storage 自动重试
  （指数退避 30s×2、上限 300s、成功即重置）；其余不自动重试，等用户动作
  （`sync_now()` 手动同步始终放行）。
- **单轮流程**：`sync_tick(now)` 发 Fetch → `sync_fetched(now, result)`：
  NotFound 且本地有库 → Push(if_match=0) 创建；远端版本更高 → 用本地 VEK
  解密远端内容（内容 AEAD 在 VEK 下，与远端 wrap 无关）→ `merge()` →
  合并结果 == 远端内容时**原样采纳远端 blob**（含 wrap，不重加密、无冗余
  push）；否则以远端 WrappedVek persist 合并结果（本地优先）→
  Push(if_match=远端版本)。`sync_pushed`：Ok → 提交版本 + 镜像哈希；
  Conflict → 重新 pull-merge-push，bounded 3 次后转 Error。
- **待推送判定**：当前镜像 SHA-256 ≠ 配置 `last_pushed_hash`（崩溃安全，
  从实际落盘字节计算，不依赖内存标志）。sha2 已在 Cargo.lock（nsh 引入），
  仅 +1 依赖边、无新包。
- **WrappedVek 传播**：远端版本更新时采纳远端 wrap（改主密码只重包裹
  VEK，P5 既定）；VEK 不变，数据永不因改密丢失。本地生物识别 wrap
  不受影响（包裹的是同一 VEK）。
- **回滚防护**：pin `last_synced_version` 单调不减；fetch offer 或 CAS
  current_version 低于 pin → `Rollback`。
- **触发**：手动 `sync_now()` + 解锁后自动（next_sync_at=0）+ 解锁态周期
  60s + pending 即同步。**锁定态且有库不发网络**；唯一例外见上（配对恢复
  fetch）。回合中自动锁定即中止回合，迟到结果忽略，解锁后新回合。
- 门面（P9）：autofill 不同步，不暴露同步命令；`Snapshot.sync` 暂不进
  FFI 快照（VaultSnapshot 字段不变）。

## 服务端：`crates/pandex-sync-server`（axum，切片③ 已实现）

最小不透明 blob 存储，无数据库。**存储实现细化**：每库单个 JSON 文件
（version、token_hash、base64 blob），一次 temp + rename 原子提交（避免
blob/元数据双文件的崩溃中间态）；全局 async mutex 串行化读-改-写
（自托管低流量足够）。**线协议细化**：立项稿 JSON `{version, blob}` 改为
HTTP 原生 CAS——裸二进制 body + `ETag`/`If-Match` 版本头（零编码开销、
无 base64 依赖上线；base64 仅用于静态存储）。

| 端点 | 语义 |
| --- | --- |
| `GET /v1/vaults/{id}` | bearer 认证；200 裸 blob + `ETag: "<version>"`；404 未初始化 |
| `PUT /v1/vaults/{id}` | body = blob，`If-Match: "<version>"`（0 = 创建并绑定当前令牌哈希）；200 `{"new_version":N}` + ETag；409 `{"current_version":N}`（未知库 + 非 0 → 0）；413 超限；400 缺/坏 If-Match |
| `POST /v1/vaults/{id}/rotate-token` | 旧令牌认证，body `{"new_token_hash":"<64hex>"}`；轮换后旧令牌立即失效 |
| `DELETE /v1/vaults/{id}` | 认证后删库。**破坏性重置**：重建从版本 1 起、低于客户端 pin 会被判回滚，删库后各设备须重新配对 |

- **认证**：`Authorization: Bearer <token>`；token 为 256-bit 随机高熵值
  （64 位小写 hex），服务器存 **SHA-256(token)**（高熵无需内存硬化），
  常数时间比较；错误响应统一 401 无 oracle。`vault_id` = 128-bit 随机 hex
  （32 位），资源标识（不可猜测，非秘密）；创建绑定首个 PUT 的令牌哈希，
  抢注风险已接受（threat-model）。
- **限制**：blob ≤ 16 MiB（防御性上限，密码库实际 KB 级）；每库令牌桶
  限流（突发 30、2 次/秒补充，429；内存态重启重置）；日志最小化
  （method/path/status，不记内容与令牌）。
- **版本单调**：CAS 保证 version 只增不减，配合客户端 pin 防回滚。
- **部署**：单二进制 + 数据目录（0700）；**部署文档已落地
  [sync-server.md](sync-server.md)**——WSL LAN（portproxy / mirrored 两方案）
  + VPS systemd + Caddy TLS + curl 冒烟。公网必须 HTTPS；客户端允许
  `http://`（LAN 手测）但 UI 警示「传输未加密」——内容仍端到端加密，
  风险限于令牌可被嗅探（见 threat-model）。
- HTTP 客户端（切片④ 已实现，`src/sync_transport.rs`）：**ureq 3.5.2**
  （已在锁内，nsh 引入）+ rustls/ring，阻塞式 + 后台线程 + mpsc（P8 同款，
  core/app 不引入异步运行时）；`http_status_as_error(false)` 保 409 body
  可读；Android arm64 交叉编译已验证（nsh package 链）。core 侧
  rotate-token 动作/结果与同步设置 UI 亦已落地（切片④）。

## 配对 / 撤销 / 改密流程

- **首设备启用**（已有库）：设置 → 启用同步 → core 生成 vault_id + token →
  `PUT`（If-Match: 0）上传当前 blob → 写 sync.json。UI 提供可复制的
  配对串（URL + vault_id + token；QR 码已于 2026-12-14 实现，
  见 [qr-pairing.md](qr-pairing.md)）。
- **第二设备恢复**（空本地库）：输入 URL + vault_id + token → `GET` blob →
  `Core::restore_from_sync(bytes)`（结构校验 + 原子落盘，保持锁定）→
  主密码解锁 → 写 sync.json。本地已有库时拒绝恢复（`VaultExists`）；
  已有库的设备走「启用同步」上传路径。
- **撤销/设备丢失**：轮换令牌（其余设备 Auth 失败 → 提示重新配对）；
  或 DELETE 删库。无服务端账号体系，撤销即能力失效。
- **改主密码**（2026-12-09 实现）：`Core::change_master_password(current,
  new)`——验证当前密码（wrap AEAD tag 门槛）→ 新 salt/nonce/KEK 重包裹
  **同一 VEK** → persist（v2）。生物识别 wrap 不受影响（包裹同一 VEK）；
  镜像哈希变化 → pending → 下次同步直推（version == pin 分支，不走采纳，
  新 wrap 不会被远端旧 blob 冲掉）；其他设备拉取新版本时原样采纳新 wrap。
  UI：库页「Change master password」折叠表单（当前/新/确认 + 校验），
  锁定即清空。**已知限制**（blob 级 LWW 既定语义）：改密后未推送前若远端
  出现更高版本，合并采纳远端 wrap → 本地改密被覆盖；故建议改密单设备
  操作后立即同步。并发改密以 blob 版本 LWW（输家旧密码失效，须用赢家
  新密码）；VEK 不变、数据不丢。

## 切片划分（每片独立可回归）

1. **格式 v2 + tombstone + 合并纯逻辑**（core）：Tombstone 模型、v1→v2
   迁移、delete 写 tombstone、`merge()` LWW + 冲突报告。测试：双端编辑、
   删/改冲突、同秒平局、tombstone 复活边界、v1 兼容读。
2. **同步状态机 + SyncTransport 注入**（core）：SyncState/Snapshot.sync、
   sync_tick、pull-merge-push-CAS-重试、回滚防护、远端 VEK 不符拒绝、
   WrappedVek 采纳。mock transport 测试：离线/冲突/重试/回滚/Auth 失败。
3. **服务端 crate + 部署文档**：axum API + 令牌认证 + CAS + 限制；
   集成测试（真实 HTTP 回环）；部署文档 LAN + VPS/TLS 可复现。
4. **app 接线 + 双 Android 手测**：同步设置 UI（启用/配对/轮换/状态行/
   冲突展示）、HTTP transport、恢复流程；BVL-AN16 + 第二台 Android
   端到端验收。

## 验收（对齐 roadmap）

1. core 同步状态机测试（离线/冲突/重试 + 回滚/篡改/迁移）全绿；
   `cargo fmt/clippy -D warnings/test --workspace` + `nsh test`。
2. 双设备端到端手测：双向增/改/删、离线变更补传、并发冲突 LWW 展示、
   令牌轮换撤销、改主密码传播、重启后生物识别与同步互不干扰。
3. 服务端部署文档（LAN + VPS/TLS）可复现。
4. 构建链回归：Android 本地 + 真机、Windows CI（保持不破坏）。

## 风险与待验证项

- **第二台 Android 可用性**：手测前确认真机或模拟器（模拟器可落 Windows
  宿主机，adb 经网络接 WSL，沿用现有调试链路）。
- **WSL LAN 组网**：服务器跑 WSL 时真机访问路径（Windows 宿主机端口转发
  netsh portproxy / WSL mirrored networking）需手测前验证。
- **HTTP 客户端依赖**：ureq + rustls 的 Android 交叉编译与 Cargo.lock
  影响实现期验证（约束见上）。
- **时钟偏移 LWW 误判**：已接受限制（同秒 device_id 平局裁决兜底）。
- **全量上传带宽**：密码库 KB 级，非问题；16 MiB 上限防御异常膨胀。
