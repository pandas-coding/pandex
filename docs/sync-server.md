# Pandex 同步服务器部署（P12 切片③）

`crates/pandex-sync-server`：自托管、零知识的最小不透明 blob 存储。
服务器只见密文 blob、大小、版本号、vault_id 与能力令牌的 SHA-256 哈希；
永不见条目内容/数量、主密码、VEK、令牌明文。设计全文见
[p12-sync.md](p12-sync.md)，信任边界见 [threat-model.md](threat-model.md)
「P12 同步信任边界」。

## 构建与运行

```bash
cargo build --release -p pandex-sync-server
# 默认 127.0.0.1:8080，数据目录 ./pandex-sync-data
./target/release/pandex-sync-server --listen 127.0.0.1:8080 --data-dir /var/lib/pandex-sync
# 或环境变量 PANDEX_SYNC_LISTEN / PANDEX_SYNC_DATA_DIR
```

数据目录建议 0700。每库一个 JSON 文件（version、token_hash、base64 blob），
临时文件 + rename 原子提交；备份 = 复制数据目录。无数据库、无其他依赖。

## API（裸二进制 + ETag/If-Match CAS）

认证一律 `Authorization: Bearer <token>`（token = 64 位小写 hex，客户端
`enable_sync` 生成；服务器存其 SHA-256，常数时间比较）。vault_id = 32 位
小写 hex。错误体 `{"error":"<code>"}`；限流 429（每库突发 30、2 次/秒补充）；
body 上限 16 MiB（413）。日志仅 method/path/status，不含令牌与内容。

| 端点 | 语义 |
| --- | --- |
| `GET /v1/vaults/{id}` | 200 裸 blob + `ETag: "<version>"`；404 未初始化；401 |
| `PUT /v1/vaults/{id}` | body = blob，`If-Match: "<version>"`（0 = 创建并绑定当前令牌哈希）；200 `{"new_version":N}` + ETag；409 `{"current_version":N}`（未知库 + 非 0 → current_version 0）；400 缺/坏 If-Match |
| `POST /v1/vaults/{id}/rotate-token` | body `{"new_token_hash":"<64hex>"}`，旧令牌认证；200 后旧令牌立即失效 |
| `DELETE /v1/vaults/{id}` | 200 删库。**破坏性重置**：重建从版本 1 起，低于客户端 pin 会被判回滚——删库后各设备须重新配对（disable/enable） |

冒烟（curl）：

```bash
VID=$(openssl rand -hex 16); TOKEN=$(openssl rand -hex 32)
curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H 'If-Match: 0' \
  --data-binary @vault.pandex "http://127.0.0.1:8080/v1/vaults/$VID"
curl -sS -D - -o blob.bin -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/v1/vaults/$VID"   # 核对 ETag 与字节一致
```

## LAN 手测（WSL 服务器 + Android 真机，双设备验收用）

服务器跑 WSL、手机与 Windows 宿主机同一 WiFi。WSL2 默认 NAT，手机不能直达
WSL IP，二选一：

**方案 A：宿主机端口转发（默认 NAT 模式）**

1. WSL：`cargo run --release -p pandex-sync-server -- --listen 0.0.0.0:8080 --data-dir ~/pandex-sync-data`
2. WSL：`hostname -I` 取第一个地址（记为 `<WSL_IP>`）。
3. Windows 管理员 PowerShell：
   ```powershell
   netsh interface portproxy add v4tov4 listenport=8080 listenaddress=0.0.0.0 connectport=8080 connectaddress=<WSL_IP>
   New-NetFirewallRule -DisplayName "Pandex Sync 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
   ```
4. 手机端服务器 URL = `http://<宿主机 LAN IP>:8080`。
5. 测毕清理：
   ```powershell
   netsh interface portproxy delete v4tov4 listenport=8080 listenaddress=0.0.0.0
   Remove-NetFirewallRule -DisplayName "Pandex Sync 8080"
   ```
   注意：WSL IP 重启会变，portproxy 需相应更新。

**方案 B：mirrored 网络模式（Windows 11 22H2+）**

`%USERPROFILE%\.wslconfig` 增 `[wsl2]` `networkingMode=mirrored`，
`wsl --shutdown` 后重进；WSL 与宿主机共享 IP，`--listen 0.0.0.0:8080`
直接可达，无需 portproxy（防火墙入站规则仍需要）。

LAN 用 `http://` 是立项已接受限制（客户端 UI 警示「传输未加密」）：
内容仍端到端加密，风险限于令牌可被同网嗅探 → 换取密文访问，不能解密。

## VPS 部署（公网必须 TLS）

二进制 + systemd + 反向代理（Caddy 自动 TLS 示例；nginx 同理）：

```ini
# /etc/systemd/system/pandex-sync.service
[Unit]
Description=Pandex sync server
After=network.target

[Service]
ExecStart=/opt/pandex/pandex-sync-server --listen 127.0.0.1:8080 --data-dir /var/lib/pandex-sync
Restart=on-failure
User=pandex-sync
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/pandex-sync
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```caddyfile
# /etc/caddy/Caddyfile
sync.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

```bash
sudo useradd -r -s /usr/sbin/nologin pandex-sync
sudo install -d -o pandex-sync -m 700 /var/lib/pandex-sync
sudo install -m 755 pandex-sync-server /opt/pandex/pandex-sync-server
sudo systemctl enable --now pandex-sync
```

服务器只绑 127.0.0.1，公网流量一律经 TLS 反代；客户端 URL 用
`https://sync.example.com`。令牌在 TLS 内传输；服务器仍只见密文。

## 安全备注

- 创建（If-Match 0）绑定首个 PUT 的令牌哈希：vault_id 为 128-bit 随机、
  不可猜测，抢注风险已接受（记录于 threat-model）。
- 版本单调由 CAS 保证；客户端另有 pin 防回滚（core 切片②）。
- 崩溃语义：rename 为提交点，重启后要么旧版本要么新版本，无半写状态。
- 限流/令牌桶在内存，重启即重置（自托管低流量场景足够）。
