//! Pandex sync server (P12 slice ③): minimal self-hosted opaque-blob storage.
//!
//! The server is zero-knowledge: it only ever sees the encrypted vault blob,
//! its size, a version counter, the vault id and the SHA-256 hash of the
//! capability token. Wire protocol (refines the kickoff JSON sketch to the
//! HTTP-native CAS pattern): raw binary bodies, `ETag`/`If-Match` versions.
//!
//! - `GET /v1/vaults/{id}` → 200 raw blob + `ETag: "<version>"`; 404 unknown.
//! - `PUT /v1/vaults/{id}` body = blob, `If-Match: "<version>"` (0 = create,
//!   which binds the bearer token's hash) → 200 `{"new_version":N}`;
//!   409 `{"current_version":N}`; 413 over the size cap.
//! - `POST /v1/vaults/{id}/rotate-token` `{"new_token_hash":"<64hex>"}`
//!   (old-token auth) → 200; the old token is invalid immediately.
//! - `DELETE /v1/vaults/{id}` → 200; destructive reset (clients must re-pair:
//!   a re-created vault starts at version 1, below any client pin).
//!
//! Storage: one JSON file per vault (`version`, `token_hash`, base64 blob),
//! atomic temp + rename — the rename is the commit point, so a crash never
//! leaves a half-written vault. A global async mutex serializes the
//! read-modify-write cycles (self-hosted, low traffic). Per-vault token
//! bucket rate limiting; 16 MiB body cap; logs carry method/path/status
//! only — never tokens or content.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

/// Maximum accepted blob size (defensive; real vaults are KB-scale).
pub const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
/// Per-vault rate limit: burst 30, refill 2/s (120/min sustained).
const BUCKET_CAPACITY: f64 = 30.0;
const BUCKET_REFILL_PER_SEC: f64 = 2.0;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

struct ServerState {
    data_dir: PathBuf,
    gate: Mutex<()>,
    buckets: Mutex<HashMap<String, Bucket>>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// The persisted per-vault record. The blob is base64 at rest so the whole
/// record commits with a single atomic rename.
#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u64,
    token_hash: String,
    blob_b64: String,
}

/// Build the router. `data_dir` is created on first write.
pub fn router(data_dir: PathBuf) -> Router {
    let state = Arc::new(ServerState {
        data_dir,
        gate: Mutex::new(()),
        buckets: Mutex::new(HashMap::new()),
    });
    Router::new()
        .route(
            "/v1/vaults/{id}",
            get(get_vault).put(put_vault).delete(delete_vault),
        )
        .route("/v1/vaults/{id}/rotate-token", post(rotate_token))
        .layer(middleware::from_fn(log_request))
        .layer(DefaultBodyLimit::max(MAX_BLOB_BYTES))
        .with_state(state)
}

async fn log_request(req: axum::extract::Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let res = next.run(req).await;
    eprintln!("{} {} {}", method, path, res.status().as_u16());
    res
}

// ---- validation & crypto helpers ----

fn valid_vault_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Capability tokens and their SHA-256 hashes are both 64 lowercase hex chars.
fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality for fixed-length digests (no timing oracle).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

fn parse_if_match(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(header::IF_MATCH)?.to_str().ok()?;
    value.trim().trim_matches('"').parse().ok()
}

fn etag(version: u64) -> String {
    format!("\"{version}\"")
}

fn err(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn conflict(current_version: u64) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({ "current_version": current_version })),
    )
        .into_response()
}

// ---- storage (atomic single-file commit) ----

fn vault_path(dir: &FsPath, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn load_vault(dir: &FsPath, id: &str) -> Option<VaultFile> {
    let bytes = std::fs::read(vault_path(dir, id)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_vault(dir: &FsPath, id: &str, file: &VaultFile) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = vault_path(dir, id);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec(file).map_err(std::io::Error::other)?;
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

// ---- rate limiting ----

async fn allow(state: &ServerState, id: &str) -> bool {
    let mut buckets = state.buckets.lock().await;
    let now = Instant::now();
    let bucket = buckets.entry(id.to_owned()).or_insert(Bucket {
        tokens: BUCKET_CAPACITY,
        last: now,
    });
    bucket.tokens = (bucket.tokens
        + now.duration_since(bucket.last).as_secs_f64() * BUCKET_REFILL_PER_SEC)
        .min(BUCKET_CAPACITY);
    bucket.last = now;
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

/// Shared precondition: valid id, rate budget, well-formed bearer token.
/// The error response is boxed (clippy::result_large_err).
async fn precheck(
    state: &ServerState,
    id: &str,
    headers: &HeaderMap,
) -> Result<String, Box<Response>> {
    if !valid_vault_id(id) {
        return Err(Box::new(err(StatusCode::BAD_REQUEST, "bad_request")));
    }
    if !allow(state, id).await {
        return Err(Box::new(err(StatusCode::TOO_MANY_REQUESTS, "rate_limited")));
    }
    match bearer(headers) {
        Some(token) if valid_hex64(token) => Ok(token.to_owned()),
        _ => Err(Box::new(err(StatusCode::UNAUTHORIZED, "unauthorized"))),
    }
}

fn authorized(file: &VaultFile, token: &str) -> bool {
    ct_eq(
        file.token_hash.as_bytes(),
        sha256_hex(token.as_bytes()).as_bytes(),
    )
}

// ---- handlers ----

async fn get_vault(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = match precheck(&state, &id, &headers).await {
        Ok(token) => token,
        Err(res) => return *res,
    };
    let _gate = state.gate.lock().await;
    let file = match load_vault(&state.data_dir, &id) {
        Some(file) => file,
        None => return err(StatusCode::NOT_FOUND, "not_found"),
    };
    if !authorized(&file, &token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let blob = match B64.decode(&file.blob_b64) {
        Ok(blob) => blob,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    (
        StatusCode::OK,
        [
            (header::ETAG, etag(file.version)),
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
        ],
        blob,
    )
        .into_response()
}

async fn put_vault(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token = match precheck(&state, &id, &headers).await {
        Ok(token) => token,
        Err(res) => return *res,
    };
    let if_match = match parse_if_match(&headers) {
        Some(v) => v,
        None => return err(StatusCode::BAD_REQUEST, "bad_request"),
    };
    if body.len() > MAX_BLOB_BYTES {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    }
    let _gate = state.gate.lock().await;
    let hash = sha256_hex(token.as_bytes());
    let new_version = match load_vault(&state.data_dir, &id) {
        None => {
            // Create binds the bearer token's hash as the vault capability.
            if if_match != 0 {
                return conflict(0);
            }
            1
        }
        Some(file) => {
            if !authorized(&file, &token) {
                return err(StatusCode::UNAUTHORIZED, "unauthorized");
            }
            if if_match != file.version {
                return conflict(file.version);
            }
            file.version + 1
        }
    };
    let file = VaultFile {
        version: new_version,
        token_hash: hash,
        blob_b64: B64.encode(&body),
    };
    if save_vault(&state.data_dir, &id, &file).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    }
    (
        StatusCode::OK,
        [(header::ETAG, etag(new_version))],
        Json(json!({ "new_version": new_version })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RotateBody {
    new_token_hash: String,
}

async fn rotate_token(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token = match precheck(&state, &id, &headers).await {
        Ok(token) => token,
        Err(res) => return *res,
    };
    let req: RotateBody = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => return err(StatusCode::BAD_REQUEST, "bad_request"),
    };
    if !valid_hex64(&req.new_token_hash) {
        return err(StatusCode::BAD_REQUEST, "bad_request");
    }
    let _gate = state.gate.lock().await;
    let mut file = match load_vault(&state.data_dir, &id) {
        Some(file) => file,
        None => return err(StatusCode::NOT_FOUND, "not_found"),
    };
    if !authorized(&file, &token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    file.token_hash = req.new_token_hash;
    if save_vault(&state.data_dir, &id, &file).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

async fn delete_vault(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = match precheck(&state, &id, &headers).await {
        Ok(token) => token,
        Err(res) => return *res,
    };
    let _gate = state.gate.lock().await;
    let file = match load_vault(&state.data_dir, &id) {
        Some(file) => file,
        None => return err(StatusCode::NOT_FOUND, "not_found"),
    };
    if !authorized(&file, &token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if std::fs::remove_file(vault_path(&state.data_dir, &id)).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn temp_dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pandex-sync-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn spawn(dir: PathBuf) -> String {
        let app = router(dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    /// Minimal HTTP/1.1 client: Connection: close, read to EOF. Write errors
    /// are tolerated (the server may reject an oversized body mid-upload).
    async fn http(
        addr: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let _ = stream.write_all(req.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator");
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let body = raw[split + 4..].to_vec();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut parsed = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                parsed.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, parsed, body)
    }

    fn auth(token: &str) -> String {
        format!("Bearer {token}")
    }

    async fn create(addr: &str, id: &str, token: &str, blob: &[u8]) {
        let (status, headers, _) = http(
            addr,
            "PUT",
            &format!("/v1/vaults/{id}"),
            &[("authorization", &auth(token)), ("if-match", "0")],
            blob,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers.get("etag").unwrap(), "\"1\"");
    }

    #[tokio::test]
    async fn create_get_roundtrip() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        let blob = b"PANDEX-encrypted-blob-bytes";
        create(&addr, ID, TOKEN, blob).await;

        let (status, headers, body) = http(
            &addr,
            "GET",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers.get("etag").unwrap(), "\"1\"");
        assert_eq!(body, blob);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn cas_conflict_and_monotonic_versions() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        create(&addr, ID, TOKEN, b"v1").await;

        // Stale precondition → 409 with the current version.
        let (status, _, body) = http(
            &addr,
            "PUT",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN)), ("if-match", "\"5\"")],
            b"v2",
        )
        .await;
        assert_eq!(status, 409);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["current_version"],
            1
        );

        // Correct precondition bumps monotonically.
        for (if_match, new_version) in [("1", 2u64), ("2", 3)] {
            let (status, headers, body) = http(
                &addr,
                "PUT",
                &format!("/v1/vaults/{ID}"),
                &[("authorization", &auth(TOKEN)), ("if-match", if_match)],
                b"next",
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(headers.get("etag").unwrap(), &etag(new_version));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["new_version"],
                new_version
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unauthorized_paths() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        create(&addr, ID, TOKEN, b"v1").await;
        let path = format!("/v1/vaults/{ID}");

        // Wrong token, missing header, malformed token: all 401, no oracle.
        for headers in [
            vec![("authorization", auth(TOKEN2).as_str()), ("if-match", "1")],
            vec![("if-match", "1")],
            vec![("authorization", "Bearer zz"), ("if-match", "1")],
        ] {
            let (status, _, _) = http(&addr, "PUT", &path, &headers, b"x").await;
            assert_eq!(status, 401);
        }
        let (status, _, _) = http(
            &addr,
            "GET",
            &path,
            &[("authorization", &auth(TOKEN2))],
            b"",
        )
        .await;
        assert_eq!(status, 401);
        let (status, _, _) = http(
            &addr,
            "DELETE",
            &path,
            &[("authorization", &auth(TOKEN2))],
            b"",
        )
        .await;
        assert_eq!(status, 401);
        // The vault is untouched.
        let (status, _, body) =
            http(&addr, "GET", &path, &[("authorization", &auth(TOKEN))], b"").await;
        assert_eq!(status, 200);
        assert_eq!(body, b"v1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn not_found_and_create_precondition() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        let path = format!("/v1/vaults/{ID}");
        let (status, _, _) =
            http(&addr, "GET", &path, &[("authorization", &auth(TOKEN))], b"").await;
        assert_eq!(status, 404);
        let (status, _, _) = http(
            &addr,
            "DELETE",
            &path,
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 404);
        // Unknown vault + nonzero precondition → 409 current_version 0.
        let (status, _, body) = http(
            &addr,
            "PUT",
            &path,
            &[("authorization", &auth(TOKEN)), ("if-match", "3")],
            b"x",
        )
        .await;
        assert_eq!(status, 409);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["current_version"],
            0
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn rotate_token_flow() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        create(&addr, ID, TOKEN, b"v1").await;
        let new_hash = sha256_hex(TOKEN2.as_bytes());
        let (status, _, _) = http(
            &addr,
            "POST",
            &format!("/v1/vaults/{ID}/rotate-token"),
            &[("authorization", &auth(TOKEN))],
            json!({ "new_token_hash": new_hash }).to_string().as_bytes(),
        )
        .await;
        assert_eq!(status, 200);

        // Old token dead immediately; new token works.
        let (status, _, _) = http(
            &addr,
            "GET",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 401);
        let (status, _, body) = http(
            &addr,
            "GET",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN2))],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, b"v1");
        // Malformed hash rejected.
        let (status, _, _) = http(
            &addr,
            "POST",
            &format!("/v1/vaults/{ID}/rotate-token"),
            &[("authorization", &auth(TOKEN2))],
            br#"{"new_token_hash":"nope"}"#,
        )
        .await;
        assert_eq!(status, 400);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn delete_and_recreate() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        create(&addr, ID, TOKEN, b"v1").await;
        let (status, _, _) = http(
            &addr,
            "DELETE",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let (status, _, _) = http(
            &addr,
            "GET",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 404);
        // Re-create starts at version 1 (clients must re-pair: their pin
        // would reject this as a rollback — documented destructive reset).
        create(&addr, ID, TOKEN2, b"fresh").await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn oversized_body_is_rejected() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        let big = vec![0u8; MAX_BLOB_BYTES + 1];
        let (status, _, _) = http(
            &addr,
            "PUT",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN)), ("if-match", "0")],
            &big,
        )
        .await;
        assert_eq!(status, 413);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn bad_id_and_bad_if_match() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        let (status, _, _) = http(
            &addr,
            "GET",
            "/v1/vaults/NOT-HEX",
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = http(
            &addr,
            "PUT",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"x",
        )
        .await;
        assert_eq!(status, 400); // missing If-Match
        let (status, _, _) = http(
            &addr,
            "PUT",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN)), ("if-match", "abc")],
            b"x",
        )
        .await;
        assert_eq!(status, 400);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn rate_limit_kicks_in() {
        let dir = temp_dir();
        let addr = spawn(dir.clone()).await;
        create(&addr, ID, TOKEN, b"v1").await;
        let mut limited = 0;
        for _ in 0..40 {
            let (status, _, _) = http(
                &addr,
                "GET",
                &format!("/v1/vaults/{ID}"),
                &[("authorization", &auth(TOKEN))],
                b"",
            )
            .await;
            if status == 429 {
                limited += 1;
            }
        }
        assert!(limited >= 1, "burst of 40 must exceed the 30-token bucket");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn persistence_across_restart() {
        let dir = temp_dir();
        let addr1 = spawn(dir.clone()).await;
        create(&addr1, ID, TOKEN, b"durable").await;
        // A fresh router over the same data dir (simulates a restart).
        let addr2 = spawn(dir.clone()).await;
        let (status, headers, body) = http(
            &addr2,
            "GET",
            &format!("/v1/vaults/{ID}"),
            &[("authorization", &auth(TOKEN))],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers.get("etag").unwrap(), "\"1\"");
        assert_eq!(body, b"durable");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ct_eq_and_validation() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(valid_vault_id(ID));
        assert!(!valid_vault_id("ABC"));
        assert!(!valid_vault_id(&"g".repeat(32)));
        assert!(valid_hex64(TOKEN));
        assert!(!valid_hex64(&"a".repeat(63)));
        assert!(!valid_hex64(&"A".repeat(64)));
    }

    #[test]
    fn if_match_accepts_quoted_and_bare() {
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, "\"7\"".parse().unwrap());
        assert_eq!(parse_if_match(&headers), Some(7));
        headers.insert(header::IF_MATCH, "0".parse().unwrap());
        assert_eq!(parse_if_match(&headers), Some(0));
        headers.insert(header::IF_MATCH, "x".parse().unwrap());
        assert_eq!(parse_if_match(&headers), None);
        assert_eq!(parse_if_match(&HeaderMap::new()), None);
    }
}
