//! P12 sync transport (slice ④): executes the core's [`SyncAction`]s over
//! HTTP on a background thread (ureq + rustls, blocking — the P8 biometric
//! thread pattern), feeding results back through a channel the thin shell
//! polls. The core stays network-free and single-threaded; this module is
//! the only place that touches the network.
//!
//! TLS: ureq's rustls platform verifier (nsh itself already cross-compiles
//! ureq/rustls/ring for Android, so the toolchain path is proven). Plain
//! `http://` is allowed for LAN manual testing — the UI warns; the content
//! stays end-to-end encrypted either way.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use pandex_core::{SyncAction, SyncErrorKind, SyncFetchResult, SyncPushResult, SyncRotateResult};

/// A completed transport action, fed back to the core by the thin shell.
pub enum SyncOutcome {
    Fetched(SyncFetchResult),
    Pushed(SyncPushResult),
    Rotated(SyncRotateResult),
}

/// The handle to the background HTTP worker.
pub struct Transport {
    actions: Sender<SyncAction>,
    pub outcomes: Receiver<SyncOutcome>,
}

impl Transport {
    pub fn start() -> Self {
        let (action_tx, action_rx) = channel();
        let (outcome_tx, outcome_rx) = channel();
        thread::spawn(move || worker(action_rx, outcome_tx));
        Self {
            actions: action_tx,
            outcomes: outcome_rx,
        }
    }

    pub fn send(&self, action: SyncAction) {
        let _ = self.actions.send(action);
    }
}

fn worker(actions: Receiver<SyncAction>, outcomes: Sender<SyncOutcome>) {
    // Non-2xx statuses come back as responses (not errors) so the 409 body
    // ({"current_version":N}) stays readable for the CAS retry loop.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build()
        .into();
    while let Ok(action) = actions.recv() {
        let outcome = match action {
            SyncAction::Fetch {
                server_url,
                vault_id,
                token,
            } => SyncOutcome::Fetched(fetch(&agent, &server_url, &vault_id, &token)),
            SyncAction::Push {
                server_url,
                vault_id,
                token,
                if_match,
                blob,
            } => SyncOutcome::Pushed(push(
                &agent,
                &server_url,
                &vault_id,
                &token,
                if_match,
                &blob,
            )),
            SyncAction::RotateToken {
                server_url,
                vault_id,
                token,
                new_token_hash,
            } => SyncOutcome::Rotated(rotate(
                &agent,
                &server_url,
                &vault_id,
                &token,
                &new_token_hash,
            )),
        };
        if outcomes.send(outcome).is_err() {
            break; // the UI side is gone
        }
    }
}

fn endpoint(server_url: &str, vault_id: &str) -> String {
    format!(
        "{}/v1/vaults/{}",
        server_url.trim_end_matches('/'),
        vault_id
    )
}

fn auth(token: &str) -> String {
    format!("Bearer {token}")
}

fn parse_etag(value: &str) -> Option<u64> {
    value.trim().trim_matches('"').parse().ok()
}

fn json_u64(body: Vec<u8>, key: &str) -> Option<u64> {
    serde_json::from_slice::<serde_json::Value>(&body)
        .ok()?
        .get(key)?
        .as_u64()
}

fn status_kind(code: u16) -> SyncErrorKind {
    match code {
        401 | 403 => SyncErrorKind::Auth,
        _ => SyncErrorKind::Server,
    }
}

fn fetch(agent: &ureq::Agent, url: &str, id: &str, token: &str) -> SyncFetchResult {
    match agent
        .get(endpoint(url, id))
        .header("Authorization", auth(token))
        .call()
    {
        Ok(resp) => match resp.status().as_u16() {
            200 => {
                let version = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_etag);
                match (version, resp.into_body().read_to_vec()) {
                    (Some(version), Ok(blob)) => SyncFetchResult::Ok { version, blob },
                    _ => SyncFetchResult::Err(SyncErrorKind::Server),
                }
            }
            404 => SyncFetchResult::NotFound,
            code => SyncFetchResult::Err(status_kind(code)),
        },
        Err(_) => SyncFetchResult::Err(SyncErrorKind::Network),
    }
}

fn push(
    agent: &ureq::Agent,
    url: &str,
    id: &str,
    token: &str,
    if_match: u64,
    blob: &[u8],
) -> SyncPushResult {
    let result = agent
        .put(endpoint(url, id))
        .header("Authorization", auth(token))
        .header("If-Match", format!("\"{if_match}\""))
        .header("Content-Type", "application/octet-stream")
        .send(blob);
    match result {
        Ok(resp) => match resp.status().as_u16() {
            200 => match resp
                .into_body()
                .read_to_vec()
                .ok()
                .and_then(|b| json_u64(b, "new_version"))
            {
                Some(new_version) => SyncPushResult::Ok { new_version },
                None => SyncPushResult::Err(SyncErrorKind::Server),
            },
            409 => match resp
                .into_body()
                .read_to_vec()
                .ok()
                .and_then(|b| json_u64(b, "current_version"))
            {
                Some(current_version) => SyncPushResult::Conflict { current_version },
                None => SyncPushResult::Err(SyncErrorKind::Server),
            },
            code => SyncPushResult::Err(status_kind(code)),
        },
        Err(_) => SyncPushResult::Err(SyncErrorKind::Network),
    }
}

fn rotate(
    agent: &ureq::Agent,
    url: &str,
    id: &str,
    token: &str,
    new_token_hash: &str,
) -> SyncRotateResult {
    let body = serde_json::json!({ "new_token_hash": new_token_hash }).to_string();
    let result = agent
        .post(format!("{}/rotate-token", endpoint(url, id)))
        .header("Authorization", auth(token))
        .header("Content-Type", "application/json")
        .send(body.as_bytes());
    match result {
        Ok(resp) => match resp.status().as_u16() {
            200 => SyncRotateResult::Ok,
            code => SyncRotateResult::Err(status_kind(code)),
        },
        Err(_) => SyncRotateResult::Err(SyncErrorKind::Network),
    }
}
