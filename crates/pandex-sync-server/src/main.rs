//! Binary entry: `--listen <addr>` / `--data-dir <path>` (or the
//! `PANDEX_SYNC_LISTEN` / `PANDEX_SYNC_DATA_DIR` environment variables).
//! Defaults: 127.0.0.1:8080, ./pandex-sync-data. See docs/sync-server.md
//! for LAN / VPS deployment (public exposure requires a TLS reverse proxy).

use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let mut listen =
        std::env::var("PANDEX_SYNC_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let mut data_dir =
        std::env::var("PANDEX_SYNC_DATA_DIR").unwrap_or_else(|_| "pandex-sync-data".to_owned());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if i + 1 >= args.len() {
            eprintln!("missing value for {flag}");
            std::process::exit(2);
        }
        match flag {
            "--listen" => listen = args[i + 1].clone(),
            "--data-dir" => data_dir = args[i + 1].clone(),
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 2;
    }

    let dir = PathBuf::from(&data_dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create data dir {data_dir}: {e}");
        std::process::exit(1);
    }
    let app = pandex_sync_server::router(dir);
    let listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("cannot bind {listen}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("pandex-sync-server listening on {listen} (data dir: {data_dir})");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("serve error: {e}");
        std::process::exit(1);
    }
}
