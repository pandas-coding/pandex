use std::io;
use std::thread;
use std::time::Duration;

use pandex_native_protocol::windows::{self, Endpoint, IO_TIMEOUT};
use pandex_native_protocol::{
    APPROVAL_TIMEOUT, ErrorCode, Request, Response, encode_response, parse_request,
};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

pub(crate) struct Command {
    pub request: Request,
    pub reply: oneshot::Sender<Response>,
}

/// A `get`/`save` request parked until the user decides in the app UI.
/// `deadline_secs` is the caller-injected unix time of the auto-deny.
pub(crate) struct Pending {
    pub request: Request,
    pub reply: oneshot::Sender<Response>,
    pub deadline_secs: u64,
}

pub(crate) fn start() -> io::Result<mpsc::Receiver<Command>> {
    let endpoint = Endpoint::current_logon()?;
    let (sender, receiver) = mpsc::channel(1);
    thread::Builder::new()
        .name("pandex-browser-ipc".into())
        .spawn(move || {
            if let Err(error) = serve(endpoint, sender) {
                eprintln!("Pandex browser IPC stopped: {error}");
            }
        })?;
    Ok(receiver)
}

fn serve(endpoint: Endpoint, sender: mpsc::Sender<Command>) -> io::Result<()> {
    windows::runtime()?.block_on(async {
        let mut pipe = endpoint.listen()?;
        while !sender.is_closed() {
            match timeout(Duration::from_secs(1), pipe.connect()).await {
                Err(_) => continue,
                Ok(result) => result?,
            }
            let exchange = async {
                let payload = zeroize::Zeroizing::new(
                    timeout(IO_TIMEOUT, windows::read(&mut pipe))
                        .await
                        .map_err(io::Error::other)??,
                );
                let response = match parse_request(&payload) {
                    Ok(request) => {
                        // get/save park in the app's approval UI; the user
                        // gets APPROVAL_TIMEOUT to decide (auto-deny earlier).
                        let wait = match &request {
                            Request::Get { .. } | Request::Save { .. } => APPROVAL_TIMEOUT,
                            _ => IO_TIMEOUT,
                        };
                        let (reply, result) = oneshot::channel();
                        let _ = sender.try_send(Command { request, reply });
                        match timeout(wait, result).await {
                            Ok(Ok(response)) => response,
                            _ => Response::Error {
                                code: ErrorCode::HostUnavailable,
                            },
                        }
                    }
                    Err(code) => Response::Error { code },
                };
                let response = encode_response(&response).map_err(io::Error::other)?;
                windows::write(&mut pipe, &response).await?;
                // DisconnectNamedPipe discards unread bytes. Wait for client close.
                let mut extra = [0];
                pipe.read(&mut extra).await.map(|_| ())
            };
            let _ = timeout(APPROVAL_TIMEOUT + IO_TIMEOUT, exchange).await;
            pipe.disconnect()?;
        }
        Ok(())
    })
}
