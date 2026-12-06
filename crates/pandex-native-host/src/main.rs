#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use pandex_native_protocol::windows::{Endpoint, IO_TIMEOUT, runtime};
    use pandex_native_protocol::{
        APPROVAL_TIMEOUT, ErrorCode, Request, Response, encode_response, parse_request, read_frame,
        write_frame,
    };
    use zeroize::Zeroizing;

    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let endpoint = Endpoint::current_logon();
    let runtime = runtime()?;
    while let Some(payload) = read_frame(&mut input)? {
        let payload = Zeroizing::new(payload);
        // The host is a dumb relay: every security decision (lock state, the
        // browser-access gate, per-request user approval) lives in the app.
        let response = (|| -> Result<Response, ErrorCode> {
            let request = parse_request(&payload)?;
            let endpoint = endpoint.as_ref().map_err(|_| ErrorCode::HostUnavailable)?;
            let wait = match &request {
                Request::Get { .. } | Request::Save { .. } => APPROVAL_TIMEOUT,
                _ => IO_TIMEOUT,
            };
            let request = Zeroizing::new(
                serde_json::to_vec(&request).map_err(|_| ErrorCode::InvalidRequest)?,
            );
            let reply = Zeroizing::new(
                runtime
                    .block_on(endpoint.exchange(&request, wait))
                    .map_err(|_| ErrorCode::HostUnavailable)?,
            );
            serde_json::from_slice(&reply).map_err(|_| ErrorCode::HostUnavailable)
        })()
        .unwrap_or_else(|code| Response::Error { code });
        write_frame(&mut output, &encode_response(&response)?)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("pandex-native-host is only supported on Windows");
    std::process::exit(1);
}
