#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use pandex_native_protocol::windows::{Endpoint, runtime};
    use pandex_native_protocol::{
        ErrorCode, Request, Response, encode_response, parse_request, read_frame, write_frame,
    };
    use zeroize::{Zeroize, Zeroizing};

    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let endpoint = Endpoint::current_logon();
    let runtime = runtime()?;
    while let Some(payload) = read_frame(&mut input)? {
        let payload = Zeroizing::new(payload);
        let response = (|| -> Result<Response, ErrorCode> {
            let mut request = parse_request(&payload)?;
            if let Request::Save { fields, .. } = &mut request {
                fields.zeroize();
                // Approval UI is not wired yet. Never forward submitted passwords.
            }
            let endpoint = endpoint.as_ref().map_err(|_| ErrorCode::HostUnavailable)?;
            let request = serde_json::to_vec(&request).map_err(|_| ErrorCode::InvalidRequest)?;
            let reply = runtime
                .block_on(endpoint.exchange(&request))
                .map_err(|_| ErrorCode::HostUnavailable)?;
            let response =
                serde_json::from_slice(&reply).map_err(|_| ErrorCode::HostUnavailable)?;
            if matches!(response, Response::Entry { .. } | Response::Saved { .. }) {
                return Err(ErrorCode::ApprovalRequired);
            }
            Ok(response)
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
