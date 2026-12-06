use std::io::{self, Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
pub mod windows;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// How long the app may hold a `get`/`save` request while the user decides.
/// The pipe and the host both wait this long; the app auto-denies a few
/// seconds earlier so the browser sees a decision, not a timeout.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Hello { client: String, version: u32 },
    Status,
    Query { origin: String },
    Get { id: String },
    Save { origin: String, fields: Vec<String> },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello { version: u32 },
    Status { locked: bool },
    Matches { entries: Vec<EntrySummary> },
    Entry { entry: EntryReveal },
    Saved { accepted: bool },
    Error { code: ErrorCode },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EntryReveal {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    Locked,
    NotFound,
    ApprovalRequired,
    /// The user revoked browser access in the app (the session gate is off).
    Disabled,
    HostUnavailable,
}

pub const PROTOCOL_VERSION: u32 = 1;

pub fn parse_request(bytes: &[u8]) -> Result<Request, ErrorCode> {
    let request: Request = serde_json::from_slice(bytes).map_err(|_| ErrorCode::InvalidRequest)?;
    if let Request::Hello { version, .. } = request
        && version != PROTOCOL_VERSION
    {
        return Err(ErrorCode::UnsupportedVersion);
    }
    Ok(request)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(response)
}

pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    loop {
        match reader.read(&mut length[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    reader.read_exact(&mut length[1..])?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native messaging frame is too large",
        ));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native messaging frame is too large",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versioned_hello() {
        let request =
            parse_request(br#"{"type":"hello","client":"pandex-extension","version":1}"#).unwrap();
        assert_eq!(
            request,
            Request::Hello {
                client: "pandex-extension".into(),
                version: 1,
            }
        );
    }

    #[test]
    fn rejects_unknown_version_before_dispatch() {
        assert_eq!(
            parse_request(br#"{"type":"hello","client":"test","version":2}"#),
            Err(ErrorCode::UnsupportedVersion)
        );
    }

    #[test]
    fn malformed_input_is_an_invalid_request() {
        assert_eq!(
            parse_request(br#"{"type":"get"}"#),
            Err(ErrorCode::InvalidRequest)
        );
    }

    #[test]
    fn reveal_serializes_only_the_requested_credential_shape() {
        let response = Response::Entry {
            entry: EntryReveal {
                id: "id".into(),
                title: "Example".into(),
                username: "alice".into(),
                password: "secret".into(),
            },
        };
        let json = String::from_utf8(encode_response(&response).unwrap()).unwrap();
        assert!(json.contains("password"));
        assert!(!json.contains("notes"));
    }

    #[test]
    fn disabled_serializes_as_a_stable_wire_code() {
        let json = String::from_utf8(
            encode_response(&Response::Error {
                code: ErrorCode::Disabled,
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(json, r#"{"type":"error","code":"disabled"}"#);
    }

    #[test]
    fn frame_round_trip_and_size_limit() {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, br#"{"type":"status"}"#).unwrap();
        assert_eq!(
            read_frame(&mut bytes.as_slice()).unwrap(),
            Some(br#"{"type":"status"}"#.to_vec())
        );
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX_FRAME_BYTES + 1]).is_err());
        let too_large = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes();
        assert_eq!(
            read_frame(&mut too_large.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(read_frame(&mut &[][..]).unwrap(), None);
        assert_eq!(
            read_frame(&mut &[1, 0][..]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            read_frame(&mut &[2, 0, 0, 0, 1][..]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
