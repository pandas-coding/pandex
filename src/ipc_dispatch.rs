use pandex_core::Core;
use pandex_native_protocol::{EntrySummary, ErrorCode, Request, Response};
use zeroize::Zeroize;

pub(crate) fn dispatch(core: &Core, request: Request) -> Response {
    let locked = core.snapshot().is_locked;
    match request {
        Request::Hello { version, .. } if version == pandex_native_protocol::PROTOCOL_VERSION => {
            Response::Hello { version }
        }
        Request::Hello { .. } => Response::Error {
            code: ErrorCode::UnsupportedVersion,
        },
        Request::Status => Response::Status { locked },
        Request::Save { mut fields, .. } => {
            fields.zeroize();
            not_approved(locked)
        }
        Request::Get { .. } => not_approved(locked),
        Request::Query { .. } if locked => Response::Error {
            code: ErrorCode::Locked,
        },
        Request::Query { origin } => {
            let Some(host) = web_origin_host(&origin) else {
                return Response::Error {
                    code: ErrorCode::InvalidRequest,
                };
            };
            Response::Matches {
                entries: core
                    .entries_for_domain(&host)
                    .into_iter()
                    .map(|entry| EntrySummary {
                        id: entry.id,
                        title: entry.title,
                        username: entry.username,
                    })
                    .collect(),
            }
        }
    }
}

fn not_approved(locked: bool) -> Response {
    Response::Error {
        code: if locked {
            ErrorCode::Locked
        } else {
            ErrorCode::ApprovalRequired
        },
    }
}

fn web_origin_host(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.origin().ascii_serialization() != origin {
        return None;
    }
    url.host_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pandex_core::{EntryDraft, MemoryStore};

    #[test]
    fn locked_requests_do_not_expose_vault_data_and_save_never_writes() {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        let query = || Request::Query {
            origin: "https://www.example.com".into(),
        };
        let save = || Request::Save {
            origin: "https://www.example.com".into(),
            fields: vec!["submitted".into()],
        };
        assert_eq!(
            dispatch(&core, Request::Status),
            Response::Status { locked: true }
        );
        assert_eq!(
            dispatch(&core, query()),
            Response::Error {
                code: ErrorCode::Locked
            }
        );
        assert_eq!(
            dispatch(&core, save()),
            Response::Error {
                code: ErrorCode::Locked
            }
        );
        core.create_vault("test master password").unwrap();
        let id = core
            .add_entry(EntryDraft {
                title: "Example".into(),
                username: "alice".into(),
                password: "password".into(),
                urls: vec!["https://login.example.com".into()],
                notes: "private".into(),
            })
            .unwrap();
        assert_eq!(
            dispatch(&core, query()),
            Response::Matches {
                entries: vec![EntrySummary {
                    id: id.clone(),
                    title: "Example".into(),
                    username: "alice".into()
                }]
            }
        );
        assert_eq!(
            dispatch(
                &core,
                Request::Query {
                    origin: "https://example.com.evil.net".into()
                }
            ),
            Response::Matches { entries: vec![] }
        );
        assert_eq!(
            dispatch(&core, Request::Get { id: id.clone() }),
            Response::Error {
                code: ErrorCode::ApprovalRequired
            }
        );
        assert_eq!(
            dispatch(&core, save()),
            Response::Error {
                code: ErrorCode::ApprovalRequired
            }
        );
        assert_eq!(core.entries().len(), 1);
        core.lock();
        assert_eq!(
            dispatch(&core, Request::Get { id }),
            Response::Error {
                code: ErrorCode::Locked
            }
        );
    }

    #[test]
    fn only_canonical_web_origins_are_accepted() {
        assert_eq!(
            web_origin_host("https://example.com:8080").as_deref(),
            Some("example.com")
        );
        for invalid in [
            "example.com",
            "https://example.com/path",
            "https://alice@example.com",
            "chrome-extension://example.com",
            "null",
        ] {
            assert_eq!(web_origin_host(invalid), None);
        }
    }
}
