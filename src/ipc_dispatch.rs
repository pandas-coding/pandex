//! Browser IPC decision logic (P11). The thin shell renders; this module
//! decides. `get`/`save` never resolve synchronously: while unlocked and
//! browser access is enabled they become [`Dispatch::Approval`] and the app
//! parks them until the user allows or denies (or the deadline auto-denies).

use pandex_core::{Core, EntryDraft};
use pandex_native_protocol::{EntryReveal, EntrySummary, ErrorCode, Request, Response};
use zeroize::Zeroize;

pub(crate) enum Dispatch {
    Reply(Response),
    /// A validated `get`/`save` awaiting the user's decision in the app UI.
    Approval(Request),
}

pub(crate) fn dispatch(core: &Core, browser_enabled: bool, request: Request) -> Dispatch {
    match request {
        Request::Hello { version, .. } if version == pandex_native_protocol::PROTOCOL_VERSION => {
            Dispatch::Reply(Response::Hello { version })
        }
        Request::Hello { .. } => Dispatch::Reply(Response::Error {
            code: ErrorCode::UnsupportedVersion,
        }),
        Request::Status => Dispatch::Reply(Response::Status {
            locked: core.snapshot().is_locked,
        }),
        Request::Query { origin } => {
            if let Some(response) = gate(core, browser_enabled) {
                return Dispatch::Reply(response);
            }
            let Some(host) = web_origin_host(&origin) else {
                return Dispatch::Reply(Response::Error {
                    code: ErrorCode::InvalidRequest,
                });
            };
            Dispatch::Reply(Response::Matches {
                entries: core
                    .entries_for_domain(&host)
                    .into_iter()
                    .map(|entry| EntrySummary {
                        id: entry.id,
                        title: entry.title,
                        username: entry.username,
                    })
                    .collect(),
            })
        }
        Request::Get { id } => {
            if let Some(response) = gate(core, browser_enabled) {
                return Dispatch::Reply(response);
            }
            if core.entry(&id).is_err() {
                return Dispatch::Reply(Response::Error {
                    code: ErrorCode::NotFound,
                });
            }
            Dispatch::Approval(Request::Get { id })
        }
        Request::Save { origin, fields } => {
            if let Some(response) = gate(core, browser_enabled) {
                return Dispatch::Reply(response);
            }
            if !save_fields_valid(&origin, &fields) {
                return Dispatch::Reply(Response::Error {
                    code: ErrorCode::InvalidRequest,
                });
            }
            Dispatch::Approval(Request::Save { origin, fields })
        }
    }
}

/// The user allowed the parked request. Only called from the approval UI.
pub(crate) fn approve(core: &mut Core, request: Request) -> Response {
    match request {
        Request::Get { id } => match core.entry(&id) {
            Ok(mut entry) => {
                // The on-demand disclosure carries no notes; wipe them.
                entry.notes.zeroize();
                Response::Entry {
                    entry: EntryReveal {
                        id: entry.id,
                        title: entry.title,
                        username: entry.username,
                        password: entry.password,
                    },
                }
            }
            Err(_) => Response::Error {
                code: ErrorCode::NotFound,
            },
        },
        Request::Save { origin, mut fields } => {
            let response = approve_save(core, &origin, &fields);
            fields.zeroize();
            response
        }
        _ => Response::Error {
            code: ErrorCode::InvalidRequest,
        },
    }
}

/// The user denied (or the deadline / lock / gate revoked) the parked request.
pub(crate) fn deny(request: Request) -> Response {
    match request {
        Request::Save { mut fields, .. } => {
            fields.zeroize();
            Response::Saved { accepted: false }
        }
        _ => Response::Error {
            code: ErrorCode::ApprovalRequired,
        },
    }
}

fn gate(core: &Core, browser_enabled: bool) -> Option<Response> {
    if core.snapshot().is_locked {
        Some(Response::Error {
            code: ErrorCode::Locked,
        })
    } else if !browser_enabled {
        Some(Response::Error {
            code: ErrorCode::Disabled,
        })
    } else {
        None
    }
}

fn save_fields_valid(origin: &str, fields: &[String]) -> bool {
    web_origin_host(origin).is_some() && matches!(fields, [_, password] if !password.is_empty())
}

/// Write the submitted login: update the password of the domain-matched entry
/// with the same username, or add a new entry titled after the host.
fn approve_save(core: &mut Core, origin: &str, fields: &[String]) -> Response {
    let Some(host) = web_origin_host(origin) else {
        return Response::Error {
            code: ErrorCode::InvalidRequest,
        };
    };
    let [username, password] = fields else {
        return Response::Error {
            code: ErrorCode::InvalidRequest,
        };
    };
    let existing = core
        .entries_for_domain(&host)
        .into_iter()
        .find(|entry| &entry.username == username);
    let result = match existing {
        Some(summary) => match core.entry(&summary.id) {
            Ok(mut entry) => {
                entry.password.zeroize();
                entry.password = password.clone();
                core.update_entry(entry)
            }
            Err(error) => Err(error),
        },
        None => core
            .add_entry(EntryDraft {
                title: host.clone(),
                username: username.clone(),
                password: password.clone(),
                urls: vec![origin.to_owned()],
                notes: String::new(),
            })
            .map(|_| ()),
    };
    match result {
        Ok(()) => Response::Saved { accepted: true },
        Err(pandex_core::Error::Locked) => Response::Error {
            code: ErrorCode::Locked,
        },
        Err(_) => Response::Error {
            code: ErrorCode::HostUnavailable,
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
    use pandex_core::MemoryStore;

    fn unlocked_core() -> Core {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.create_vault("test master password").unwrap();
        core
    }

    fn query() -> Request {
        Request::Query {
            origin: "https://www.example.com".into(),
        }
    }

    fn save() -> Request {
        Request::Save {
            origin: "https://www.example.com".into(),
            fields: vec!["alice".into(), "submitted".into()],
        }
    }

    fn reply(dispatch: Dispatch) -> Response {
        match dispatch {
            Dispatch::Reply(response) => response,
            Dispatch::Approval(_) => panic!("expected an immediate reply"),
        }
    }

    #[test]
    fn locked_requests_do_not_expose_vault_data_and_save_never_writes() {
        let core = Core::new(Box::new(MemoryStore::new())).unwrap();
        assert_eq!(
            reply(dispatch(&core, true, Request::Status)),
            Response::Status { locked: true }
        );
        for request in [query(), save(), Request::Get { id: "x".into() }] {
            assert_eq!(
                reply(dispatch(&core, true, request)),
                Response::Error {
                    code: ErrorCode::Locked
                }
            );
        }
    }

    #[test]
    fn the_revocation_gate_blocks_queries_disclosure_and_saves() {
        let mut core = unlocked_core();
        let id = core
            .add_entry(EntryDraft {
                title: "Example".into(),
                username: "alice".into(),
                password: "password".into(),
                urls: vec!["https://login.example.com".into()],
                notes: "private".into(),
            })
            .unwrap();
        for request in [query(), save(), Request::Get { id: id.clone() }] {
            assert_eq!(
                reply(dispatch(&core, false, request)),
                Response::Error {
                    code: ErrorCode::Disabled
                }
            );
        }
        // The gate never hides the lock state or the protocol handshake.
        assert_eq!(
            reply(dispatch(&core, false, Request::Status)),
            Response::Status { locked: false }
        );
        assert_eq!(core.entries().len(), 1);
    }

    #[test]
    fn query_matches_by_domain_and_never_reveals_passwords() {
        let mut core = unlocked_core();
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
            reply(dispatch(&core, true, query())),
            Response::Matches {
                entries: vec![EntrySummary {
                    id: id.clone(),
                    title: "Example".into(),
                    username: "alice".into()
                }]
            }
        );
        assert_eq!(
            reply(dispatch(
                &core,
                true,
                Request::Query {
                    origin: "https://example.com.evil.net".into()
                }
            )),
            Response::Matches { entries: vec![] }
        );
    }

    #[test]
    fn get_parks_for_approval_then_allow_reveals_only_the_credential() {
        let mut core = unlocked_core();
        let id = core
            .add_entry(EntryDraft {
                title: "Example".into(),
                username: "alice".into(),
                password: "password".into(),
                urls: vec!["https://login.example.com".into()],
                notes: "private".into(),
            })
            .unwrap();
        let Dispatch::Approval(request) = dispatch(&core, true, Request::Get { id: id.clone() })
        else {
            panic!("get must await approval");
        };
        let response = approve(&mut core, request);
        let Response::Entry { entry } = &response else {
            panic!("allow must reveal the entry");
        };
        assert_eq!(entry.id, id);
        assert_eq!(entry.username, "alice");
        assert_eq!(entry.password, "password");
        let json =
            String::from_utf8(pandex_native_protocol::encode_response(&response).unwrap()).unwrap();
        assert!(!json.contains("private"));
        assert!(!json.contains("notes"));
    }

    #[test]
    fn get_denial_and_unknown_ids_never_reveal() {
        let core = unlocked_core();
        let request = Request::Get { id: "x".into() };
        assert_eq!(
            reply(dispatch(&core, true, request.clone())),
            Response::Error {
                code: ErrorCode::NotFound
            }
        );
        assert_eq!(
            deny(request),
            Response::Error {
                code: ErrorCode::ApprovalRequired
            }
        );
    }

    #[test]
    fn save_allow_adds_then_updates_the_domain_matched_login() {
        let mut core = unlocked_core();
        let Dispatch::Approval(request) = dispatch(&core, true, save()) else {
            panic!("save must await approval");
        };
        assert_eq!(
            approve(&mut core, request),
            Response::Saved { accepted: true }
        );
        assert_eq!(core.entries().len(), 1);
        let summary = &core.entries()[0];
        assert_eq!(summary.title, "www.example.com");
        assert_eq!(summary.username, "alice");
        let stored = core.entry(&summary.id).unwrap();
        assert_eq!(stored.password, "submitted");
        assert_eq!(stored.urls, vec!["https://www.example.com"]);

        // Same origin + username: the password is updated, not duplicated.
        let updated = Request::Save {
            origin: "https://www.example.com".into(),
            fields: vec!["alice".into(), "rotated".into()],
        };
        let Dispatch::Approval(request) = dispatch(&core, true, updated) else {
            panic!("save must await approval");
        };
        assert_eq!(
            approve(&mut core, request),
            Response::Saved { accepted: true }
        );
        assert_eq!(core.entries().len(), 1);
        assert_eq!(core.entry(&summary.id).unwrap().password, "rotated");
    }

    #[test]
    fn save_denial_and_invalid_saves_never_write() {
        let core = unlocked_core();
        assert_eq!(deny(save()), Response::Saved { accepted: false });
        for invalid in [
            Request::Save {
                origin: "https://example.com/path".into(),
                fields: vec!["alice".into(), "pw".into()],
            },
            Request::Save {
                origin: "https://www.example.com".into(),
                fields: vec!["alice".into()],
            },
            Request::Save {
                origin: "https://www.example.com".into(),
                fields: vec!["alice".into(), String::new()],
            },
        ] {
            assert_eq!(
                reply(dispatch(&core, true, invalid)),
                Response::Error {
                    code: ErrorCode::InvalidRequest
                }
            );
        }
        assert!(core.entries().is_empty());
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
