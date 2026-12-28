//! Synthetic [MS-OXNSPI] vectors for the gateway and full-request service.
#![forbid(unsafe_code)]

use reqwest::RequestBuilder;
use setjoin_http_adapters::mapi_dispatch as mapi;
use setjoin_http_wire::{mapi_http, mapi_nspi as nspi};

pub const PATH: &str = "/mapi/nspi/";

pub fn scope() -> mapi::Scope<'static> {
    mapi::Scope {
        context: nspi::SessionContext::new(1, "team", [1; 16]).unwrap(),
        abp_id: 7,
    }
}

pub fn reply(input: nspi::Request) -> Result<mapi::Reply<'static>, mapi::DispatchError> {
    let body = match input {
        nspi::Request::Bind {
            flags: 0,
            state: None,
        } => nspi::Response::Bind {
            error_code: 0,
            server_guid: [7; 16],
        },
        nspi::Request::QueryRows {
            flags: 0,
            state: None,
            explicit_table: None,
            row_count: 1,
            columns: Some(columns),
        } if columns == [0x3001_001f] => nspi::Response::QueryRows {
            error_code: 0,
            state: None,
            rows: Some(nspi::RowSet {
                columns,
                rows: vec![nspi::Row {
                    tenant_id: 1,
                    abp_segment: "team",
                    values: vec![nspi::Value::Unicode("A".into())],
                }],
            }),
        },
        nspi::Request::Unbind { reserved: 0 } => nspi::Response::Unbind { error_code: 1 },
        _ => return Err(mapi::DispatchError::Forbidden),
    };
    Ok(mapi::Reply::Directory(body))
}

// Independent little-endian requests and expected replies, without the wire codec.
pub fn handshake(request: impl Fn() -> RequestBuilder) -> [(RequestBuilder, &'static [u8]); 3] {
    const QUERY: &[u8] = &[
        0, 0, 0, 0, 0, 0, // flags, no STAT or explicit table
        1, 0, 0, 0, 0xff, 1, 0, 0, 0, // one row, one column
        0x1f, 0, 1, 0x30, 0, 0, 0, 0, // PidTagDisplayName, no auxiliary data
    ];
    const ROW: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, // success, no STAT
        0xff, 1, 0, 0, 0, 0x1f, 0, 1, 0x30, // row set, display name
        1, 0, 0, 0, 0, 1, b'A', 0, 0, 0, // one standard row, HasValue=1, UTF-16LE
        0, 0, 0, 0,
    ];
    const BOUND: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, // success
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, // server GUID
        0, 0, 0, 0,
    ];
    const UNBOUND: &[u8] = &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    const STEPS: [(&str, u8, &[u8], &[u8]); 3] = [
        ("Bind", 1, &[0; 9], BOUND),
        ("QueryRows", 2, QUERY, ROW),
        ("Unbind", 3, &[0; 8], UNBOUND),
    ];
    STEPS.map(|(verb, sequence, bytes, expected)| {
        let req = request()
            .header("content-type", mapi_http::CONTENT_TYPE)
            .header("x-requesttype", verb)
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header(
                "x-requestid",
                format!("{{12345678-9ABC-DEF0-1234-56789ABCDEF0}}:{sequence}"),
            )
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(bytes);
        (req, expected)
    })
}
