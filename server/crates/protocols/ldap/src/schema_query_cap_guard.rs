//! Read-only subschema projection for the GAL. Supply the current authenticated
//! bind and the original decoded message. A refusal is terminal for this search.
//! This guard does not register a route or consult the backing directory.
#![forbid(unsafe_code)]

use crate::search_timeout_guard::SearchPrincipal;
use bytes::{Bytes, BytesMut};
use ldap3_proto::proto::{
    LdapDerefAliases, LdapFilter, LdapMsg, LdapOp, LdapPartialAttribute, LdapResultCode,
    LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope,
};
use ldap3_proto::LdapCodec;
use tokio_util::codec::Encoder;
use LdapResultCode::{AdminLimitExceeded, InsufficentAccessRights, UnwillingToPerform};

pub const SUBSCHEMA_DN: &str = "cn=subschema";
pub const MAX_RESPONSE_BYTES: usize = 4096;
pub const MAX_REQUESTED_ATTRIBUTES: usize = PUBLIC_SCHEMA.len();

const PUBLIC_SCHEMA: &[(&str, &[&str])] = &[
    ("objectClasses", OBJECT_CLASSES),
    ("attributeTypes", ATTRIBUTE_TYPES),
];

// Publish complete, fixed descriptions. Copying a directory definition with a
// public NAME could also disclose private aliases, extensions or MUST/MAY lists.
const OBJECT_CLASSES: &[&str] = &[
    "( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
    "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY telephoneNumber )",
    "( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ ou ) )",
    "( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP organizationalPerson STRUCTURAL MAY ( displayName $ givenName $ mail $ department $ proxyAddresses $ memberOf ) )",
    "( 2.5.6.9 NAME 'groupOfNames' SUP top STRUCTURAL MUST ( member $ cn ) MAY ( displayName $ mail ) )",
    "( 0.9.2342.19200300.100.4.7 NAME 'room' SUP top STRUCTURAL MUST cn MAY telephoneNumber )",
];

const ATTRIBUTE_TYPES: &[&str] = &[
    "( 2.5.4.0 NAME 'objectClass' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
    "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 2.5.4.4 NAME 'sn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 2.5.4.11 NAME 'ou' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 2.5.4.12 NAME 'title' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 2.5.4.20 NAME 'telephoneNumber' EQUALITY telephoneNumberMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )",
    "( 2.5.4.31 NAME 'member' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    "( 2.5.4.42 NAME 'givenName' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
    "( 0.9.2342.19200300.100.1.3 NAME 'mail' EQUALITY caseIgnoreIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
    "( 1.2.840.113556.1.2.13 NAME 'displayName' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )",
    "( 1.2.840.113556.1.2.141 NAME 'department' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )",
    "( 1.2.840.113556.1.2.102 NAME 'memberOf' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
    "( 1.2.840.113556.1.2.210 NAME 'proxyAddresses' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
];

pub struct SchemaQueryCapGuard {
    tenant_id: i64,
    max_response_bytes: usize,
}

impl SchemaQueryCapGuard {
    /// The server may tighten the inclusive limit on the entire BER reply.
    pub fn new(tenant_id: i64, max_response_bytes: usize) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0 || !(1..=MAX_RESPONSE_BYTES).contains(&max_response_bytes) {
            return Err(LdapResultCode::OperationsError);
        }
        Ok(Self {
            tenant_id,
            max_response_bytes,
        })
    }

    /// Return both messages together, ready for the listener's writer. On
    /// failure send only SearchResultDone with the returned code and no text.
    pub fn respond(
        &self,
        principal: Option<SearchPrincipal>,
        message: &LdapMsg,
    ) -> Result<[LdapMsg; 2], LdapResultCode> {
        if !principal.is_some_and(|p| p.tenant_id == self.tenant_id && p.user_id > 0) {
            return Err(InsufficentAccessRights);
        }
        let LdapOp::SearchRequest(request) = &message.op else {
            return Err(UnwillingToPerform);
        };
        if message.msgid <= 0 || !message.ctrl.is_empty() {
            return Err(UnwillingToPerform);
        }
        let entry = project(request)?;
        let reply = [
            LdapOp::SearchResultEntry(entry),
            LdapOp::SearchResultDone(crate::result(LdapResultCode::Success)),
        ]
        .map(|op| LdapMsg {
            msgid: message.msgid,
            op,
            ctrl: Vec::new(),
        });

        // Only the fixed public projection and a positive i32 reach the
        // codec. Count framing, message IDs and completion before releasing
        // either message. The codec consumes its input, so measure a copy.
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(MAX_RESPONSE_BYTES)
            .map_err(|_| AdminLimitExceeded)?;
        let mut encoded = BytesMut::from(Bytes::from(storage));
        let mut codec = LdapCodec::default();
        for part in &reply {
            codec
                .encode(part.clone(), &mut encoded)
                .map_err(|_| LdapResultCode::OperationsError)?;
            if encoded.len() > self.max_response_bytes {
                return Err(AdminLimitExceeded);
            }
        }
        Ok(reply)
    }
}

fn project(request: &LdapSearchRequest) -> Result<LdapSearchResultEntry, LdapResultCode> {
    if request.scope != LdapSearchScope::Base
        || !request.base.eq_ignore_ascii_case(SUBSCHEMA_DN)
        || request.aliases != LdapDerefAliases::Never
        || request.sizelimit < 0
        || request.timelimit < 0
        || request.attrs.is_empty()
    {
        return Err(UnwillingToPerform);
    }
    if request.attrs.len() > MAX_REQUESTED_ATTRIBUTES {
        return Err(AdminLimitExceeded);
    }
    // RFC 4512 subschema discovery and the usual LDAP presence probe.
    // Exact ASCII matches exclude controls, invisible characters and options.
    match &request.filter {
        LdapFilter::Present(name) if name.eq_ignore_ascii_case("objectClass") => {}
        LdapFilter::Equality(name, value)
            if name.eq_ignore_ascii_case("objectClass")
                && value.eq_ignore_ascii_case("subschema") => {}
        _ => return Err(UnwillingToPerform),
    }

    // Each public type can match only once. A shorter projection means at
    // least one unknown or duplicate selector, even in typesOnly mode.
    let selected = PUBLIC_SCHEMA
        .iter()
        .filter(|(name, _)| request.attrs.iter().any(|s| s.eq_ignore_ascii_case(name)));
    if selected.clone().count() != request.attrs.len() {
        return Err(UnwillingToPerform);
    }
    let mut attributes = Vec::new();
    for &(name, values) in selected {
        let mut vals = Vec::new();
        if !request.typesonly {
            vals.try_reserve_exact(values.len())
                .map_err(|_| AdminLimitExceeded)?;
            vals.extend(values.iter().map(|value| value.as_bytes().to_vec()));
        }
        attributes.push(LdapPartialAttribute {
            atype: name.into(),
            vals,
        });
    }
    Ok(LdapSearchResultEntry {
        dn: SUBSCHEMA_DN.into(),
        attributes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::control::LdapControl;
    use tokio_util::codec::Decoder;

    const USER: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 42,
    };

    fn request(attrs: &[&str]) -> LdapSearchRequest {
        LdapSearchRequest {
            base: "CN=SubSchema".into(),
            scope: LdapSearchScope::Base,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Equality("objectClass".into(), "subschema".into()),
            attrs: attrs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn message(request: LdapSearchRequest) -> LdapMsg {
        LdapMsg {
            msgid: 1,
            op: LdapOp::SearchRequest(request),
            ctrl: Vec::new(),
        }
    }

    fn guard() -> SchemaQueryCapGuard {
        SchemaQueryCapGuard::new(USER.tenant_id, MAX_RESPONSE_BYTES).unwrap()
    }

    #[test]
    fn authentication_precedes_all_request_checks() {
        let valid = message(request(&["objectClasses"]));
        let malformed = message(request(&["unknown", "*", "+"]));
        for principal in [
            None,
            Some(SearchPrincipal { user_id: 0, ..USER }),
            Some(SearchPrincipal {
                user_id: -1,
                ..USER
            }),
            Some(SearchPrincipal {
                tenant_id: 8,
                ..USER
            }),
        ] {
            for query in [&valid, &malformed] {
                assert_eq!(
                    guard().respond(principal, query),
                    Err(InsufficentAccessRights)
                );
            }
        }
    }

    #[test]
    fn only_explicit_public_descriptions_reach_the_reply() {
        let query = message(request(&["ATTRIBUTETYPES", "ObjectClasses"]));
        let [entry, done] = guard().respond(Some(USER), &query).unwrap();
        assert_eq!((entry.msgid, done.msgid), (1, 1));
        assert!(entry.ctrl.is_empty() && done.ctrl.is_empty());
        assert_eq!(
            done.op,
            LdapOp::SearchResultDone(crate::result(LdapResultCode::Success))
        );
        let LdapOp::SearchResultEntry(entry) = entry.op else {
            panic!("missing subschema entry");
        };
        assert_eq!(entry.dn, SUBSCHEMA_DN);
        assert_eq!(entry.attributes.len(), 2);
        for (attr, (name, expected)) in entry.attributes.iter().zip([
            (
                "objectClasses",
                &[
                    "top",
                    "person",
                    "organizationalPerson",
                    "inetOrgPerson",
                    "groupOfNames",
                    "room",
                ][..],
            ),
            (
                "attributeTypes",
                &[
                    "objectClass",
                    "cn",
                    "sn",
                    "ou",
                    "title",
                    "telephoneNumber",
                    "member",
                    "givenName",
                    "mail",
                    "displayName",
                    "department",
                    "memberOf",
                    "proxyAddresses",
                ][..],
            ),
        ]) {
            assert_eq!(attr.atype, name);
            let names: Vec<_> = attr
                .vals
                .iter()
                .map(|value| {
                    let text = std::str::from_utf8(value).unwrap();
                    assert!(text.bytes().all(|b| b.is_ascii_graphic() || b == b' '));
                    assert!(text.starts_with("( ") && text.ends_with(" )"));
                    text.split_once(" NAME '")
                        .unwrap()
                        .1
                        .split_once('\'')
                        .unwrap()
                        .0
                })
                .collect();
            assert_eq!(names, expected);
        }
    }

    #[test]
    fn single_selector_and_types_only_do_not_expand_the_projection() {
        for selector in ["attributeTypes", "objectClasses"] {
            for typesonly in [true, false] {
                let mut req = request(&[selector]);
                req.filter = LdapFilter::Present("OBJECTCLASS".into());
                req.typesonly = typesonly;
                let entry = project(&req).unwrap();
                assert_eq!(entry.attributes.len(), 1);
                assert_eq!(entry.attributes[0].atype, selector);
                assert_eq!(entry.attributes[0].vals.is_empty(), typesonly);
            }
        }
    }

    #[test]
    fn refuses_other_bases_scopes_filters_limits_and_controls() {
        let req = request(&["attributeTypes"]);
        for base in [
            "",
            "cn=schema",
            "cn=subschema,dc=example",
            " cn=subschema",
            r"cn=sub\73chema",
        ] {
            assert_eq!(
                project(&LdapSearchRequest {
                    base: base.into(),
                    ..req.clone()
                }),
                Err(UnwillingToPerform)
            );
        }
        for scope in [
            LdapSearchScope::OneLevel,
            LdapSearchScope::Subtree,
            LdapSearchScope::Children,
        ] {
            assert_eq!(
                project(&LdapSearchRequest {
                    scope,
                    ..req.clone()
                }),
                Err(UnwillingToPerform)
            );
        }
        for filter in [
            LdapFilter::Present("attributeTypes".into()),
            LdapFilter::Equality("objectClass".into(), "person".into()),
            LdapFilter::Not(Box::new(req.filter.clone())),
        ] {
            assert_eq!(
                project(&LdapSearchRequest {
                    filter,
                    ..req.clone()
                }),
                Err(UnwillingToPerform)
            );
        }
        for invalid in [
            LdapSearchRequest {
                aliases: LdapDerefAliases::Always,
                ..req.clone()
            },
            LdapSearchRequest {
                sizelimit: -1,
                ..req.clone()
            },
            LdapSearchRequest {
                timelimit: -1,
                ..req.clone()
            },
        ] {
            assert_eq!(project(&invalid), Err(UnwillingToPerform));
        }
        let mut query = message(req);
        query.msgid = 0;
        assert_eq!(guard().respond(Some(USER), &query), Err(UnwillingToPerform));
        query.msgid = 1;
        query
            .ctrl
            .push(LdapControl::ShowDeleted { criticality: true });
        assert_eq!(guard().respond(Some(USER), &query), Err(UnwillingToPerform));
    }

    #[test]
    fn refuses_broad_private_and_duplicate_selectors_without_diagnostics() {
        for attrs in [
            &[][..],
            &[""],
            &["*"],
            &["+"],
            &["1.1"],
            &["2.5.21.5"],
            &["objectClasses;binary"],
            &["objectClasses", "OBJECTCLASSES"],
            &["attributeTypes", "userPassword"],
            &["matchingRules"],
            &["privateField"],
        ] {
            let mut req = request(attrs);
            req.typesonly = true;
            assert_eq!(
                guard().respond(Some(USER), &message(req)),
                Err(UnwillingToPerform)
            );
        }
        let flood = request(&["objectClasses"; MAX_REQUESTED_ATTRIBUTES + 1]);
        assert_eq!(project(&flood), Err(AdminLimitExceeded));
    }

    #[test]
    fn exact_ascii_matching_rejects_invisible_and_control_characters() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let req = request(&["objectClasses"]);
            for invalid in [
                request(&[&format!("object{c}Classes")]),
                LdapSearchRequest {
                    base: format!("cn=subschema{c}"),
                    ..req.clone()
                },
                LdapSearchRequest {
                    filter: LdapFilter::Present(format!("object{c}Class")),
                    ..req.clone()
                },
                LdapSearchRequest {
                    filter: LdapFilter::Equality("objectClass".into(), format!("{c}subschema")),
                    ..req
                },
            ] {
                assert_eq!(project(&invalid), Err(UnwillingToPerform));
            }
        }
    }

    #[test]
    fn enforces_inclusive_wire_budget_across_both_frames() {
        for bytes in [0, MAX_RESPONSE_BYTES + 1, usize::MAX] {
            assert!(SchemaQueryCapGuard::new(USER.tenant_id, bytes).is_err());
        }
        for tenant in [0, -1] {
            assert!(SchemaQueryCapGuard::new(tenant, MAX_RESPONSE_BYTES).is_err());
        }
        for typesonly in [false, true] {
            let mut req = request(&["objectClasses", "attributeTypes"]);
            req.typesonly = typesonly;
            let mut query = message(req);
            query.msgid = i32::MAX;
            let reply = guard().respond(Some(USER), &query).unwrap();
            let mut wire = BytesMut::new();
            let mut codec = crate::wire::Codec(LdapCodec::default());
            for part in &reply {
                codec.encode(part.clone(), &mut wire).unwrap();
            }
            let check = |bytes| {
                SchemaQueryCapGuard::new(USER.tenant_id, bytes)
                    .unwrap()
                    .respond(Some(USER), &query)
            };
            assert!(check(wire.len()).is_ok());
            assert_eq!(check(wire.len() - 1), Err(AdminLimitExceeded));
            for part in reply {
                assert_eq!(codec.decode(&mut wire).unwrap(), Some(part));
            }
            assert!(wire.is_empty());
        }
    }
}
