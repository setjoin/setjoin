//! Check one CardDAV exchange against the operation and the seeded rows.
use super::{vcard::Card, BoxError, Reply, RequestData, Window, BOOK};
use crate::dav_checks::{
    attr, empty, empty_head, forbidden, group, multistatus, ns, reports, resource, text, too_large,
    xml, Delta,
};
use crate::dav_live::REQUEST_ID;
use serde_json::Value;
use setjoin_conformance::{check, fixture::Account};

const NS: &str = "urn:ietf:params:xml:ns:carddav";
const SYNC: &str = "https://setjoin.invalid/ns/sync/";
const VCF: &str = "text/vcard; charset=utf-8";

pub(super) struct Call<'a> {
    pub request: &'a RequestData,
    pub route: &'a str,
    pub label: &'a str,
    pub fault: Option<&'a str>,
    pub a: &'a Account,
    pub b: &'a Account,
    pub window: &'a Window,
    pub after: &'a Value,
}

fn invalid_sync(reply: &Reply) -> Result<(), BoxError> {
    xml(
        reply,
        403,
        &attr(
            group("D:error", vec![text("D:valid-sync-token", "")]),
            "xmlns:D",
            "DAV:",
        ),
    )
}
fn read_only(reply: &Reply) -> Result<(), BoxError> {
    let error=group("D:error",vec![
        text("D:cannot-modify-protected-property",""),
        text("D:responsedescription","The Global Address List is read-only; directory changes come from the admin console / AD sync.")
    ]);
    xml(reply, 403, &attr(error, "xmlns:D", "DAV:"))
}
fn removed(href: &str) -> Value {
    group(
        "response",
        vec![text("href", href), text("status", "HTTP/1.1 404 Not Found")],
    )
}

impl Call<'_> {
    pub(super) fn verify(
        &self,
        reply: &Reply,
        s: &mut Value,
        changes: &mut Delta,
    ) -> Result<(), BoxError> {
        let path = &self.request.path;
        if self.label == "limit" {
            return too_large(
                reply,
                path.strip_prefix("/carddav").ok_or("missing DAV mount")?,
            );
        }
        if self.route == "entitlement" {
            if self.fault != Some("no-audit") {
                changes.blocked(self.a.user, "contacts");
            }
            return forbidden(reply, path);
        }
        if matches!(self.fault, Some("commit-before" | "commit-after")) {
            let op = reply
                .headers
                .get("x-operation-id")
                .ok_or("missing operation id")?
                .to_str()?;
            reply.json(
                REQUEST_ID,
                503,
                &check::problem(503, "", "operation outcome unknown"),
                &[("x-operation-id", op)],
            )?;
            if self.fault == Some("commit-after") {
                if self.route == "gal-sync" {
                    self.sync_directory(s, changes)?;
                } else {
                    self.write(s, changes)?;
                }
            }
            return Ok(());
        }
        if self.label == "db-fault" {
            return empty(reply, 500, &[]);
        }
        if matches!(self.label, "unaccounted" | "bad-accounting") {
            changes.commands.push(match self.route {
                "put" => "carddav-put-create",
                "put-update" => "carddav-put-update",
                "delete" => "carddav-delete",
                _ => return Err("unexpected accounting case".into()),
            });
            return empty(reply, 500, &[]);
        }
        match (self.route, self.label) {
            ("get", "encoded") | ("options", "bridge-disabled") | ("principal", _) => {
                reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
                if reply.body != "404 page not found\n" {
                    return Err("unexpected DAV fallback body".into());
                }
                Ok(())
            }
            ("options" | "gal-options", _) => {
                let allow = if self.route == "gal-options" {
                    "OPTIONS, GET, PROPFIND, REPORT"
                } else {
                    "OPTIONS, GET, PUT, DELETE, PROPFIND, REPORT"
                };
                empty(
                    reply,
                    200,
                    &[("dav", "1, 2, addressbook"), ("allow", allow)],
                )
            }
            ("unsupported", "head") => empty_head(reply, 405),
            ("unsupported", _) => empty(reply, 405, &[]),
            ("gal-put" | "gal-delete", _) => read_only(reply),
            ("get", "cross-tenant" | "invalid-input" | "bad-json")
            | ("gal-get" | "gal-propfind", "cross-tenant" | "invalid-input")
            | ("gal-get", "disabled" | "hidden" | "guest")
            | ("gal-get" | "gal-propfind" | "gal-query" | "gal-multiget" | "gal-sync", "gal-off")
            | ("query" | "sync" | "put" | "put-update" | "delete", "cross-tenant")
            | ("delete", "invalid-input" | "bad-path" | "repeat" | "bad-json") => {
                empty(reply, 404, &[])
            }
            ("put", "bad-path") => empty(reply, 409, &[]),
            ("put" | "put-update" | "delete", "if-none" | "if-match" | "if-match-missing") => {
                empty(reply, 412, &[])
            }
            ("put-update", "bad-json") => {
                // An unreadable existing contact cannot be overwritten. A
                // duplicate create is rejected by the reducer, preserving it.
                changes.commands.push("carddav-put-create");
                empty(reply, 400, &[])
            }
            (
                "query" | "multiget" | "gal-query" | "gal-multiget" | "put" | "put-update",
                "invalid-input",
            )
            | ("query", "wrong-namespace") => empty(reply, 400, &[]),
            ("query", "unknown") => empty(reply, 501, &[]),
            ("put" | "put-update" | "delete", _) => {
                let (status, tag) = self.write(s, changes)?;
                if let Some(tag) = tag {
                    empty(reply, status, &[("etag", &tag)])
                } else {
                    empty(reply, status, &[])
                }
            }
            ("get" | "gal-get", _) => {
                let card = if self.route == "gal-get" {
                    self.seen(s, self.b.user)?;
                    self.directory(s, self.b.user)?
                } else {
                    self.contact(s)?
                };
                reply.api(REQUEST_ID, 200, Some(VCF), &[("etag", &card.tag)])?;
                if reply.body != card.body {
                    return Err("unexpected vCard content, escaping or folding".into());
                }
                Ok(())
            }
            ("propfind", _) => self.properties(reply, s),
            ("gal-propfind" | "gal-query" | "gal-multiget", _) => self.list_directory(reply, s),
            ("query" | "multiget", _) => {
                let found = if matches!(self.label, "cross-tenant" | "no-match" | "uid-collision") {
                    vec![]
                } else {
                    vec![self.contact(s)?.report()]
                };
                multistatus(reply, NS, found, None)
            }
            ("sync" | "gal-sync", "invalid-input") | ("sync", "pruned" | "resync" | "future") => {
                invalid_sync(reply)
            }
            ("sync", _) => {
                let href = format!("/carddav/{BOOK}/cal5-contact.vcf");
                let changed = match self.label {
                    "current" => vec![],
                    "removed" => vec![removed(&href)],
                    _ => vec![resource(
                        &href,
                        vec![text("getetag", "\"cal5-etag\"")],
                        vec![],
                    )],
                };
                let seq = if matches!(self.label, "updated" | "removed") {
                    2
                } else {
                    1
                };
                multistatus(reply, NS, changed, Some(format!("{SYNC}{seq}")))
            }
            ("gal-sync", "count-mismatch" | "never-visible" | "future") => {
                changes.commands.push("carddav-gal-sync");
                invalid_sync(reply)
            }
            ("gal-sync", _) => {
                let changes = self.sync_directory(s, changes)?;
                let count = if matches!(self.label, "removed" | "cross-tenant") {
                    1
                } else {
                    2
                };
                multistatus(
                    reply,
                    NS,
                    changes,
                    Some(format!("{SYNC}gal/4102542246000000-{count}")),
                )
            }
            _ => Err(format!("unhandled CardDAV {} {}", self.route, self.label).into()),
        }
    }

    fn list_directory(&self, reply: &Reply, s: &mut Value) -> Result<(), BoxError> {
        let mut responses = vec![];
        if self.route == "gal-propfind" {
            responses.push(book(true, self.label));
        }
        let a = self.a.user;
        let b = self.b.user;
        let users = match (self.route, self.label) {
            ("gal-propfind", "depth0") | ("gal-query" | "gal-multiget", "cross-tenant") => vec![],
            ("gal-query", "hidden-manager") => vec![a],
            ("gal-query", "alias-filter") => vec![b],
            ("gal-multiget", "client-multi") => vec![a, b],
            _ => vec![b, a],
        };
        for user in users {
            self.seen(s, user)?;
            let card = self.directory(s, user)?;
            responses.push(if self.route == "gal-propfind" {
                card.properties(self.label)
            } else {
                card.report()
            });
        }
        multistatus(reply, NS, responses, None)
    }

    fn sync_directory(&self, s: &mut Value, delta: &mut Delta) -> Result<Vec<Value>, BoxError> {
        delta.commands.push("carddav-gal-sync");
        let mut resources = vec![];
        if self.label == "removed" {
            resources.push(removed(&format!("/carddav/gal/u{}.vcf", self.b.user)));
        } else if self.label != "current" {
            for user in [self.a.user, self.b.user] {
                if self.label == "cross-tenant" && user == self.b.user {
                    continue;
                }
                self.seen(s, user)?;
                let card = self.directory(s, user)?;
                resources.push(resource(
                    &card.href,
                    vec![text("getetag", card.tag)],
                    vec![],
                ));
            }
        }
        Ok(resources)
    }

    fn properties(&self, reply: &Reply, s: &Value) -> Result<(), BoxError> {
        let root = "/carddav/";
        let ty = group("resourcetype", vec![text("collection", "")]);
        let name = text("displayname", "Contacts");
        let resources = match self.label {
            "success" | "invalid-input" | "gal-off" => {
                let mut list = vec![
                    resource(root, vec![ty, name], vec![]),
                    book(false, self.label),
                ];
                if self.label != "gal-off" {
                    list.push(book(true, self.label));
                }
                list
            }
            "cross-tenant" => vec![],
            "discovery" => vec![
                resource(root, vec![ty], vec![]),
                book(false, "discovery"),
                book(true, "discovery"),
            ],
            "principal" => vec![resource(
                root,
                vec![group(
                    "current-user-principal",
                    vec![text(
                        "href",
                        format!("/carddav/principals/{}/", self.a.user),
                    )],
                )],
                vec![],
            )],
            "properties" => vec![resource(
                root,
                vec![ty, name],
                vec![
                    text("getetag", ""),
                    text("getcontenttype", ""),
                    text("getcontentlength", ""),
                    card_prop("address-data", ""),
                    card_prop("addressbook-description", ""),
                    card_prop("supported-address-data", ""),
                    text("supported-report-set", ""),
                ],
            )],
            "resource" => vec![self.contact(s)?.properties("members")],
            "members" | "client-v3" | "client-v4" => vec![
                book(false, self.label),
                self.contact(s)?.properties(self.label),
            ],
            "name" | "depth0" | "client-empty" => vec![book(false, self.label)],
            _ => return Err("unhandled address book properties".into()),
        };
        multistatus(reply, NS, resources, None)
    }
}

fn card_prop(name: &str, value: impl Into<String>) -> Value {
    ns(text(name, value), NS)
}
fn supported() -> Value {
    let format = attr(
        attr(
            card_prop("address-data-type", ""),
            "content-type",
            "text/vcard",
        ),
        "version",
        "3.0",
    );
    ns(group("supported-address-data", vec![format]), NS)
}
fn book(gal: bool, label: &str) -> Value {
    let (href, name, description) = if gal {
        (
            "/carddav/gal/".to_owned(),
            "Global Address List",
            "Company directory (read-only)",
        )
    } else {
        (
            format!("/carddav/{BOOK}/"),
            "CAL5 Owner",
            "Personal & shared",
        )
    };
    let ty = group(
        "resourcetype",
        vec![text("collection", ""), card_prop("addressbook", "")],
    );
    let name = text("displayname", name);
    let content = text("getcontenttype", "text/vcard");
    match label {
        "discovery" => resource(&href, vec![ty], vec![]),
        "name" => resource(&href, vec![name], vec![]),
        "client-v3" | "client-v4" | "client-empty" | "client-list" => {
            resource(&href, vec![ty, content], vec![text("getetag", "")])
        }
        "members" | "properties" => resource(
            &href,
            vec![
                ty,
                name,
                content,
                card_prop("addressbook-description", description),
                supported(),
                reports(
                    NS,
                    &[
                        "addressbook-query",
                        "addressbook-multiget",
                        "sync-collection",
                    ],
                ),
            ],
            vec![
                text("getetag", ""),
                text("getcontentlength", ""),
                card_prop("address-data", ""),
            ],
        ),
        _ => resource(&href, vec![ty, name, content, supported()], vec![]),
    }
}

impl Card {
    fn report(self) -> Value {
        resource(
            &self.href,
            vec![
                text("getetag", self.tag),
                card_prop("address-data", self.body),
            ],
            vec![],
        )
    }
    fn properties(self, label: &str) -> Value {
        let mut props = vec![text("resourcetype", "")];
        if !label.starts_with("client-") {
            props.push(text("displayname", self.name));
        }
        props.extend([text("getetag", self.tag), text("getcontenttype", VCF)]);
        let mut missing = vec![];
        if matches!(label, "members" | "properties") {
            props.push(card_prop("address-data", self.body));
            missing = vec![
                card_prop("addressbook-description", ""),
                card_prop("supported-address-data", ""),
                text("supported-report-set", ""),
            ];
        }
        resource(&self.href, props, missing)
    }
}
