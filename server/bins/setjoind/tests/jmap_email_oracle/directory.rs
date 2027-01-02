use super::*;

impl Step<'_> {
    pub(super) fn identities<'a>(&self, e: &mut Effects, method: &'a str) -> Result<Answer<'a>> {
        let f = &self.fx.a;
        let user = json!({"id":f.user});
        let before = e.original("users", user.clone())?;
        let state = before["updated_at"]
            .as_str()
            .ok_or("user timestamp")?
            .parse::<jiff::Timestamp>()?
            .as_microsecond()
            .to_string();
        let primary = format!("i{}", f.user);
        let alias_id = self.fx.extra["alias"];
        let alias = format!("a{alias_id}");
        let value = match self.spec.case {
            "identity-get-cross-tenant" | "identity-changes-cross-tenant" => {
                return Ok(wrong_account())
            }
            "identity-get-invalid" => return Ok(invalid("invalid string array argument")),
            "identity-changes-invalid" => return Ok(invalid("invalid string argument")),
            "identity-get" => json!({"state":state,"list":[
                {"id":primary,"name":"Identity Owner","givenName":"Given","familyName":"Family",
                 "email":"owner@oracle.example","isDefault":true,"mayDelete":false},
                {"id":alias,"name":"Alias Name","email":"alias-owner@oracle.example","isDefault":false,
                 "mayDelete":true,"signature":"Old signature","replyTo":"reply@oracle.example"}
            ]}),
            "identity-changes" => {
                return Ok(problem(
                    "cannotCalculateChanges",
                    400,
                    "client must resync (sinceState too old)",
                ))
            }
            "identity-set" | "identity-set-repeat" => {
                let key = json!({"mailbox_id":f.mailbox,"id":alias_id});
                let stamp = e.stamp(&e.committed("aliases", key.clone())?["updated_at"])?;
                e.patch("aliases",key,json!({"display_name":"New Alias","signature":"New signature","reply_to":"new@oracle.example","updated_at":stamp}))?;
                e.patch("users", user, json!({"updated_at":stamp}))?;
                // mailbox_lifecycle_alias_sync refreshes exactly the edited address claim.
                e.bump(
                    "mailbox_address_claims",
                    json!({"mailbox_id":f.mailbox,"address_kind":"alias",
                        "normalized_address":"alias-owner@oracle.example"}),
                    "generation",
                    1,
                )?;
                json!({"notCreated":{"x":{"type":"forbidden","description":"Identities cannot be created via JMAP"}},
                    "updated":{alias.clone():{"id":alias}},"notUpdated":{},
                    "notDestroyed":{"1":{"type":"forbidden","description":"Identities cannot be deleted via JMAP"},"bad":{"type":"notFound"}}})
            }
            "identity-set-invalid" => json!({"updated":{},"notUpdated":{
                primary:{"type":"forbidden","description":"Only alias identities can be updated"},
                "abad":{"type":"serverFail","description":"invalid input syntax for type bigint: \"bad\""}}}),
            "identity-set-cross-tenant" => json!({"updated":{},"notUpdated":{
                format!("a{}",self.fx.extra["foreign-alias"]):{"type":"notFound","description":"Alias not found or not owned by this account"}}}),
            "identity-set-database-fault" => return Ok(failed()),
            case => return Err(format!("missing identity case {case}").into()),
        };
        Ok((method, value))
    }

    pub(super) fn threads<'a>(&self, e: &Effects, method: &'a str) -> Result<Answer<'a>> {
        let a = &self.fx.a;
        let account = a.mailbox.to_string();
        let state = self.email_state(e)?.to_string();
        let first = json!({"id":"thr-two-labels","emailIds":[a.two_labels.to_string()]});
        let last = json!({"id":"thr-inbox-only","emailIds":[a.inbox_only.to_string()]});
        let value = match self.spec.case {
            "thread-get-cross-tenant"
            | "thread-changes-cross-tenant"
            | "search-snippet-cross-tenant" => return Ok(wrong_account()),
            "thread-get" => {
                json!({"accountId":account,"state":state,"list":[first,last],"notFound":["thr-foreign-two-labels","missing"]})
            }
            "thread-get-invalid" => {
                json!({"accountId":account,"state":state,"list":[last,first],"notFound":null})
            }
            "thread-changes" => {
                json!({"accountId":account,"oldState":"0","newState":state,"hasMoreChanges":false,"created":[],"updated":[],"destroyed":[]})
            }
            "thread-changes-invalid" => {
                return Ok(problem(
                    "cannotCalculateChanges",
                    400,
                    "client must resync (malformed sinceState)",
                ))
            }
            "search-snippet-invalid" => {
                return Ok(invalid(
                    "SearchSnippet/get requires a text/subject/body filter",
                ))
            }
            "search-snippet" => json!({"accountId":account,
                "list":[{"emailId":a.two_labels.to_string(),"subject":"<mark>oracle</mark>","preview":null}],
                "notFound":[self.fx.f.as_ref().unwrap().two_labels.to_string(),"bad"]}),
            case => return Err(format!("missing thread case {case}").into()),
        };
        Ok((method, value))
    }

    pub(super) fn blobs<'a>(&self, method: &'a str) -> Result<Answer<'a>> {
        use cases::{FOREIGN_BLOB as foreign, OWN_BLOB as own};
        let account = self.fx.a.mailbox.to_string();
        let missing =
            |id: &str| json!({"id":id,"type":"blobNotFound","description":"blob not found"});
        let other = || self.fx.f.as_ref().unwrap().mailbox.to_string();
        let value = match self.spec.case {
            "blob-get-invalid" | "blob-copy-invalid" | "blob-lookup-invalid" => {
                return Ok(invalid(""))
            }
            "blob-get" => {
                json!({"accountId":account,"state":"0","list":[{"accountId":account,"blobId":own,"id":own,
                "contentType":"text/plain","size":b"JMAP2 attachment body\n".len()}],"notFound":[foreign,"missing"]})
            }
            "blob-get-cross-tenant" => {
                json!({"accountId":account,"state":"0","list":[],"notFound":[foreign]})
            }
            "blob-get-field-casing" => json!({"accountId":"","list":[],"notFound":[]}),
            "blob-copy" => json!({"fromAccountId":account,"toAccountId":other(),
                "list":[{"id":own,"blobId":own,"type":"application/octet-stream"}],"notCopied":[missing(foreign),missing("missing")]}),
            "blob-copy-cross-tenant" => {
                json!({"fromAccountId":other(),"toAccountId":account,"list":[],"notCopied":[missing(foreign)]})
            }
            "blob-lookup" => json!({"accountId":account,"list":[{"hash":own,"blobId":own}]}),
            "blob-lookup-cross-tenant" => json!({"accountId":account,"list":[]}),
            case => return Err(format!("missing blob case {case}").into()),
        };
        Ok((method, value))
    }
}
