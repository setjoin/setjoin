//! JMAP request frames and pushed changes share a socket. Every reply must
//! correlate both the outer request and ordered inner calls.
use super::*;

fn request_error(id: &str, kind: &str, detail: &str) -> Value {
    let mut error = wire::problem(kind, 400, detail);
    error["@type"] = json!("RequestError");
    error["requestId"] = json!(id);
    error
}

fn expected(id: &str, state: &str, a: &fixture::Account) -> Result<Value, BoxError> {
    let response = |calls| wire::answer(state, Some(id), calls, None);
    let invalid = |detail| wire::problem("invalidResultReference", 400, detail);
    Ok(match id {
        "no-using" | "empty-using" => {
            request_error(id, "notRequest", "'using' array must not be empty")
        }
        "wrong-using" | "wrong-calls" | "wrong-name" | "wrong-id" | "wrong-created-ids"
        | "missing-type" => request_error(id, "notRequest", "invalid JMAP request"),
        "unsupported-cap" => {
            request_error(id, "unknownCapability", "Unsupported capability in 'using'")
        }
        "missing-list" | "null-list" | "misnamed-list" => {
            request_error(id, "notRequest", "'methodCalls' array is required")
        }
        "many" => {
            let mut error = wire::limit(
                "maxCallsInRequest",
                "maxCallsInRequest of 32 exceeded (33 calls)",
            );
            error["@type"] = json!("RequestError");
            error["requestId"] = json!(id);
            error
        }
        "core-cap" | "mail-cap" => {
            let cap = if id == "mail-cap" {
                "urn:ietf:params:jmap:mail"
            } else {
                "urn:ietf:params:jmap:core"
            };
            request_error(
                id,
                "unknownCapability",
                &format!("Capability not declared in 'using': {cap}"),
            )
        }
        "array" => response(json!([[
            "error",
            wire::problem("invalidArguments", 400, "args must be a JSON object"),
            "a"
        ]])),
        "unknown" => response(json!([[
            "error",
            wire::problem("unknownMethod", 400, ""),
            "u"
        ]])),
        "empty" => json!({"@type":"Response","requestId":id,"sessionState":state}),
        "chain" => response(json!([
            ["Core/echo",{"rows":[{"ids":["x","y"]},{"ids":["z"]}]},"a"],
            ["Core/echo",{"ids":["x","y","z"]},"b"],
            ["error",invalid(r#"#x: no prior response with resultOf "missing""#),"c"],
            ["error",wire::problem("invalidArguments",400,r#"argument "ids" given in both plain and referenced (#ids) form"#),"d"],
            ["error",invalid(r#"#x: response name "Core/echo" does not match referenced name "Wrong""#),"e"]
        ])),
        "formats" => response(json!([
            ["Core/echo",{"rows":[{"z":1,"a":2}],"big":9007199254740993_i64,"exp":1e21},"raw"],
            ["error",invalid("malformed ResultReference for #copied"),"fold"],
            ["Core/echo",{"large":9007199254740993_i64,"exp":1e21,"literal":{"z":3,"a":4}},"number"]
        ])),
        "native" => response(json!([
            ["Email/query",mail::query(a,0,0,2,&[a.inbox_only,a.two_labels]),"query"],
            ["Core/echo",{"ok":true},"echo"],
            ["error",wire::problem("accountNotFound",400,"accountId does not match authenticated user"),"foreign"],
            ["error",wire::problem("cannotCalculateChanges",400,"client must resync (malformed sinceState)"),"invalid"]
        ])),
        _ => return Err(format!("uncovered WS request {id}").into()),
    })
}

impl Session<'_> {
    pub(super) async fn calls(&self, socket: &mut Socket, case: &str) -> Result<(), BoxError> {
        let (account, foreign) = (self.a, self.b);
        let scope = self.scope();
        let channels = mail::channels(account, foreign);
        let scripts = if case == "native-email" {
            let script = json!({"@type":"Request","id":"native","using":["urn:ietf:params:jmap:mail","urn:ietf:params:jmap:core"],"methodCalls":[
                    ["Email/query",{"accountId":account.mailbox.to_string(),"filter":{"inMailbox":account.inbox.to_string()},"limit":2},"query"],
                    ["Core/echo",{"ok":true},"echo"],
                    ["Email/changes",{"accountId":foreign.mailbox.to_string(),"sinceState":"0"},"foreign"],
                    ["Email/changes",{"accountId":account.mailbox.to_string(),"sinceState":"broken"},"invalid"]]});

            vec![script.to_string()]
        } else {
            let core = "urn:ietf:params:jmap:core";
            let scripts: Vec<String> = if case == "reference-formats" {
                vec![r##"{"@type":"Request","id":"formats","using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"rows":[{"z":1,"a":2}],"big":9007199254740993,"exp":1e21},"raw"],["Core/echo",{"literal":{"z":3,"a":4},"#copied":{"RESULTOf":"raw","NAME":"Core/echo","PATH":"/rows/-0"}},"fold"],["Core/echo",{"#large":{"resultOf":"raw","name":"Core/echo","path":"/big"},"#exp":{"resultOf":"raw","name":"Core/echo","path":"/exp"},"literal":{"z":3,"a":4}},"number"]]}"##.to_owned()]
            } else {
                vec![

                    json!({"@type":"Request","id":"no-using"}),
                    json!({"@type":"Request","id":"empty-using","using":[],"methodCalls":[]}),
                    json!({"@type":"Request","id":"wrong-using","using":[null],"methodCalls":[]}),
                    json!({"@type":"Request","id":"wrong-calls","using":[core],"methodCalls":{}}),
                    json!({"@type":"Request","id":"wrong-name","using":[core],"methodCalls":[[null,{},"m"]]}),
                    json!({"@type":"Request","id":"wrong-id","using":[core],"methodCalls":[["Core/echo",{},42]]}),
                    json!({"@type":"Request","id":"wrong-created-ids","using":[core],"methodCalls":[],"createdIds":null}),
                    json!({"id":"missing-type","using":[core],"methodCalls":[]}),
                    json!({"@type":"Request","id":"mail-cap","using":[core],"methodCalls":[["Email/query",{},"q"]]}),
                    json!({"@type":"Request","id":"unknown","using":[core],"methodCalls":[["Does/notExist",{},"u"]]}),
                    json!({"@type":"Request","id":"unsupported-cap","using":["unknown"],"methodCalls":[["Core/echo",{},"e"]]}),
                    json!({"@type":"Request","id":"core-cap","using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Core/echo",{},"e"]]}),
                    json!({"@type":"Request","id":"missing-list","using":[core]}),
                    json!({"@type":"Request","id":"null-list","using":[core],"methodCalls":null}),
                    json!({"@type":"Request","id":"misnamed-list","using":[core],"MethodCalls":[]}),
                    json!({"@type":"Request","id":"empty","using":[core],"methodCalls":[]}),
                    json!({"@type":"Request","id":"array","using":[core],"methodCalls":[["Core/echo",[1,2],"a"]]}),
                    json!({"@type":"Request","id":"chain","using":[core],"methodCalls":[
                        ["Core/echo",{"rows":[{"ids":["x","y"]},{"ids":["z"]}]},"a"],
                        ["Core/echo",{"#ids":{"resultOf":"a","name":"Core/echo","path":"/rows/*/ids"}},"b"],
                        ["Core/echo",{"#x":{"resultOf":"missing","name":"Core/echo","path":""}},"c"],
                        ["Core/echo",{"ids":[],"#ids":{"resultOf":"a","name":"Core/echo","path":"/rows"}},"d"],
                        ["Core/echo",{"#x":{"resultOf":"b","name":"Wrong","path":"/ids"}},"e"]]}),
                    json!({"@type":"Request","id":"many","using":[core],"methodCalls":vec![json!(["Core/echo",{},"m"]);33]}),
                ]
                .into_iter().map(|v|v.to_string()).collect()
            };
            // Invalid frames must produce a problem and leave the socket usable.
            for (raw, kind, detail) in [
                ("{", "notJSON", "invalid JSON in request body"),
                (
                    r#"{"@type":"Request","using":[],"u\u0073ing":[]}"#,
                    "notJSON",
                    "invalid JSON in request body",
                ),
                ("[1]", "notRequest", "invalid JMAP request"),
                (
                    r#"{"@type":"WebSocketPushDisable","dataTypes":7}"#,
                    "notRequest",
                    "invalid JMAP request",
                ),
            ] {
                let watch = scope.watch(self.db, self.owner, &channels).await?;
                socket.send(Message::Text(raw.into())).await?;
                let mut error = wire::problem(kind, 400, detail);
                error["@type"] = json!("RequestError");
                push::frame(socket, &error).await?;
                watch.finish(&scope, self.owner).await?.verify()?;
            }

            scripts
        };
        for script in scripts {
            let request: Value = serde_json::from_str(&script)?;
            let id = request["id"].as_str().ok_or("missing request ID")?;
            let session = wire::session(self.owner, account.user, account.mailbox).await?;
            let want = expected(id, &session, account)?;
            let watch = scope.watch(self.db, self.owner, &channels).await?;
            socket.send(Message::Text(script.into())).await?;
            let text = push::text(socket).await?;
            check::same(id, &want, &serde_json::from_str(&text)?)?;
            // Unreferenced RawValue arguments preserve their literal order
            // and exponent spelling even beside rewritten references.
            if id == "formats"
                && (!text.contains(r#""rows":[{"z":1,"a":2}],"big":9007199254740993,"exp":1e21"#)
                    || !text.contains(r#""literal":{"z":3,"a":4}"#))
            {
                return Err("echo changed a literal while resolving references".into());
            }
            watch.finish(&scope, self.owner).await?.verify()?;
        }
        push::ready(socket).await
    }

    pub(super) async fn writes(&self, socket: &mut Socket) -> Result<(), BoxError> {
        let account = self.a;
        let scope = self.scope();
        let channels = mail::channels(account, self.b);
        for index in 0..3 {
            let patch = if index == 2 {
                json!({"keywords/$seen":false})
            } else {
                json!({"keywords":{"$seen":true}})
            };
            let script = json!({"@type":"Request","id":format!("write-{index}"),"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":account.mailbox.to_string(),"update":{account.two_labels.to_string():patch}},"set"]]});

            let session = wire::session(self.owner, account.user, account.mailbox).await?;
            let watch = scope.watch(self.db, self.owner, &channels).await?;
            socket
                .send(Message::Text(script.to_string().into()))
                .await?;
            // Notification and reply may race. Require each exactly once
            // within this call, and only the reply for the middle no-op.
            let mut response = None;
            let mut pushed = None;
            for _ in 0..if index == 1 { 1 } else { 2 } {
                let frame: Value = serde_json::from_str(&push::text(socket).await?)?;
                match frame["@type"].as_str() {
                    Some("Response") if response.is_none() => response = Some(frame),
                    Some("StateChange") if pushed.is_none() => pushed = Some(frame),
                    _ => {
                        return Err(format!("unexpected or repeated frame for write {index}").into())
                    }
                }
            }
            push::ready(socket).await?;
            let mut effects = watch.finish_live(&scope, self.owner).await?;
            let result = mail::seen(
                &mut effects,
                account,
                account.two_labels,
                mail::Seen::Set(index != 2),
            )?;
            let expected = wire::answer(
                &session,
                Some(&format!("write-{index}")),
                json!([["Email/set", result, "set"]]),
                None,
            );
            check::same(
                "write reply",
                &expected,
                &response.ok_or("missing write reply")?,
            )?;
            let after = if index == 2 { 2 } else { 1 };
            if result["newState"].as_str() != Some(if index == 2 { "2" } else { "1" }) {
                return Err("unexpected write fixture state".into());
            }
            if index != 1 {
                check::same(
                    "write state",
                    &push::change(account.mailbox, after, 0, 0, false),
                    &pushed.ok_or("missing state change")?,
                )?;
            }
            effects.verify()?;
        }
        Ok(())
    }
}
