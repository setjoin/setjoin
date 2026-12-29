//! RFC 8620 §§3.2 and 3.7. A call ID is an arbitrary string. The empty
//! pointer selects the entire result, but all three strings are required.
use super::*;
use crate::jmap_mail as mail;

wave1_case!(explicit_strings_on_http_and_websocket, |e| {
    let source = json!({"rows":[{"ids":["x","y"]},{"ids":["z"]}],"empty":[]});
    let calls = json!([
        ["Core/echo",source,"src"],
        ["Core/echo",{"#copy":{"resultOf":"","name":"Core/echo","path":""}},"early"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":"Core/echo"}},"missing-path"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":"Core/echo","path":null}},"null-path"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":"Core/echo","Path":""}},"case"],
        ["Core/echo",{"#copy":["src","Core/echo",""]},"positional"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":"Core/echo","path":"","extra":1}},""],
        ["Core/echo",{"#copy":{"name":"Core/echo","path":""}},"missing-id"],
        ["Core/echo",{"#copy":{"resultOf":null,"name":"Core/echo","path":""}},"null-id"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":null,"path":""}},"null-name"],
        ["Core/echo",{"#copy":{"resultOf":"src","name":"","path":""}},"empty-name"],
        ["Core/echo",{
            "#ids":{"resultOf":"","name":"Core/echo","path":"/copy/rows/*/ids"},
            "#empty":{"resultOf":"","name":"Core/echo","path":"/copy/empty/*/ids"}
        },"flatten"],
        ["Core/echo",{"#second":{"resultOf":"flatten","name":"Core/echo","path":"/ids/1"}},"last"]
    ]);
    let invalid = |detail| wire::problem("invalidResultReference", 400, detail);
    let malformed = invalid("malformed ResultReference for #copy");
    let responses = json!([
        ["Core/echo",source,"src"],
        ["error",invalid(r#"#copy: no prior response with resultOf """#),"early"],
        ["error",malformed,"missing-path"],
        ["error",malformed,"null-path"],
        ["error",malformed,"case"],
        ["error",malformed,"positional"],
        ["Core/echo",{"copy":source},""],
        ["error",malformed,"missing-id"],
        ["error",malformed,"null-id"],
        ["error",malformed,"null-name"],
        ["error",malformed,"empty-name"],
        ["Core/echo",{"ids":["x","y","z"],"empty":[]},"flatten"],
        ["Core/echo",{"second":"y"},"last"]
    ]);

    let scope = mail::push_scope(&[&e.a, &e.b]);
    let channels = mail::channels(&e.a, &e.b);
    for websocket in [false, true] {
        // A retry reuses every method ID. The first reference must still
        // fail before the source appears in the current request.
        for id in ["initial", "repeat"] {
            let mut batch = json!({"using":["urn:ietf:params:jmap:core"],"methodCalls":calls});
            if websocket {
                batch["@type"] = json!("Request");
                batch["id"] = json!(id);
            }
            let session = wire::session(&e.owner, e.a.user, e.a.mailbox)
                .await
                .unwrap();
            let expected = wire::answer(&session, websocket.then_some(id), responses.clone(), None);
            let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
            assert_batch(&e, websocket, batch.to_string(), expected).await;
            watch
                .finish(&scope, &e.owner)
                .await
                .unwrap()
                .verify()
                .unwrap();
        }
    }
});
